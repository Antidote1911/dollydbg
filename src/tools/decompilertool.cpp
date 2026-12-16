#include "decompilertool.h"

#include "analysis.hpp"
#include "debugger.hpp"
#include "ghidrajob.h"
#include "process.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"
#include "valuepreview.h"
#include "workspace.h"

#include <QApplication>
#include <QClipboard>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHelpEvent>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QMenu>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QStackedWidget>
#include <QTextBlock>
#include <QToolTip>
#include <QVBoxLayout>

#include <algorithm>

using namespace cm;

namespace {
constexpr qint64 kLargeFile = 8 << 20; // au-delà, l'analyse dure des minutes : elle est proposée, pas lancée d'office
constexpr size_t kEngines = 2;         // une JVM par module

QColor tokenColor(const DecompiledToken& t)
{
    if (t.function) return theme::code::Call;
    switch (t.kind) {
    case DecompiledToken::Keyword: return theme::code::Jump;
    case DecompiledToken::Comment: return theme::code::Note;
    case DecompiledToken::Type: return theme::surfaces().TextDim;
    case DecompiledToken::Function: return theme::code::Call;
    case DecompiledToken::Constant: return theme::code::Patch;
    case DecompiledToken::Global: return theme::code::Address;
    default: return theme::surfaces().Text;
    }
}

// Nom donné par Ghidra faute de mieux (FUN_00101450, DAT_00104060) : celui de DollyDbg, vu ailleurs, vaut mieux.
bool automaticName(const QString& name)
{
    static const QStringList prefixes{"FUN_", "DAT_", "_DAT_", "PTR_", "UNK_", "LAB_", "SUB_", "s_", "u_", "thunk_FUN_"};
    return std::any_of(prefixes.begin(), prefixes.end(), [&](const QString& p) { return name.startsWith(p); });
}
} // namespace

DecompilerTool::DecompilerTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* strip = new QWidget;
    strip->setObjectName("ToolBarStrip");
    strip->setAttribute(Qt::WA_StyledBackground);
    auto* bar = new QHBoxLayout(strip);
    bar->setContentsMargins(8, 6, 8, 6);
    title_ = new QLabel;
    title_->setObjectName("decompilerTitle");
    title_->setMinimumWidth(1);
    note_ = new QLabel(tr("fichier d'origine, sans vos patchs"));
    note_->setObjectName("Dim");
    note_->setToolTip(tr("Ghidra lit le fichier du disque : le code modifié en mémoire n'y est pas."));
    bar->addWidget(title_, 1);
    bar->addWidget(note_);
    lay->addWidget(strip);

    text_ = new QPlainTextEdit;
    text_->setObjectName("decompilerText");
    text_->setAccessibleName(tr("Code décompilé"));
    text_->setReadOnly(true);
    text_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    text_->setLineWrapMode(QPlainTextEdit::NoWrap);
    text_->setFont(theme::monospaceFont());
    text_->setFrameShape(QFrame::NoFrame);
    text_->setContextMenuPolicy(Qt::CustomContextMenu);
    text_->viewport()->installEventFilter(this);
    text_->installEventFilter(this);

    auto* page = new QWidget;
    auto* pageLay = new QVBoxLayout(page);
    pageLay->setContentsMargins(24, 16, 24, 16);
    pageLay->setSpacing(12);
    message_ = new QLabel;
    message_->setObjectName("decompilerMessage");
    message_->setAlignment(Qt::AlignCenter);
    message_->setWordWrap(true);
    message_->setStyleSheet(QStringLiteral("color: %1;").arg(theme::surfaces().TextDim.name()));
    progress_ = new QProgressBar;
    progress_->setRange(0, 0);
    progress_->setTextVisible(false);
    progress_->setMaximumWidth(240);
    button_ = new QPushButton;
    button_->setObjectName("decompilerAction");
    pageLay->addStretch();
    pageLay->addWidget(message_);
    pageLay->addWidget(progress_, 0, Qt::AlignHCenter);
    pageLay->addWidget(button_, 0, Qt::AlignHCenter);
    pageLay->addStretch();
    pages_ = new QStackedWidget;
    pages_->addWidget(text_);
    pages_->addWidget(page);
    lay->addWidget(pages_, 1);

    connect(button_, &QPushButton::clicked, this, [this] {
        if (const auto action = action_) action(); // elle peut remplacer action_
    });
    connect(text_, &QPlainTextEdit::cursorPositionChanged, this, &DecompilerTool::cursorMoved);
    connect(text_, &QWidget::customContextMenuRequested, this, &DecompilerTool::contextMenu);
    tick_.setInterval(1000);
    connect(&tick_, &QTimer::timeout, this, [this] { update(); });
    later_.setSingleShot(true);
    later_.setInterval(60);
    connect(&later_, &QTimer::timeout, this, [this] { update(); });

    connect(&ws, &Workspace::codeCursorChanged, this, &DecompilerTool::follow);
    connect(&ws, &Workspace::stopStateChanged, this, &DecompilerTool::highlight);
    connect(&ws, &Workspace::debugStateChanged, this, &DecompilerTool::highlight);
    connect(&ws, &Workspace::breakpointsChanged, this, &DecompilerTool::highlight);
    auto redraw = [this] {
        if (!function_.lines.isEmpty()) showFunction(Module(module_), DecompiledFunction(function_));
    };
    connect(&ws, &Workspace::labelsChanged, this, redraw);
    connect(&ws, &Workspace::analysisFinished, this, redraw);
    connect(&ws, &Workspace::patchesChanged, this, redraw);
    connect(&ws, &Workspace::processChanged, this, [this] {
        if (!ws_.isOpen()) {
            engines_.clear(); // les JVM s'arrêtent avec le programme étudié
            recent_.clear();
        }
        done_.clear();
        approved_.clear();
        function_ = {};
        address_ = ws_.isOpen() ? ws_.codeCursor() : 0;
        update();
    });
    update();
}

std::optional<DecompilerTool::Module> DecompilerTool::moduleAt(uint64_t address) const
{
    const auto m = ws_.process().moduleAt(address);
    if (!m) return std::nullopt;
    const auto main = ws_.process().mainModule();
    return Module{QString::fromStdString(m->path), QString::fromStdString(m->name), m->base, main && main->base == m->base};
}

void DecompilerTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if (!address_) address_ = ws_.codeCursor();
    later_.start();
}

void DecompilerTool::follow(uint64_t address)
{
    if (filling_) return;
    address_ = address;
    if (!isVisible()) return;
    const auto module = moduleAt(address);
    if (pages_->currentWidget() == text_ && module && module->base == module_.base && function_.contains(address - module->base)) highlight();
    else later_.start(); // en pas à pas rapide, seule la dernière adresse compte
}

void DecompilerTool::message(const QString& text, const QString& button, std::function<void()> action, bool busy)
{
    title_->clear();
    note_->hide();
    message_->setText(text);
    progress_->setVisible(busy);
    button_->setText(button);
    button_->setVisible(!button.isEmpty());
    action_ = std::move(action);
    function_ = {};
    placed_.clear();
    pages_->setCurrentIndex(1);
    tick_.stop();
}

void DecompilerTool::update()
{
    if (!ws_.isOpen()) return message(tr("La fonction montrée par le CPU s'affiche ici, traduite en C."));
    if (!Decompiler::supported()) return message(tr("Le décompilateur s'appuie sur Ghidra, que DollyDbg ne pilote que sous Linux."));
    if (GhidraJob::executable().isEmpty())
        return message(tr("Le décompilateur s'appuie sur Ghidra, un logiciel libre à installer à part (ghidra-sre.org, ou le paquet « ghidra » "
                          "de votre distribution). S'il est déjà là, indiquez son dossier."),
                       tr("Dossier de Ghidra…"), [this] {
                           const QString dir = QFileDialog::getExistingDirectory(this, tr("Dossier de Ghidra"));
                           if (dir.isEmpty()) return;
                           QSettings().setValue(QStringLiteral("ghidra/dir"), dir);
                           update();
                       });
    if (!isVisible()) return; // pas de JVM pour un panneau que personne ne regarde
    const auto module = moduleAt(address_);
    if (!module) return message(tr("L'adresse montrée par le CPU n'appartient à aucun module : il n'y a pas de fichier à décompiler."));
    if (!QFileInfo(module->path).isReadable())
        return message(tr("%1 n'a pas de fichier lisible sur le disque : Ghidra ne peut pas l'étudier.").arg(module->name));
    const uint64_t offset = address_ - module->base;

    // Déjà décompilée.
    auto& known = done_[module->path];
    const auto found = std::find_if(known.begin(), known.end(), [&](const auto& f) { return f.second.contains(offset); });
    if (found != known.end()) return showFunction(*module, DecompiledFunction(found->second));

    auto& engine = engines_[module->path];
    if (!engine) {
        const bool heavy = !module->main || QFileInfo(module->path).size() > kLargeFile;
        if (heavy && !approved_.contains(module->path) && !Decompiler::analyzed(module->path)) {
            engines_.erase(module->path);
            return message(tr("Ghidra doit d'abord analyser %1 (%2 Mio) : de quelques secondes à plusieurs minutes, une seule fois.")
                               .arg(module->name)
                               .arg(std::max<qint64>(1, QFileInfo(module->path).size() >> 20)),
                           tr("Analyser %1").arg(module->name), [this, path = module->path] {
                               approved_.insert(path);
                               update();
                           });
        }
        engine = std::make_unique<Decompiler>(module->path);
        connect(engine.get(), &Decompiler::stateChanged, this, [this] { later_.start(); });
        connect(engine.get(), &Decompiler::answered, this, [this, path = module->path](uint64_t request, const DecompiledFunction& f) {
            const auto now = moduleAt(address_);
            const bool wanted = now && now->path == path && address_ - now->base == request;
            if (!f.ranges.isEmpty() && f.error.isEmpty()) done_[path][f.start] = f;
            if (!wanted) return;
            if (f.error.isEmpty()) showFunction(*now, f);
            else message(f.ranges.isEmpty() ? tr("Ghidra ne voit pas de fonction à cette adresse.")
                                            : tr("Ghidra n'a pas pu décompiler cette fonction : %1").arg(f.error));
        });
        clock_.start();
        engine->start();
    }
    recent_.removeAll(module->path);
    recent_.prepend(module->path);
    while (recent_.size() > static_cast<qsizetype>(kEngines)) engines_.erase(recent_.takeLast());

    const QString seconds = tr("%1 s").arg(clock_.elapsed() / 1000);
    switch (engine->state()) {
    case Decompiler::Analyzing:
        message(tr("Ghidra analyse %1… %2\nUne seule fois : le résultat est gardé pour les prochaines sessions.").arg(module->name, seconds), tr("Annuler"),
                [this, path = module->path] {
                    if (const auto it = engines_.find(path); it != engines_.end()) it->second->stop();
                },
                true);
        return tick_.start();
    case Decompiler::Starting:
        message(tr("Ghidra démarre… %1").arg(seconds), {}, {}, true);
        return tick_.start();
    case Decompiler::Closed:
    case Decompiler::Failed:
        return message(engine->state() == Decompiler::Closed ? tr("Analyse annulée.") : tr("Ghidra a échoué : %1").arg(engine->error()), tr("Réessayer"),
                       [this, path = module->path] {
                           if (const auto it = engines_.find(path); it != engines_.end()) {
                               clock_.start();
                               it->second->start();
                           }
                       });
    case Decompiler::Ready: break;
    }
    if (pages_->currentWidget() != text_) message(tr("Décompilation…"));
    engine->request(offset);
}

QString DecompilerTool::displayed(const DecompiledToken& t) const
{
    if (t.local) {
        const QString own = ws_.localName(module_.base + function_.start, t.text);
        return own.isEmpty() ? t.text : own;
    }
    std::optional<uint64_t> at = t.target;
    if (!at && t.function && t.text == function_.name) at = function_.start;
    if (!at) return t.text;
    const uint64_t address = module_.base + *at;
    if (const QString label = ws_.labelAt(address); !label.isEmpty()) return label;
    if (!automaticName(t.text)) return t.text;
    const QString name = QString::fromStdString(symbolicName(ws_.symbols(), ws_.analysis(address).get(), address));
    return name.isEmpty() || name.contains(QLatin1Char('+')) ? t.text : name;
}

void DecompilerTool::showFunction(const Module& module, const DecompiledFunction& function)
{
    const bool same = pages_->currentWidget() == text_ && module_.base == module.base && function_.start == function.start;
    const QTextCursor before = text_->textCursor();
    const int line = same ? before.blockNumber() : 0;
    const int column = same ? before.positionInBlock() : 0;
    module_ = module;
    function_ = function;
    placed_.clear();
    tick_.stop();
    filling_ = true;
    text_->clear();
    const QFont font = theme::monospaceFont();
    QTextCursor out(text_->document());
    out.beginEditBlock();
    bool first = true, started = false;
    for (const DecompiledLine& l : std::as_const(function_.lines)) {
        if (l.tokens.isEmpty() && !started) continue; // ligne vide avant la signature
        started = true;
        if (!first) out.insertBlock();
        first = false;
        out.insertText(QString(l.indent, QLatin1Char(' ')));
        for (const DecompiledToken& t : l.tokens) {
            QTextCharFormat format;
            format.setFont(font);
            format.setForeground(tokenColor(t));
            const int begin = out.position();
            out.insertText(displayed(t), format);
            placed_.push_back({begin, out.position(), &t});
        }
    }
    out.endEditBlock();
    if (same) {
        QTextCursor c(text_->document()->findBlockByNumber(line));
        c.setPosition(std::min(c.position() + column, c.block().position() + c.block().length() - 1));
        text_->setTextCursor(c);
    }
    filling_ = false;
    DecompiledToken self;
    self.text = function_.name;
    self.function = true;
    title_->setText(QStringLiteral("%1   %2").arg(displayed(self), module.name));
    const auto& patches = *ws_.patches();
    note_->setVisible(std::any_of(patches.begin(), patches.end(), [&](const auto& p) { return p.first >= module.base && function_.contains(p.first - module.base); }));
    pages_->setCurrentWidget(text_);
    highlight();
}

std::vector<int> DecompilerTool::linesOf(uint64_t address) const
{
    std::vector<int> lines;
    if (address < module_.base || !function_.contains(address - module_.base)) return lines;
    // Une instruction sans traduction propre (préparation d'un registre) se rattache à la précédente qui en a une.
    const uint64_t offset = address - module_.base;
    std::optional<uint64_t> best;
    for (const Placed& p : placed_)
        if (p.token->address && p.token->kind != DecompiledToken::Comment && *p.token->address <= offset && (!best || *p.token->address > *best)) best = p.token->address;
    if (!best) { // prologue : la signature
        for (const Placed& p : placed_)
            if (p.token->function) return {text_->document()->findBlock(p.begin).blockNumber()};
        return lines;
    }
    for (const Placed& p : placed_)
        if (p.token->address == best && p.token->kind != DecompiledToken::Comment) {
            const int line = text_->document()->findBlock(p.begin).blockNumber();
            if (lines.empty() || lines.back() != line) lines.push_back(line);
        }
    return lines;
}

void DecompilerTool::highlight()
{
    if (pages_->currentWidget() != text_ || function_.lines.isEmpty()) return;
    QList<QTextEdit::ExtraSelection> marks;
    auto mark = [&](uint64_t address, QColor color, int alpha) {
        const auto lines = linesOf(address);
        for (const int line : lines) {
            QTextEdit::ExtraSelection s;
            s.cursor = QTextCursor(text_->document()->findBlockByNumber(line));
            color.setAlpha(alpha);
            s.format.setBackground(color);
            s.format.setProperty(QTextFormat::FullWidthSelection, true);
            marks << s;
        }
        return lines;
    };
    for (const Breakpoint& b : ws_.debugger()->breakpoints())
        if (b.kind == WatchKind::Execute && b.enabled) mark(b.address, theme::code::Changed, 60);
    std::optional<uint64_t> ip;
    if (ws_.stopped())
        if (const auto r = ws_.debugger()->registers(ws_.debugger()->currentThread())) ip = r->rip;
    if (ip) mark(*ip, theme::code::Jump, 80);
    const auto selected = address_ == ip ? linesOf(address_) : mark(address_, theme::surfaces().TextDim, 50);
    text_->setExtraSelections(marks);
    if (selected.empty() || std::find(selected.begin(), selected.end(), text_->textCursor().blockNumber()) != selected.end()) return;
    filling_ = true;
    const QTextCursor line(text_->document()->findBlockByNumber(selected.front()));
    const bool visible = text_->viewport()->rect().contains(text_->cursorRect(line));
    text_->setTextCursor(line);
    if (!visible) text_->centerCursor(); // avec ce qui l'entoure
    filling_ = false;
}

const DecompiledToken* DecompilerTool::tokenAt(int position) const
{
    const auto it = std::upper_bound(placed_.begin(), placed_.end(), position, [](int p, const Placed& t) { return p < t.end; });
    return it != placed_.end() && position >= it->begin ? it->token : nullptr;
}

std::optional<uint64_t> DecompilerTool::addressAt(int position) const
{
    if (const DecompiledToken* t = tokenAt(position); t && t->address) return module_.base + *t->address;
    const QTextBlock block = text_->document()->findBlock(position);
    for (const Placed& p : placed_)
        if (p.begin >= block.position() && p.begin < block.position() + block.length() && p.token->address) return module_.base + *p.token->address;
    return std::nullopt;
}

void DecompilerTool::cursorMoved()
{
    if (filling_ || text_->textCursor().hasSelection()) return;
    const auto address = addressAt(text_->textCursor().position());
    if (!address) return;
    address_ = *address;
    filling_ = true; // le CPU répond par codeCursorChanged : c'est nous qui avons bougé
    emit ws_.codeRevealRequested(*address);
    filling_ = false;
    highlight();
}

void DecompilerTool::open(const DecompiledToken& token)
{
    if (!token.target) return;
    const uint64_t address = module_.base + *token.target;
    if (token.function) emit ws_.codeRequested(address);
    else emit ws_.dataRequested(address);
}

void DecompilerTool::rename(const DecompiledToken& token, const QString& name)
{
    if (token.local) ws_.setLocalName(module_.base + function_.start, token.text, name);
    else if (token.target) ws_.setLabel(module_.base + *token.target, name);
    else if (token.function && token.text == function_.name) ws_.setLabel(module_.base + function_.start, name);
}

void DecompilerTool::renameDialog(const DecompiledToken& token)
{
    const DecompiledToken renamed = token; // le texte est refait au changement de nom
    if (!renamed.local && !renamed.target && !(renamed.function && renamed.text == function_.name)) return;
    bool ok = false;
    const QString name = QInputDialog::getText(this, tr("Renommer"), tr("Nom à la place de %1 (vide pour reprendre celui de Ghidra) :").arg(renamed.text),
                                               QLineEdit::Normal, displayed(renamed), &ok);
    if (ok) rename(renamed, name.trimmed() == renamed.text ? QString() : name.trimmed());
}

QString DecompilerTool::tooltip(const DecompiledToken& token) const
{
    if (token.local) return QStringLiteral("%1 <b>%2</b>").arg(token.type.toHtmlEscaped(), displayed(token).toHtmlEscaped());
    if (!token.target) return {};
    return previewAddress(ws_.process(), ws_.symbols(), [this](uint64_t a) { return ws_.analysis(a); }, module_.base + *token.target, ws_.process().is64Bit());
}

bool DecompilerTool::eventFilter(QObject* watched, QEvent* event)
{
    if (event->type() == QEvent::ToolTip && watched == text_->viewport()) {
        const auto* help = static_cast<QHelpEvent*>(event);
        const DecompiledToken* t = tokenAt(text_->cursorForPosition(help->pos()).position());
        if (const QString tip = t ? tooltip(*t) : QString(); !tip.isEmpty()) QToolTip::showText(help->globalPos(), tip, text_->viewport());
        else QToolTip::hideText();
        return true;
    }
    if (event->type() == QEvent::Resize && watched == text_->viewport()) QTimer::singleShot(0, text_, &QPlainTextEdit::ensureCursorVisible);
    if (event->type() == QEvent::MouseButtonDblClick && watched == text_->viewport()) {
        const DecompiledToken* t = tokenAt(text_->cursorForPosition(static_cast<QMouseEvent*>(event)->position().toPoint()).position());
        if (t && t->target) {
            open(DecompiledToken(*t));
            return true;
        }
    }
    if (event->type() == QEvent::KeyPress && watched == text_) {
        const auto* key = static_cast<QKeyEvent*>(event);
        const DecompiledToken* t = tokenAt(text_->textCursor().position());
        if (t && key->modifiers() == Qt::NoModifier && key->key() == Qt::Key_N) {
            renameDialog(*t);
            return true;
        }
        if (t && t->target && (key->key() == Qt::Key_Return || key->key() == Qt::Key_Enter)) {
            open(DecompiledToken(*t));
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void DecompilerTool::contextMenu(const QPoint& pos)
{
    const int position = text_->cursorForPosition(pos).position();
    const DecompiledToken* found = tokenAt(position);
    const DecompiledToken token = found ? *found : DecompiledToken{};
    const auto address = addressAt(position);
    QMenu m(this);
    if (token.target) m.addAction(token.function ? tr("Aller à %1").arg(displayed(token)) : tr("Afficher %1 dans l'éditeur hexa").arg(displayed(token)), this, [&] { open(token); });
    if (token.local || token.target || (token.function && token.text == function_.name))
        m.addAction(tr("Renommer %1…").arg(displayed(token)), this, [&] { renameDialog(token); })->setShortcut(Qt::Key_N);
    if (address) {
        if (!m.isEmpty()) m.addSeparator();
        m.addAction(theme::icon("breakpoints"), tr("Poser ou retirer un point d'arrêt ici"), this, [&] { ws_.toggleBreakpoint(*address); });
        QAction* run = m.addAction(tr("Exécuter jusqu'ici"), this, [&] {
            ws_.debugger()->runTo(*address);
            emit ws_.debugStateChanged();
        });
        run->setEnabled(ws_.stopped());
        m.addAction(theme::icon("cpu"), tr("Afficher dans le CPU"), this, [&] { emit ws_.codeRequested(*address); });
    }
    m.addSeparator();
    m.addAction(tr("Copier"), QKeySequence::Copy, text_, &QPlainTextEdit::copy)->setEnabled(text_->textCursor().hasSelection());
    m.addAction(tr("Copier la fonction"), this, [this] { QApplication::clipboard()->setText(text_->toPlainText()); });
    m.exec(text_->viewport()->mapToGlobal(pos));
}

QWidget* createDecompilerTool(Workspace& ws) { return new DecompilerTool(ws); }
