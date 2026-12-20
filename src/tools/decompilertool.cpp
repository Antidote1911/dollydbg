#include "decompilertool.h"

#include "analysis.hpp"
#include "debugger.hpp"
#include "ghidrajob.h"
#include "process.hpp"
#include "quickdecompiler.h"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"
#include "valuepreview.h"
#include "watchexpression.h"
#include "workspace.h"

#include <QApplication>
#include <QClipboard>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHelpEvent>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QStackedWidget>
#include <QTextBlock>
#include <QToolButton>
#include <QToolTip>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <algorithm>

using namespace cm;

namespace {
constexpr qint64 kLargeFile = 8 << 20; // au-delà, l'analyse dure des minutes : elle est proposée, pas lancée d'office
constexpr size_t kEngines = 2;         // Ghidra complet : une JVM par module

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

DecompilerTool::DecompilerTool(Workspace& ws, QWidget* parent)
    : QWidget(parent), ws_(ws), facts_(ws), engine_([this](const QJsonObject& q) { return ws_.isOpen() ? facts_.answer(q) : QJsonObject(); })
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
    full_ = new QToolButton;
    full_->setObjectName("decompilerFull");
    full_->setText(tr("Ghidra complet"));
    full_->setCheckable(true);
    full_->setToolTip(tr("Faire analyser tout le fichier par le Ghidra installé sur cette machine : plus long, avec ses bases de signatures."));
    full_->setVisible(Decompiler::supported() && !GhidraJob::executable().isEmpty());
    types_ = new QToolButton;
    types_->setObjectName("decompilerTypes");
    types_->setText(tr("Types…"));
    types_->setToolTip(tr("Structures, énumérations et prototypes du programme, écrits en C : le code décompilé s'en sert."));
    connect(types_, &QToolButton::clicked, this, &DecompilerTool::typesDialog);
    bar->addWidget(title_, 1);
    bar->addWidget(note_);
    bar->addWidget(types_);
    bar->addWidget(full_);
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
    connect(full_, &QToolButton::toggled, this, [this](bool on) {
        if (!on) {
            engines_.clear();
            recent_.clear();
        }
        function_ = {};
        update();
    });
    connect(&engine_, &DecompilerClient::answered, this, &DecompilerTool::received);
    tick_.setInterval(1000);
    connect(&tick_, &QTimer::timeout, this, [this] { update(); });
    later_.setSingleShot(true);
    later_.setInterval(60);
    connect(&later_, &QTimer::timeout, this, [this] { update(); });

    connect(&ws, &Workspace::codeCursorChanged, this, &DecompilerTool::follow);
    connect(&ws, &Workspace::stopStateChanged, this, &DecompilerTool::highlight);
    connect(&ws, &Workspace::debugStateChanged, this, &DecompilerTool::highlight);
    auto hideValue = [this] { if (text_->viewport()->underMouse()) QToolTip::hideText(); };
    connect(&ws, &Workspace::debugStateChanged, this, hideValue);
    connect(&ws, &Workspace::stopStateChanged, this, hideValue);
    connect(&ws, &Workspace::breakpointsChanged, this, &DecompilerTool::highlight);
    auto redo = [this] { // noms, types ou code changés : la traduction ne prend que quelques millisecondes
        if (full_->isChecked()) {
            if (!function_.lines.isEmpty()) showFunction(Module(module_), DecompiledFunction(function_));
            return;
        }
        stale_ = true;
        later_.start();
    };
    connect(&ws, &Workspace::labelsChanged, this, redo);
    connect(&ws, &Workspace::analysisFinished, this, redo);
    connect(&ws, &Workspace::patchesChanged, this, redo);
    connect(&ws, &Workspace::processChanged, this, [this] {
        if (!ws_.isOpen()) {
            engines_.clear(); // les JVM s'arrêtent avec le programme étudié
            recent_.clear();
            engine_.stop();
        }
        reading_.waitForFinished();
        facts_.clear();
        read_.clear();
        forced_.clear();
        done_.clear();
        approved_.clear();
        function_ = {};
        address_ = ws_.isOpen() ? ws_.codeCursor() : 0;
        update();
    });
    update();
}

DecompilerTool::~DecompilerTool() { reading_.waitForFinished(); }

std::optional<DecompilerTool::Module> DecompilerTool::moduleAt(uint64_t address) const
{
    const auto m = ws_.process().moduleAt(address);
    if (!m) { // code écrit en mémoire par le programme
        for (const MemoryRegion& r : ws_.process().regions())
            if (address >= r.base && address < r.end() && r.readable) return Module{{}, tr("mémoire %1").arg(QString::fromStdString(hexAddress(r.base))), r.base, false};
        return std::nullopt;
    }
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
    if (pages_->currentWidget() == text_ && module && module->base == module_.base && function_.contains(address - module->base) && !stale_) highlight();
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
    if (!isVisible()) return; // rien à calculer pour un panneau que personne ne regarde
    const auto module = moduleAt(address_);
    if (!module) return message(tr("Il n'y a pas de code lisible à l'adresse montrée par le CPU."));
    if (full_->isChecked()) return updateFull(*module);

    if (read_.insert(module->base).second && !module->path.isEmpty()) {
        reading_.waitForFinished();
        reading_ = QtConcurrent::run([this, at = address_] { ws_.sources()->prepareTypes(at); });
        reading_.then(this, [this] { later_.start(); });
    }
    if (reading_.isRunning()) return message(tr("Lecture des informations de débogage de %1…").arg(module->name), {}, {}, true);

    auto start = facts_.functionStart(address_);
    if (forced_.contains(address_)) start = address_;
    else if (const auto it = forced_.upper_bound(address_); it != forced_.begin() && (!start || *std::prev(it) > *start))
        if (function_.contains(address_ - module->base) && module_.base + function_.start == *std::prev(it)) start = *std::prev(it);
    if (!start) {
        return message(ws_.analyzing() ? tr("Analyse de %1 en cours…").arg(module->name) : tr("DollyDbg ne connaît pas de fonction à cette adresse."),
                       tr("Décompiler à partir d'ici"), [this, at = address_] {
                           forced_.insert(at);
                           update();
                       });
    }
    stale_ = false;
    engine_.request(*start, module->base, facts_.query(*start));
}

void DecompilerTool::received(uint64_t address, const DecompiledFunction& f)
{
    const auto module = moduleAt(address);
    if (full_->isChecked() || !module) return;
    if (facts_.functionStart(address_) != address && !f.contains(address_ - module->base) && address_ != address) return; // le CPU est déjà ailleurs
    if (f.error.isEmpty()) return showFunction(*module, f);
    message(tr("Cette fonction n'a pas pu être décompilée : %1.").arg(f.error), tr("Réessayer"), [this] { update(); });
}

// Avec le Ghidra installé : le fichier du disque est analysé en entier, une fois.
void DecompilerTool::updateFull(const Module& given)
{
    const auto module = std::optional(given);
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
        const QString own = ws_.localName(module_.base + function_.start, t.place.isEmpty() ? t.text : t.place);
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
    note_->setVisible(full_->isChecked() && std::any_of(patches.begin(), patches.end(), [&](const auto& p) { return p.first >= module.base && function_.contains(p.first - module.base); }));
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
    if (token.local) ws_.setLocalName(module_.base + function_.start, token.place.isEmpty() ? token.text : token.place, name);
    else if (token.target) ws_.setLabel(module_.base + *token.target, name);
    else if (token.function && token.text == function_.name) ws_.setLabel(module_.base + function_.start, name);
}

void DecompilerTool::renameDialog(const DecompiledToken& token)
{
    const DecompiledToken renamed = token; // le texte est refait au changement de nom
    if (!renamed.local && !renamed.target && !(renamed.function && renamed.text == function_.name)) return;
    bool ok = false;
    const QString name = QInputDialog::getText(this, tr("Renommer"), tr("Nom à la place de %1 (vide pour reprendre le nom d'origine) :").arg(renamed.text),
                                               QLineEdit::Normal, displayed(renamed), &ok);
    if (ok) rename(renamed, name.trimmed() == renamed.text ? QString() : name.trimmed());
}

// ------------------------------------------------------------------ types de l'utilisateur
namespace {
// Saisie de C vérifiée au fil de la frappe : l'erreur s'affiche dessous, OK attend un texte compris.
class TypeEditor : public QDialog {
public:
    using Check = std::function<QString(const QString& text, bool* valid)>; // message à montrer
    TypeEditor(const QString& title, const QString& label, const QString& text, bool large, Check check, QWidget* parent) : QDialog(parent), check_(std::move(check))
    {
        setWindowTitle(title);
        auto* lay = new QVBoxLayout(this);
        auto* caption = new QLabel(label);
        caption->setWordWrap(true);
        lay->addWidget(caption);
        edit_ = new QPlainTextEdit(text);
        edit_->setObjectName("typeText");
        edit_->setAccessibleName(title);
        edit_->setFont(theme::monospaceFont());
        edit_->setTabStopDistance(4 * edit_->fontMetrics().horizontalAdvance(QLatin1Char(' ')));
        if (!large) {
            edit_->setFixedHeight(edit_->fontMetrics().lineSpacing() * 3 + 16);
            edit_->setTabChangesFocus(true);
            edit_->installEventFilter(this);
        }
        lay->addWidget(edit_, large ? 1 : 0);
        status_ = new QLabel;
        status_->setObjectName("typeStatus");
        status_->setWordWrap(true);
        status_->setMinimumHeight(status_->fontMetrics().lineSpacing() * 2);
        status_->setAlignment(Qt::AlignTop | Qt::AlignLeft);
        lay->addWidget(status_);
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        ok_ = buttons->button(QDialogButtonBox::Ok);
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        lay->addWidget(buttons);
        resize(large ? QSize(720, 560) : QSize(560, 0));
        later_.setSingleShot(true);
        later_.setInterval(200);
        connect(&later_, &QTimer::timeout, this, &TypeEditor::verify);
        connect(edit_, &QPlainTextEdit::textChanged, this, [this] {
            ok_->setEnabled(false);
            later_.start();
        });
        verify();
        if (large) edit_->moveCursor(QTextCursor::End);
        else edit_->selectAll();
        edit_->setFocus();
    }
    QString text() const { return edit_->toPlainText().trimmed(); }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() != QEvent::KeyPress) return QDialog::eventFilter(watched, event);
        const int key = static_cast<QKeyEvent*>(event)->key();
        if (key != Qt::Key_Return && key != Qt::Key_Enter) return QDialog::eventFilter(watched, event);
        later_.stop();
        verify();
        if (ok_->isEnabled()) accept();
        return true;
    }

private:
    void verify()
    {
        bool valid = true;
        status_->setText(check_(text(), &valid));
        status_->setStyleSheet(QStringLiteral("color: %1;").arg((valid ? theme::surfaces().TextDim : theme::code::Changed).name()));
        ok_->setEnabled(valid);
    }
    Check check_;
    QPlainTextEdit* edit_;
    QLabel* status_;
    QPushButton* ok_;
    QTimer later_;
};
} // namespace

QuickDecompiler& DecompilerTool::quick()
{
    if (!quick_) quick_ = std::make_unique<QuickDecompiler>(ws_);
    return *quick_;
}

bool DecompilerTool::typeable(const DecompiledToken& token) const
{
    if (full_->isChecked()) return false;
    return (token.local && (token.argument >= 0 || !token.place.isEmpty())) || token.target || (token.function && token.text == function_.name);
}

void DecompilerTool::setType(const DecompiledToken& token, const QString& type)
{
    const uint64_t self = module_.base + function_.start;
    if (token.local && token.argument < 0) ws_.setLocalType(self, token.place, type);
    else ws_.setTypeAt(token.local || !token.target ? self : module_.base + *token.target, type);
}

void DecompilerTool::typeDialog(const DecompiledToken& token)
{
    const DecompiledToken typed = token; // le texte est refait au changement de type
    if (!typeable(typed) || !ws_.isOpen()) return;
    const uint64_t self = module_.base + function_.start;
    const bool function = typed.function || typed.argument >= 0; // le type d'un argument se donne dans le prototype
    const uint64_t at = typed.local || !typed.target ? self : module_.base + *typed.target;
    QString now = typed.local && !function ? ws_.localTypes(self).value(typed.place) : ws_.typeAt(at);
    if (now.isEmpty() && function) now = at == self ? function_.prototype : quick().check(self, {{"of", static_cast<qint64>(at)}}).value("prototype").toString();
    if (now.isEmpty()) now = typed.type;
    const int size = typed.local && !function ? quick().check(self, {{"type", typed.type}}).value("size").toInt() : 0;
    const auto check = [&](const QString& text, bool* valid) {
        if (text.isEmpty()) return tr("Vide : le type trouvé par DollyDbg est repris.");
        const QString error = quick().check(self, {{function ? "prototype" : "type", text}, {"size", size}}).value("error").toString();
        *valid = error.isEmpty();
        return *valid ? QString() : tr("Erreur : %1").arg(decompilerMistake(error));
    };
    DecompiledToken subject = typed;
    if (typed.argument >= 0) subject = {}, subject.text = function_.name, subject.function = true;
    TypeEditor dialog(function ? tr("Prototype") : tr("Type"), function ? tr("Prototype de %1, écrit en C :").arg(displayed(subject)) : tr("Type de %1, écrit en C :").arg(displayed(subject)),
                      now, false, check, this);
    if (dialog.exec() == QDialog::Accepted && dialog.text() != now) setType(typed, dialog.text());
}

void DecompilerTool::typesDialog()
{
    if (!ws_.isOpen()) return;
    const uint64_t near = function_.lines.isEmpty() ? address_ : module_.base + function_.start;
    const auto check = [&](const QString& text, bool* valid) {
        const QJsonObject answer = quick().check(near, {{"types", text}});
        const QString error = answer.value("error").toString();
        *valid = error.isEmpty();
        if (!*valid) return tr("Ligne %1 : %2").arg(answer.value("line").toInt()).arg(decompilerMistake(error));
        QStringList sizes;
        for (const QJsonValue& v : answer.value("defined").toArray()) sizes << tr("%1 : %2 octets").arg(v.toArray().at(0).toString()).arg(v.toArray().at(1).toInt());
        return sizes.join(QStringLiteral("  ·  "));
    };
    TypeEditor dialog(tr("Types du programme"),
                      tr("Structures, unions, énumérations, typedef et prototypes, en C. Exemple : struct Joueur { char nom[16]; int vie; struct Joueur *suivant; };"),
                      ws_.programTypes(), true, check, this);
    if (dialog.exec() == QDialog::Accepted) ws_.setProgramTypes(dialog.text());
}

// Les accès faits à travers un pointeur donnent les champs ; la structure rejoint les types du programme, où elle se
// complète à la main.
void DecompilerTool::createStructure(const DecompiledToken& token)
{
    const DecompiledToken typed = token;
    bool ok = false;
    const QString name = QInputDialog::getText(this, tr("Créer une structure"), tr("Nom de la structure désignée par %1 :").arg(displayed(typed)), QLineEdit::Normal,
                                               QStringLiteral("Structure_%1").arg(function_.start, 0, 16), &ok).trimmed();
    static const QRegularExpression identifier(QStringLiteral("^[A-Za-z_]\\w*$"));
    if (!ok || !identifier.match(name).hasMatch()) return;
    if (const QString error = makeStructure(typed, name); !error.isEmpty()) QMessageBox::information(this, tr("Créer une structure"), error);
}

QString DecompilerTool::makeStructure(const DecompiledToken& token, const QString& name)
{
    const uint64_t self = module_.base + function_.start;
    QString error;
    const QString text = quick().structure(self, token.place, name, &error);
    if (text.isEmpty()) return tr("Structure impossible à déduire : %1.").arg(error);
    const QString all = ws_.programTypes().isEmpty() ? text : ws_.programTypes() + QStringLiteral("\n\n") + text;
    if (const QString refused = quick().check(self, {{"types", all}}).value("error").toString(); !refused.isEmpty()) return decompilerMistake(refused);
    QString type = name + QStringLiteral(" *");
    if (token.argument >= 0) { // le prototype, avec ce seul argument changé
        const qsizetype open = function_.prototype.indexOf(QLatin1Char('('));
        QStringList arguments{QString()};
        int depth = 0; // les virgules d'un pointeur de fonction ne séparent pas les arguments
        for (const QChar c : function_.prototype.mid(open + 1).chopped(1)) {
            if (c == QLatin1Char('(')) ++depth;
            if (c == QLatin1Char(')')) --depth;
            if (c == QLatin1Char(',') && !depth) arguments << QString();
            else arguments.last() += c;
        }
        for (QString& a : arguments) a = a.trimmed();
        if (token.argument >= arguments.size()) return tr("prototype inattendu : %1").arg(function_.prototype);
        arguments[token.argument] = type + token.text;
        type = function_.prototype.left(open + 1) + arguments.join(QStringLiteral(", ")) + QLatin1Char(')');
    }
    const DecompiledToken typed = token;
    ws_.setProgramTypes(all);
    setType(typed, type);
    return {};
}

QString DecompilerTool::localValue(const DecompiledToken& token) const
{
    if (!ws_.stopped()) return {};
    const auto regs = ws_.debugger()->registers(ws_.debugger()->currentThread());
    if (!regs || regs->rip < module_.base || !function_.contains(regs->rip - module_.base)) return {};
    const uint64_t start = module_.base + function_.start;
    // Un registre d'argument peut être réutilisé dès la deuxième instruction.
    if (regs->rip == start && token.argument >= 0 && !token.entryRegister.isEmpty()) {
        const auto symbols = registerSymbols(*regs);
        if (const auto it = symbols.find(token.entryRegister.toLower().toStdString()); it != symbols.end())
            return WatchEvaluator(ws_).valueAt(start, 0, token.type, token.byteSize, &it->second);
    }
    const auto frames = callStack(ws_.process(), ws_.symbols(), *regs);
    const auto values = readFrameVariables(ws_.process(), ws_.sources(), frames, *regs, ws_.debugger()->xmm(ws_.debugger()->currentThread()), 1);
    // Le premier cadre documenté peut être l'appelant. Ne pas lui emprunter un homonyme.
    if (!values.empty() && values.front().frame == 0) {
        const VariableValue* found = nullptr;
        for (const auto& v : values.front().variables) {
            if (QString::fromStdString(v.var.name) != token.text || (token.argument >= 0 && !v.var.parameter)) continue;
            if (found) return {}; // noms masqués
            found = &v;
        }
        if (found) {
            if (found->state == VariableValue::State::Value) return found->value;
            if (found->address)
                return WatchEvaluator(ws_).valueAt(start, *found->address, QString::fromStdString(found->var.type),
                                                   found->var.size * std::max(1u, found->var.count));
            return {};
        }
    }
    // Sans nom de débogage, Ghidra situe les emplacements fixes par rapport à la pile à l'entrée.
    if (!token.place.startsWith(QLatin1String("s:stack:")) || !token.byteSize) return {};
    bool ok = false;
    const uint64_t offset = token.place.section(':', 2, 2).toULongLong(&ok, 16);
    if (!ok) return {};
    const bool wide = ws_.process().codeIs64(start);
    uint64_t entrySp = regs->rsp;
    if (regs->rip != start) {
        if (frames.size() < 2 || !frames[1].stackSlot || frames[1].callTarget != start) return {};
        entrySp = frames[1].stackSlot;
    } else if (token.argument < 0) return {};
    const uint64_t address = wide ? entrySp + offset : uint32_t(entrySp + offset);
    return WatchEvaluator(ws_).valueAt(start, address, token.type, token.byteSize);
}

QString DecompilerTool::tooltip(const DecompiledToken& token) const
{
    auto withValue = [&](const QString& value) {
        QString label = QStringLiteral("%1 <b>%2</b>").arg(token.type.toHtmlEscaped(), displayed(token).toHtmlEscaped());
        if (!value.isEmpty()) label += QStringLiteral(" = <b>%1</b>").arg(value.toHtmlEscaped());
        else if (ws_.stopped()) label += QStringLiteral(" ") + tr("(indisponible ici)");
        return label;
    };
    if (token.local) return withValue(localValue(token));
    if (!token.target) return {};
    const uint64_t at = module_.base + *token.target;
    QString preview = previewAddress(ws_.process(), ws_.symbols(), [this](uint64_t a) { return ws_.analysis(a); }, at, ws_.process().is64Bit());
    if (ws_.stopped() && !token.function && token.kind == DecompiledToken::Global) {
        QString type = token.type;
        uint32_t size = token.byteSize;
        if (const auto global = ws_.sources()->globalInfo(at); global && uint64_t(global->place) == at) {
            type = QString::fromStdString(global->type);
            size = global->size;
        }
        const QString value = WatchEvaluator(ws_).valueAt(at, at, type, size);
        if (!value.isEmpty()) preview.prepend(withValue(value) + QStringLiteral("<br>"));
    }
    return preview;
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
        if (t && key->modifiers() == Qt::NoModifier && key->key() == Qt::Key_Y) {
            typeDialog(*t);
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
    if (typeable(token)) {
        const bool function = token.function || token.argument >= 0;
        m.addAction(function ? tr("Prototype…") : tr("Type de %1…").arg(displayed(token)), this, [&] { typeDialog(token); })->setShortcut(Qt::Key_Y);
        if (token.local && !token.place.isEmpty()) m.addAction(tr("Créer une structure d'après l'usage de %1…").arg(displayed(token)), this, [&] { createStructure(token); });
    }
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
