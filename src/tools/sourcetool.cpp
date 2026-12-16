#include "sourcetool.h"

#include "callstack.hpp"
#include "debugger.hpp"
#include "process.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"
#include "workspace.h"

#include <QComboBox>
#include <QCoreApplication>
#include <QCompleter>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QSyntaxHighlighter>
#include <QTextBlock>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>

using namespace cm;

namespace {
// Coloration commune au C, au C++, au Rust, au Pascal et à leurs voisins : mots-clés, textes, nombres, commentaires.
class SourceHighlighter : public QSyntaxHighlighter {
public:
    using QSyntaxHighlighter::QSyntaxHighlighter;

protected:
    void highlightBlock(const QString& line) override
    {
        static const QSet<QString> keywords = [] {
            const QString words = QStringLiteral(
                "alignas alignof as asm async auto await bool break case catch char char8_t char16_t char32_t class co_await co_return co_yield concept const "
                "const_cast consteval constexpr constinit continue crate decltype default delete do double dyn dynamic_cast else enum explicit export extern false "
                "float fn for friend goto if impl in inline int let long loop match mod move mut mutable namespace new noexcept nullptr operator override private "
                "protected pub public ref register reinterpret_cast requires return self Self short signed sizeof static static_assert static_cast struct super "
                "switch template this thread_local throw trait true try type typedef typeid typename union unsafe unsigned use using virtual void volatile "
                "wchar_t where while NULL");
            const QStringList list = words.split(QLatin1Char(' '));
            return QSet<QString>(list.cbegin(), list.cend());
        }();
        auto color = [this](qsizetype from, qsizetype length, const QColor& c) { setFormat(static_cast<int>(from), static_cast<int>(length), c); };
        setCurrentBlockState(0);
        qsizetype i = 0;
        const qsizetype n = line.size();
        if (previousBlockState() == 1) { // dans un commentaire /* … */
            const qsizetype end = line.indexOf(QLatin1String("*/"));
            color(0, end < 0 ? n : end + 2, theme::code::Note);
            if (end < 0) return setCurrentBlockState(1);
            i = end + 2;
        } else if (line.trimmed().startsWith(QLatin1Char('#'))) { // directive ; attribut en Rust
            qsizetype end = line.indexOf(QLatin1Char('#')) + 1;
            while (end < n && (line[end].isSpace() || line[end].isLetter())) ++end;
            color(0, end, theme::code::Jump);
            i = end;
        }
        while (i < n) {
            const QChar c = line[i];
            if (c == QLatin1Char('/') && i + 1 < n && line[i + 1] == QLatin1Char('/')) return color(i, n - i, theme::code::Note);
            if (c == QLatin1Char('/') && i + 1 < n && line[i + 1] == QLatin1Char('*')) {
                const qsizetype end = line.indexOf(QLatin1String("*/"), i + 2);
                color(i, end < 0 ? n - i : end + 2 - i, theme::code::Note);
                if (end < 0) return setCurrentBlockState(1);
                i = end + 2;
            } else if (c == QLatin1Char('"') || c == QLatin1Char('\'')) {
                qsizetype end = i + 1;
                while (end < n && line[end] != c) end += line[end] == QLatin1Char('\\') ? 2 : 1;
                // « 'a » en Rust est une durée de vie, pas un caractère : l'apostrophe ne se referme pas.
                if (end >= n && c == QLatin1Char('\'')) {
                    ++i;
                    continue;
                }
                end = std::min(end + 1, n);
                color(i, end - i, theme::code::Address);
                i = end;
            } else if (c.isDigit()) {
                qsizetype end = i + 1;
                while (end < n && (line[end].isLetterOrNumber() || line[end] == QLatin1Char('.') || line[end] == QLatin1Char('\''))) ++end;
                color(i, end - i, theme::code::Patch);
                i = end;
            } else if (c.isLetter() || c == QLatin1Char('_')) {
                qsizetype end = i + 1;
                while (end < n && (line[end].isLetterOrNumber() || line[end] == QLatin1Char('_'))) ++end;
                if (keywords.contains(line.mid(i, end - i))) color(i, end - i, theme::code::Jump);
                else if (end < n && line[end] == QLatin1Char('(')) color(i, end - i, theme::code::Call);
                i = end;
            } else {
                ++i;
            }
        }
    }
};
} // namespace

// Texte en lecture seule, avec une marge : numéros de ligne, points d'arrêt, flèche de l'instruction courante.
class SourceText : public QPlainTextEdit {
public:
    std::function<void(int)> marginClicked; // ligne, à partir de 1
    QSet<int> code, breakpoints;            // lignes qui ont du code, lignes arrêtées
    int current = 0;
    bool caller = false;

    SourceText()
    {
        setObjectName(QStringLiteral("sourceText"));
        setReadOnly(true);
        setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        setLineWrapMode(NoWrap);
        setFont(theme::monospaceFont());
        setFrameShape(NoFrame);
        setTabStopDistance(4 * fontMetrics().horizontalAdvance(QLatin1Char(' ')));
        margin_ = new Margin(this);
        new SourceHighlighter(document());
        connect(this, &QPlainTextEdit::blockCountChanged, this, [this] { layoutMargin(); });
        connect(this, &QPlainTextEdit::updateRequest, this, [this](const QRect& r, int dy) {
            if (dy) margin_->scroll(0, dy);
            else margin_->update(0, r.y(), margin_->width(), r.height());
        });
        layoutMargin();
    }
    void refreshMargin() { margin_->update(); }
    QWidget* margin() const { return margin_; }
    QRect marginRow(int line) const // pour les tests : place d'une ligne visible
    {
        const QTextBlock b = document()->findBlockByNumber(line - 1);
        return blockBoundingGeometry(b).translated(contentOffset()).toRect().intersected(QRect(0, 0, 1 << 20, 1 << 20));
    }

protected:
    void resizeEvent(QResizeEvent* e) override
    {
        QPlainTextEdit::resizeEvent(e);
        layoutMargin();
    }
    void changeEvent(QEvent* e) override
    {
        QPlainTextEdit::changeEvent(e);
        if (e->type() == QEvent::FontChange && margin_) layoutMargin();
    }

private:
    class Margin : public QWidget {
    public:
        explicit Margin(SourceText* t) : QWidget(t), text(t)
        {
            setObjectName(QStringLiteral("sourceMargin"));
            setCursor(Qt::PointingHandCursor);
            setToolTip(QCoreApplication::translate("SourceTool", "Clic : poser ou retirer un point d'arrêt. Les lignes sans code ont un numéro gris."));
        }
        void paintEvent(QPaintEvent* e) override { text->paintMargin(e); }
        void mousePressEvent(QMouseEvent* e) override
        {
            if (e->button() != Qt::LeftButton) return;
            const int line = text->cursorForPosition(QPoint(0, e->position().toPoint().y())).blockNumber() + 1;
            if (text->marginClicked) text->marginClicked(line);
        }
        SourceText* text;
    };
    void layoutMargin()
    {
        const int digits = std::max<int>(3, static_cast<int>(QString::number(blockCount()).size()));
        const int width = fontMetrics().height() + 8 + digits * fontMetrics().horizontalAdvance(QLatin1Char('9')) + 8;
        setViewportMargins(width, 0, 0, 0);
        const QRect r = contentsRect();
        margin_->setGeometry(r.left(), r.top(), width, r.height());
    }
    void paintMargin(QPaintEvent* e)
    {
        QPainter p(margin_);
        p.fillRect(e->rect(), theme::surfaces().PanelAlt);
        p.setFont(font());
        p.setRenderHint(QPainter::Antialiasing);
        const int h = fontMetrics().height(), width = margin_->width();
        for (QTextBlock b = firstVisibleBlock(); b.isValid(); b = b.next()) {
            const QRectF r = blockBoundingGeometry(b).translated(contentOffset());
            if (r.top() > e->rect().bottom()) break;
            const int line = b.blockNumber() + 1;
            p.setPen(code.contains(line) ? theme::surfaces().Text : theme::surfaces().TextFaint);
            p.drawText(QRectF(0, r.top(), width - 8, h), Qt::AlignRight | Qt::AlignVCenter, QString::number(line));
            const QRectF mark(4, r.top() + (h - h * 0.62) / 2, h * 0.62, h * 0.62);
            p.setPen(Qt::NoPen);
            if (breakpoints.contains(line)) {
                p.setBrush(theme::Bad);
                p.drawEllipse(mark);
            }
            if (line == current) {
                p.setBrush(caller ? theme::surfaces().TextDim : theme::Accent);
                const QRectF a = mark.adjusted(mark.width() * 0.25, mark.height() * 0.12, 0, -mark.height() * 0.12);
                p.drawPolygon(QPolygonF({a.topLeft(), QPointF(a.right(), a.center().y()), a.bottomLeft()}));
            }
        }
    }
    Margin* margin_ = nullptr;
};

SourceTool::SourceTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* strip = new QWidget;
    strip->setObjectName("ToolBarStrip");
    strip->setAttribute(Qt::WA_StyledBackground);
    auto* bar = new QHBoxLayout(strip);
    bar->setContentsMargins(6, 4, 8, 4);
    bar->setSpacing(6);
    files_ = new QComboBox;
    files_->setObjectName(QStringLiteral("sourceFiles"));
    files_->setEditable(true);
    files_->setInsertPolicy(QComboBox::NoInsert);
    files_->lineEdit()->setPlaceholderText(tr("Fichier source"));
    files_->setAccessibleName(tr("Fichier source"));
    files_->completer()->setCompletionMode(QCompleter::PopupCompletion);
    files_->completer()->setFilterMode(Qt::MatchContains);
    files_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    files_->setMinimumContentsLength(12);
    note_ = new QLabel;
    note_->setObjectName("Dim");
    bar->addWidget(files_, 1);
    bar->addWidget(note_);
    for (const bool into : {false, true}) {
        auto* b = theme::iconButton(into ? "stepInto" : "stepOver", into ? tr("Entrer dans la ligne de source (F11)") : tr("Ligne de source suivante (F10)"));
        b->setEnabled(false);
        connect(b, &QToolButton::clicked, this, [this, into] {
            QString err;
            if (!ws_.stepLine(into, &err)) note_->setText(tr("pas de source ici")), note_->setToolTip(err);
            emit ws_.debugStateChanged();
        });
        auto state = [this, b] { b->setEnabled(ws_.stopped()); };
        connect(&ws, &Workspace::debugStateChanged, b, state);
        connect(&ws, &Workspace::stopStateChanged, b, state);
        bar->addWidget(b);
    }
    lay->addWidget(strip);

    text_ = new SourceText;
    text_->setAccessibleName(tr("Code source"));
    text_->setContextMenuPolicy(Qt::CustomContextMenu);
    auto* page = new QWidget;
    auto* pageLay = new QVBoxLayout(page);
    pageLay->setContentsMargins(24, 16, 24, 16);
    pageLay->setSpacing(12);
    message_ = new QLabel;
    message_->setObjectName(QStringLiteral("sourceMessage"));
    message_->setAlignment(Qt::AlignCenter);
    message_->setWordWrap(true);
    message_->setStyleSheet(QStringLiteral("color: %1;").arg(theme::surfaces().TextDim.name()));
    locate_ = new QPushButton(tr("Indiquer où est ce fichier…"));
    pageLay->addStretch();
    pageLay->addWidget(message_);
    pageLay->addWidget(locate_, 0, Qt::AlignHCenter);
    pageLay->addStretch();
    pages_ = new QStackedWidget;
    pages_->addWidget(text_);
    pages_->addWidget(page);
    lay->addWidget(pages_, 1);
    showMessage({}, false);

    text_->marginClicked = [this](int line) { toggle(line); };
    connect(locate_, &QPushButton::clicked, this, &SourceTool::locate);
    connect(files_, &QComboBox::activated, this, [this](int i) {
        if (i >= 0) open(files_->itemData(i).toString(), module_);
        highlight();
    });
    // Ligne choisie : son code dans le CPU, sauf s'il y est déjà.
    connect(text_, &QPlainTextEdit::cursorPositionChanged, this, [this] {
        if (filling_ || text_->textCursor().hasSelection()) return;
        const int line = text_->textCursor().blockNumber() + 1;
        const auto* at = places(line);
        if (!at || lineOf(cursor_) == line) return;
        cursor_ = at->front();
        emit ws_.codeRevealRequested(cursor_);
        highlight();
    });
    connect(text_, &QWidget::customContextMenuRequested, this, &SourceTool::showMenu);
    connect(&ws, &Workspace::stopStateChanged, this, [this](bool, bool followIp) {
        if (!followIp) return;
        if (isVisible()) stopped();
        else dirty_ = true;
    });
    connect(&ws, &Workspace::debugStateChanged, this, [this] {
        if (ws_.stopped()) return;
        ip_.reset();
        highlight();
    });
    connect(&ws, &Workspace::codeCursorChanged, this, [this](uint64_t a) {
        if (a == cursor_) return;
        cursor_ = a;
        if (isVisible()) follow(a, false);
        else dirty_ = true;
    });
    connect(&ws, &Workspace::breakpointsChanged, this, &SourceTool::highlight);
    connect(&ws, &Workspace::sourcesMoved, this, [this] {
        const QString file = file_;
        file_.clear();
        if (!file.isEmpty()) open(file, module_);
        highlight();
    });
    connect(&ws, &Workspace::processChanged, this, [this] {
        file_.clear();
        code_.clear();
        module_ = 0;
        ip_.reset();
        cursor_ = 0;
        const QSignalBlocker block(files_);
        files_->clear();
        files_->clearEditText();
        note_->clear();
        showMessage(ws_.isOpen() ? tr("Le code source s'affichera ici dès que le programme sera arrêté dans du code qui en a.") : QString(), false);
        dirty_ = true;
    });
}

void SourceTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if (!dirty_) return;
    dirty_ = false;
    if (ws_.stopped()) stopped();
    const uint64_t at = ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress();
    // L'endroit que montre le CPU, s'il a un source, plutôt que l'instruction courante.
    if (ws_.isOpen() && (!ws_.stopped() || (at != cursor_ && ws_.sources()->lineAt(at)))) {
        cursor_ = at;
        follow(at, false);
    }
}

void SourceTool::stopped()
{
    ip_.reset();
    caller_ = false;
    if (!ws_.stopped()) return;
    const auto r = ws_.debugger()->registers(ws_.debugger()->currentThread());
    if (!r) return;
    if (ws_.sources()->lineAt(r->rip)) {
        ip_ = r->rip;
    } else {
        // Dans une bibliothèque : l'appel du programme qui y a mené.
        for (const CallFrame& f : callStack(ws_.process(), ws_.symbols(), *r))
            if (f.confirmed && f.address != r->rip && ws_.sources()->lineAt(f.address - 1)) {
                ip_ = f.address - 1;
                caller_ = true;
                break;
            }
    }
    cursor_ = r->rip;
    follow(ip_.value_or(r->rip), true);
}

void SourceTool::refreshFiles(uint64_t address)
{
    const auto module = ws_.process().moduleAt(address);
    if (!module || module->base == module_) return;
    const auto list = ws_.sources()->sourceFiles(address);
    if (list.empty()) return;
    module_ = module->base;
    const QSignalBlocker block(files_);
    files_->clear();
    for (const std::string& f : list) {
        const QString path = QString::fromStdString(f);
        files_->addItem(QFileInfo(QString(path).replace(QLatin1Char('\\'), QLatin1Char('/'))).fileName(), path);
        files_->setItemData(files_->count() - 1, path, Qt::ToolTipRole);
    }
    files_->model()->sort(0);
    files_->setCurrentIndex(files_->findData(file_));
}

void SourceTool::follow(uint64_t address, bool stop)
{
    if (!ws_.isOpen()) return;
    const auto line = ws_.sources()->lineAt(address);
    refreshFiles(address);
    if (!line) {
        // Ailleurs dans le CPU : le source reste où il est ; sans source du tout, dire pourquoi.
        if (file_.isEmpty())
            showMessage(module_ ? tr("Ce code n'a pas de ligne de source. Choisissez un fichier ci-dessus, ou une fonction du programme.")
                                : tr("Pas de code source connu ici : le programme a été compilé sans informations de débogage (option -g, ou fichier PDB à côté du .exe)."),
                        false);
        else if (stop) note_->setText(tr("arrêté hors du source"));
        highlight();
        return;
    }
    note_->setText(stop && caller_ ? tr("appel en cours") : QString());
    if (!open(QString::fromStdString(line->file), address)) return;
    const QTextBlock block = text_->document()->findBlockByNumber(static_cast<int>(line->line) - 1);
    if (block.isValid()) {
        filling_ = true;
        const QTextCursor c(block);
        const bool visible = text_->viewport()->rect().contains(text_->cursorRect(c));
        text_->setTextCursor(c);
        if (!visible) text_->centerCursor();
        filling_ = false;
    }
    highlight();
}

bool SourceTool::open(const QString& file, uint64_t address)
{
    if (file.isEmpty()) return false;
    if (file == file_) return pages_->currentWidget() == text_;
    file_ = file;
    {
        const QSignalBlocker block(files_);
        files_->setCurrentIndex(files_->findData(file));
        files_->setToolTip(file);
    }
    code_ = ws_.sources()->lineAddresses(address, file.toStdString());
    text_->code.clear();
    for (const auto& [line, at] : code_) text_->code.insert(static_cast<int>(line));
    const auto lines = ws_.sources()->fileText(file.toStdString());
    if (lines.empty()) {
        showMessage(tr("%1 est introuvable sur cet ordinateur.").arg(file), true);
        return false;
    }
    std::string joined;
    for (const std::string& l : lines) joined += l, joined += '\n';
    joined.pop_back();
    filling_ = true;
    text_->setPlainText(QString::fromUtf8(joined.c_str(), static_cast<qsizetype>(joined.size())));
    filling_ = false;
    pages_->setCurrentWidget(text_);
    return true;
}

void SourceTool::showMessage(const QString& text, bool canLocate)
{
    message_->setText(text);
    locate_->setVisible(canLocate);
    pages_->setCurrentIndex(1);
}

void SourceTool::locate()
{
    const QString name = QFileInfo(QString(file_).replace(QLatin1Char('\\'), QLatin1Char('/'))).fileName();
    const QString path = QFileDialog::getOpenFileName(this, tr("Où est %1 ?").arg(name), QString(), QStringLiteral("%1 (%1);;%2 (*)").arg(name, tr("Tous les fichiers")));
    if (path.isEmpty()) return;
    if (!ws_.relocateSource(file_, path)) QMessageBox::warning(this, tr("Code source"), tr("Ce n'est pas %1.").arg(name));
}

const std::vector<uint64_t>* SourceTool::places(int line) const
{
    const auto it = code_.find(static_cast<uint32_t>(line));
    return it == code_.end() ? nullptr : &it->second;
}

std::vector<uint64_t> SourceTool::entries(const std::vector<uint64_t>& places) const
{
    std::vector<uint64_t> out;
    QSet<uint64_t> functions;
    for (const uint64_t a : places) {
        const auto f = ws_.symbols()->lookup(a);
        const uint64_t start = f ? f->start : 0;
        if (functions.contains(start)) continue;
        functions.insert(start);
        out.push_back(a);
    }
    return out;
}

std::optional<int> SourceTool::lineOf(uint64_t address) const
{
    if (!address || file_.isEmpty()) return std::nullopt;
    const auto l = ws_.sources()->lineAt(address);
    if (!l || l->file != file_.toStdString()) return std::nullopt;
    return static_cast<int>(l->line);
}

void SourceTool::toggle(int line)
{
    // Ligne sans code (commentaire, accolade) : la prochaine qui en a.
    const auto it = code_.lower_bound(static_cast<uint32_t>(line));
    if (it == code_.end()) return;
    std::vector<uint64_t> set;
    for (const Breakpoint& b : ws_.debugger()->breakpoints())
        if (b.kind == WatchKind::Execute && lineOf(b.address) == static_cast<int>(it->first)) set.push_back(b.address);
    if (set.empty())
        for (const uint64_t a : entries(it->second))
            if (!ws_.toggleBreakpoint(a)) break;
    for (const uint64_t a : set) ws_.toggleBreakpoint(a);
}

void SourceTool::highlight()
{
    text_->breakpoints.clear();
    if (ws_.isOpen())
        for (const Breakpoint& b : ws_.debugger()->breakpoints())
            if (b.kind == WatchKind::Execute && b.enabled)
                if (const auto l = lineOf(b.address)) text_->breakpoints.insert(*l);
    text_->current = ip_ ? lineOf(*ip_).value_or(0) : 0;
    text_->caller = caller_;
    QList<QTextEdit::ExtraSelection> marks;
    auto mark = [&](int line, QColor color, int alpha) {
        if (!line) return;
        QTextEdit::ExtraSelection s;
        s.cursor = QTextCursor(text_->document()->findBlockByNumber(line - 1));
        color.setAlpha(alpha);
        s.format.setBackground(color);
        s.format.setProperty(QTextFormat::FullWidthSelection, true);
        marks << s;
    };
    for (const int line : std::as_const(text_->breakpoints)) mark(line, theme::code::Changed, 50);
    mark(text_->current, caller_ ? theme::surfaces().TextDim : theme::code::Jump, caller_ ? 60 : 80);
    if (const int selected = lineOf(cursor_).value_or(0); selected != text_->current) mark(selected, theme::surfaces().TextDim, 50);
    text_->setExtraSelections(marks);
    text_->refreshMargin();
}

void SourceTool::showMenu(const QPoint& pos)
{
    const int line = text_->cursorForPosition(pos).blockNumber() + 1;
    const auto* at = places(line);
    QMenu m(this);
    if (at) {
        m.addAction(theme::icon("breakpoint"), text_->breakpoints.contains(line) ? tr("Retirer le point d'arrêt") : tr("Point d'arrêt"), this, [this, line] { toggle(line); });
        if (ws_.stopped())
            m.addAction(tr("Exécuter jusqu'à cette ligne"), this, [this, list = entries(*at)] {
                if (!ws_.stopped()) return;
                // Plusieurs copies : celle de la fonction en cours.
                uint64_t a = list.front();
                const auto here = ip_ ? ws_.symbols()->lookup(*ip_) : std::nullopt;
                for (const uint64_t e : list)
                    if (const auto f = ws_.symbols()->lookup(e); f && here && f->start == here->start) a = e;
                ws_.debugger()->runTo(a);
                emit ws_.debugStateChanged();
            });
        m.addAction(tr("Afficher dans le CPU"), this, [this, a = at->front()] { emit ws_.codeRequested(a); });
        if (at->size() > 1) {
            // Boucle découpée, fonction intégrée à ses appelants : chaque endroit.
            QMenu* sub = m.addMenu(tr("Autres endroits de cette ligne"));
            for (size_t i = 1; i < std::min<size_t>(at->size(), 20); ++i) {
                const uint64_t a = (*at)[i];
                const auto f = ws_.symbols()->lookup(a);
                sub->addAction(QString::fromStdString(hexAddress(a)) + (f ? QStringLiteral("  %1+%2").arg(QString::fromStdString(f->shortName)).arg(f->offset, 0, 16) : QString()), this,
                               [this, a] { emit ws_.codeRequested(a); });
            }
        }
        m.addSeparator();
    }
    const QString word = [&] {
        QTextCursor c = text_->textCursor().hasSelection() ? text_->textCursor() : text_->cursorForPosition(pos);
        if (c.hasSelection()) return c.selectedText().trimmed();
        c.select(QTextCursor::WordUnderCursor);
        // « joueur->vie » : un clic sur « vie » prend tout ce qui y mène, un clic sur « joueur » seulement lui.
        static const QRegularExpression access(QStringLiteral("[A-Za-z_]\\w*(?:(?:->|\\.|::)[A-Za-z_]\\w*|\\[\\w+\\])*"));
        const int end = c.selectionEnd() - c.block().position();
        for (auto it = access.globalMatch(c.block().text()); it.hasNext();) {
            const auto m = it.next();
            if (c.hasSelection() && m.capturedStart() < end && end <= m.capturedEnd()) return c.block().text().mid(m.capturedStart(), end - m.capturedStart());
        }
        return c.selectedText().trimmed();
    }();
    static const QRegularExpression name(QStringLiteral("^[A-Za-z_*&(][^;={}\"']*$"));
    if (name.match(word).hasMatch())
        m.addAction(tr("Surveiller %1").arg(QString(word).replace(QLatin1Char('&'), QLatin1String("&&"))), this, [this, word] {
            // Le source compte en décimal, les expressions en hexadécimal.
            static const QRegularExpression index(QStringLiteral("\\[(\\d+)\\]"));
            ws_.addWatch(QString(word).replace(index, QStringLiteral("[#\\1]")));
            emit ws_.toolRequested(QStringLiteral("watches"));
        });
    m.addAction(theme::icon("copy"), tr("Copier"), text_, &QPlainTextEdit::copy)->setEnabled(text_->textCursor().hasSelection());
    m.exec(text_->viewport()->mapToGlobal(pos));
}
