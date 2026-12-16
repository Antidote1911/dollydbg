#include "processtools.h"

#include "process.hpp"
#include "theme.h"
#include "types.hpp"
#include "workspace.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QRegularExpression>
#include <QTableWidget>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <functional>
#include <map>
#include <memory>

using namespace cm;

namespace {
QTableWidget* makeTable(const QStringList& headers)
{
    auto* t = new QTableWidget(0, headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->verticalHeader()->hide();
    t->verticalHeader()->setDefaultSectionSize(20);
    t->horizontalHeader()->setStretchLastSection(true);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setAlternatingRowColors(true);
    t->setWordWrap(false);
    t->setSortingEnabled(true);
    t->sortByColumn(0, Qt::AscendingOrder);
    t->setContextMenuPolicy(Qt::CustomContextMenu);
    return t;
}

// Cellule triée sur sa valeur, pas sur son texte (« 4 Kio » avant « 136 Kio »).
class NumberItem : public QTableWidgetItem {
public:
    NumberItem(const QString& text, uint64_t value) : QTableWidgetItem(text)
    {
        setData(Qt::UserRole, QVariant::fromValue<qulonglong>(value));
        setFont(theme::monospaceFont());
    }
    bool operator<(const QTableWidgetItem& other) const override
    {
        return data(Qt::UserRole).toULongLong() < other.data(Qt::UserRole).toULongLong();
    }
};

QTableWidgetItem* textItem(const QString& text)
{
    auto* it = new QTableWidgetItem(text);
    it->setFont(theme::monospaceFont());
    it->setToolTip(text);
    return it;
}

QTableWidgetItem* addrItem(uint64_t a) { return new NumberItem(QString::fromStdString(hexAddress(a)).rightJustified(12, '0'), a); }

// Chemin trop long : la fin reste lisible, c'est là qu'est le nom du fichier.
class PathDelegate : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

protected:
    void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override
    {
        QStyledItemDelegate::initStyleOption(option, index);
        option->textElideMode = Qt::ElideLeft;
    }
};

// Liste tirée du processus, tenue à jour : à chaque arrêt, quand elle devient visible, et de temps en temps
// pendant l'exécution (bibliothèques chargées, mémoire allouée). 'signature' : contenu actuel, pour ne refaire
// les lignes que s'il a changé ; la ligne choisie et le défilement sont gardés.
class LiveList : public QObject {
public:
    LiveList(Workspace& ws, QTableWidget* table, std::function<QByteArray()> signature, std::function<void()> fill)
        : QObject(table), table_(table), signature_(std::move(signature)), fill_(std::move(fill))
    {
        connect(&ws, &Workspace::processChanged, this, [this] { update(true); });
        connect(&ws, &Workspace::stopStateChanged, this, [this] { update(); });
        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, [this] { update(); });
        timer->start(2000);
        table->installEventFilter(this);
    }
    void update(bool always = false)
    {
        if (!always && !table_->isVisible()) return;
        const QByteArray now = signature_();
        if (now == shown_) return;
        shown_ = now;
        const auto* current = table_->item(table_->currentRow(), 0);
        const QVariant key = current ? current->data(Qt::UserRole) : QVariant();
        const int scroll = table_->verticalScrollBar()->value();
        table_->setSortingEnabled(false);
        table_->setRowCount(0);
        fill_();
        table_->setSortingEnabled(true);
        if (key.isValid())
            for (int r = 0; r < table_->rowCount(); ++r)
                if (table_->item(r, 0)->data(Qt::UserRole) == key) table_->setCurrentCell(r, 0);
        table_->verticalScrollBar()->setValue(scroll);
        if (filter) filter();
    }
    std::function<void()> filter; // lignes nouvelles : le filtre s'y applique aussi

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::Show) QTimer::singleShot(0, this, [this] { update(); });
        return QObject::eventFilter(watched, event);
    }

private:
    QTableWidget* table_;
    std::function<QByteArray()> signature_;
    std::function<void()> fill_;
    QByteArray shown_;
};

QString sizeText(uint64_t size)
{
    if (size >= (1ull << 20)) return QObject::tr("%1 Mio").arg(double(size) / (1 << 20), 0, 'f', 1);
    return QObject::tr("%1 Kio").arg(size / 1024);
}

// Filtre au-dessus d'une table : masque les lignes qui ne contiennent pas le texte.
QWidget* withFilter(QTableWidget* t, const QString& placeholder, LiveList* live)
{
    auto* w = new QWidget;
    auto* l = new QVBoxLayout(w);
    l->setContentsMargins(0, 0, 0, 0);
    l->setSpacing(0);
    auto* bar = new QWidget;
    bar->setObjectName("ToolBarStrip");
    bar->setAttribute(Qt::WA_StyledBackground);
    auto* bl = new QVBoxLayout(bar);
    bl->setContentsMargins(6, 4, 6, 4);
    auto* f = new QLineEdit;
    f->setPlaceholderText(placeholder);
    f->setClearButtonEnabled(true);
    bl->addWidget(f);
    l->addWidget(bar);
    l->addWidget(t, 1);
    auto apply = [t, f] {
        const QString text = f->text();
        for (int r = 0; r < t->rowCount(); ++r) {
            bool match = text.isEmpty();
            for (int c = 0; c < t->columnCount() && !match; ++c)
                if (auto* it = t->item(r, c)) match = it->text().contains(text, Qt::CaseInsensitive);
            t->setRowHidden(r, !match);
        }
    };
    QObject::connect(f, &QLineEdit::textChanged, t, apply);
    live->filter = apply;
    return w;
}
} // namespace

QWidget* createModulesTool(Workspace& ws)
{
    auto* t = makeTable({QObject::tr("Base"), QObject::tr("Fin"), QObject::tr("Taille"), QObject::tr("Nom"), QObject::tr("Chemin")});
    t->horizontalHeader()->resizeSection(0, 120);
    t->horizontalHeader()->resizeSection(1, 120);
    t->horizontalHeader()->resizeSection(2, 80);
    t->horizontalHeader()->resizeSection(3, 200);
    t->setItemDelegateForColumn(4, new PathDelegate(t));
    auto signature = [&ws] {
        QByteArray s;
        if (ws.isOpen())
            for (auto& m : ws.process().modules(true)) s += QByteArray::number(qulonglong(m.base), 16) + ' ' + QByteArray::number(qulonglong(m.size), 16) + ' ' + QByteArray::fromStdString(m.name) + '\n';
        return s;
    };
    auto fill = [t, &ws] {
        if (ws.isOpen())
            for (auto& m : ws.process().modules(true)) {
                const int row = t->rowCount();
                t->insertRow(row);
                t->setItem(row, 0, addrItem(m.base));
                t->setItem(row, 1, addrItem(m.end()));
                t->setItem(row, 2, new NumberItem(sizeText(m.size), m.size));
                t->setItem(row, 3, textItem(QString::fromStdString(m.name)));
                t->setItem(row, 4, textItem(QString::fromStdString(m.path)));
            }
    };
    auto* live = new LiveList(ws, t, signature, fill);
    auto base = [t](int row) { return t->item(row, 0)->data(Qt::UserRole).toULongLong(); };
    QObject::connect(t, &QTableWidget::cellDoubleClicked, t, [&ws, base](int row, int) { emit ws.codeRequested(base(row)); });
    QObject::connect(t, &QTableWidget::customContextMenuRequested, t, [t, &ws, base, live](const QPoint& pos) {
        QMenu m;
        const int row = t->rowAt(pos.y());
        if (row >= 0) {
            const uint64_t a = base(row);
            m.addAction(theme::icon("cpu"), QObject::tr("Désassembler"), &ws, [&ws, a] { emit ws.codeRequested(a); });
            m.addAction(theme::icon("hex"), QObject::tr("Afficher en hexa"), &ws, [&ws, a] { emit ws.dataRequested(a); });
            m.addSeparator();
        }
        m.addAction(theme::icon("refresh"), QObject::tr("Rafraîchir"), t, [live] { live->update(); });
        m.exec(t->viewport()->mapToGlobal(pos));
    });
    return withFilter(t, QObject::tr("Filtrer les modules…"), live);
}

QWidget* createMemoryMapTool(Workspace& ws)
{
    auto* t = makeTable({QObject::tr("Début"), QObject::tr("Fin"), QObject::tr("Taille"), QObject::tr("Droits"), QObject::tr("Contenu")});
    t->horizontalHeader()->resizeSection(0, 120);
    t->horizontalHeader()->resizeSection(1, 120);
    t->horizontalHeader()->resizeSection(2, 80);
    t->horizontalHeader()->resizeSection(3, 64);
    t->setItemDelegateForColumn(4, new PathDelegate(t));
    auto signature = [&ws] {
        QByteArray s;
        if (ws.isOpen())
            for (auto& r : ws.process().regions())
                s += QByteArray::number(qulonglong(r.base), 16) + ' ' + QByteArray::number(qulonglong(r.size), 16) + ' ' +
                     char('0' + (r.readable | r.writable << 1 | r.executable << 2 | r.shared << 3)) + QByteArray::fromStdString(r.file) + '\n';
        return s;
    };
    auto fill = [t, &ws] {
        if (ws.isOpen())
            for (auto& r : ws.process().regions()) {
                const int row = t->rowCount();
                t->insertRow(row);
                t->setItem(row, 0, addrItem(r.base));
                t->setItem(row, 1, addrItem(r.end()));
                t->setItem(row, 2, new NumberItem(sizeText(r.size), r.size));
                auto* rights = new QTableWidgetItem(QStringLiteral("%1%2%3%4")
                                                        .arg(r.readable ? "r" : "-", r.writable ? "w" : "-", r.executable ? "x" : "-",
                                                             r.shared ? "s" : "p"));
                rights->setFont(theme::monospaceFont());
                if (r.executable) rights->setForeground(theme::code::Jump);
                t->setItem(row, 3, rights);
                t->setItem(row, 4, textItem(QString::fromStdString(r.file)));
            }
    };
    auto* live = new LiveList(ws, t, signature, fill);
    auto base = [t](int row) { return t->item(row, 0)->data(Qt::UserRole).toULongLong(); };
    QObject::connect(t, &QTableWidget::cellDoubleClicked, t, [&ws, base](int row, int) { emit ws.dataRequested(base(row)); });
    QObject::connect(t, &QTableWidget::customContextMenuRequested, t, [t, &ws, base, live](const QPoint& pos) {
        QMenu m;
        const int row = t->rowAt(pos.y());
        if (row >= 0) {
            const uint64_t a = base(row);
            m.addAction(theme::icon("hex"), QObject::tr("Afficher en hexa"), &ws, [&ws, a] { emit ws.dataRequested(a); });
            m.addAction(theme::icon("cpu"), QObject::tr("Désassembler"), &ws, [&ws, a] { emit ws.codeRequested(a); });
            m.addSeparator();
        }
        m.addAction(theme::icon("refresh"), QObject::tr("Rafraîchir"), t, [live] { live->update(); });
        m.exec(t->viewport()->mapToGlobal(pos));
    });
    return withFilter(t, QObject::tr("Filtrer : adresse, droits (rwx), fichier…"), live);
}

// Lignes du journal identiques une fois l'heure retirée, comptées (points d'arrêt journal : « cas 3 » passé
// 120 fois, première fois à 02:04:18). 'lines' : texte brut du journal, une entrée par ligne.
static void showLogGroups(QWidget* parent, Workspace& ws, const QStringList& lines)
{
    struct Group {
        int count = 0;
        QString first;
    };
    std::map<QString, Group> groups;
    static const QRegularExpression time(QStringLiteral("^(\\d\\d:\\d\\d:\\d\\d)\\s+"));
    int total = 0;
    for (const QString& line : lines) {
        if (line.trimmed().isEmpty()) continue;
        ++total;
        const auto m = time.match(line);
        const QString text = m.hasMatch() ? line.mid(m.capturedLength()) : line;
        Group& g = groups[text];
        if (!g.count++) g.first = m.hasMatch() ? m.captured(1) : QString();
    }
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("Lignes du journal regroupées"));
    dlg.resize(720, 480);
    auto* lay = new QVBoxLayout(&dlg);
    lay->addWidget(new QLabel(QObject::tr("%1 ligne(s) distincte(s) sur %2.").arg(groups.size()).arg(total)));
    auto* table = makeTable({QObject::tr("Nombre"), QObject::tr("Première fois"), QObject::tr("Ligne")});
    table->setAccessibleName(QObject::tr("Lignes du journal regroupées"));
    table->setFont(theme::monospaceFont());
    table->setSortingEnabled(false); // trié pendant le remplissage, une ligne changerait de place en cours de route
    table->setRowCount(static_cast<int>(groups.size()));
    int row = 0;
    for (const auto& [text, g] : groups) {
        auto* count = new QTableWidgetItem;
        count->setData(Qt::DisplayRole, g.count);
        count->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        table->setItem(row, 0, count);
        table->setItem(row, 1, new QTableWidgetItem(g.first));
        table->setItem(row, 2, new QTableWidgetItem(text));
        ++row;
    }
    table->setSortingEnabled(true);
    table->sortByColumn(0, Qt::DescendingOrder);
    table->resizeColumnToContents(0);
    table->resizeColumnToContents(1);
    // Ligne « cas 3 → 55C4341E4960 » (point d'arrêt journal d'un répartiteur) : double-clic, graphe à ce bloc.
    auto destination = [table](int row) -> std::optional<uint64_t> {
        static const QRegularExpression arrow(QStringLiteral("\u2192\\s*(?:0x)?([0-9A-Fa-f]{4,16})\\b"));
        const auto* it = table->item(row, 2);
        const auto m = it ? arrow.match(it->text()) : QRegularExpressionMatch();
        if (!m.hasMatch()) return std::nullopt;
        return m.captured(1).toULongLong(nullptr, 16);
    };
    QObject::connect(table, &QTableWidget::cellDoubleClicked, &dlg, [&ws, destination](int row, int) {
        if (auto a = destination(row)) emit ws.graphRequested(*a);
    });
    table->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(table, &QWidget::customContextMenuRequested, &dlg, [&ws, table, destination](const QPoint& pos) {
        const auto a = destination(table->rowAt(pos.y()));
        if (!a) return;
        QMenu m(table);
        m.addAction(QObject::tr("Afficher le bloc dans le graphe"), table, [&ws, a] { emit ws.graphRequested(*a); });
        m.addAction(QObject::tr("Afficher dans le CPU"), table, [&ws, a] { emit ws.codeRequested(*a); });
        m.exec(table->viewport()->mapToGlobal(pos));
    });
    lay->addWidget(new QLabel(QObject::tr("Double-clic sur une ligne « … → adresse » : le graphe à ce bloc.")));
    lay->addWidget(table, 1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    lay->addWidget(buttons);
    dlg.exec();
}

QWidget* createLogTool(Workspace& ws)
{
    auto* log = new QPlainTextEdit;
    log->setReadOnly(true);
    log->setFont(theme::monospaceFont());
    log->setMaximumBlockCount(5000);
    log->setPlainText(ws.eventHistory().join(QLatin1Char('\n')));
    QTextCursor cursor = log->textCursor();
    cursor.movePosition(QTextCursor::End);
    log->setTextCursor(cursor);
    QObject::connect(&ws, &Workspace::logMessage, log, &QPlainTextEdit::appendPlainText);
    // Menu : celui du texte, plus le regroupement des lignes (de la sélection, ou de tout le journal).
    log->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(log, &QWidget::customContextMenuRequested, log, [log, &ws](const QPoint& pos) {
        std::unique_ptr<QMenu> menu(log->createStandardContextMenu(pos));
        menu->addSeparator();
        const bool selection = log->textCursor().hasSelection();
        menu->addAction(selection ? QObject::tr("Regrouper les lignes identiques de la sélection…") : QObject::tr("Regrouper les lignes identiques…"),
                        log, [log, selection, &ws] {
                            QString text = selection ? log->textCursor().selectedText() : log->toPlainText();
                            text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
                            showLogGroups(log, ws, text.split(QLatin1Char('\n')));
                        });
        menu->addAction(QObject::tr("Effacer le journal"), log, &QPlainTextEdit::clear);
        menu->exec(log->viewport()->mapToGlobal(pos));
    });
    return log;
}

// Sorties standard et d'erreur du programme lancé (Linux), vidées à chaque lancement.
QWidget* createOutputTool(Workspace& ws)
{
    auto* out = new QPlainTextEdit;
    out->setReadOnly(true);
    out->setFont(theme::monospaceFont());
    out->setMaximumBlockCount(20000);
    out->setPlaceholderText(QObject::tr("Sorties standard et d'erreur du programme lancé (Linux) : elles s'affichent ici."));
    out->setPlainText(ws.programOutputText());
    auto append = [out](const QString& text) {
        // Ajout à la fin sans déplacer la sélection de l'utilisateur ; défilement suivi s'il était en bas.
        QScrollBar* bar = out->verticalScrollBar();
        const bool atEnd = bar->value() == bar->maximum();
        QTextCursor c(out->document());
        c.movePosition(QTextCursor::End);
        c.insertText(text);
        if (atEnd) bar->setValue(bar->maximum());
    };
    QObject::connect(&ws, &Workspace::programOutput, out, append);
    QObject::connect(&ws, &Workspace::programOutputCleared, out, &QPlainTextEdit::clear);
    out->setContextMenuPolicy(Qt::CustomContextMenu);
    QObject::connect(out, &QWidget::customContextMenuRequested, out, [out](const QPoint& pos) {
        std::unique_ptr<QMenu> menu(out->createStandardContextMenu(pos));
        menu->addSeparator();
        menu->addAction(QObject::tr("Effacer"), out, &QPlainTextEdit::clear);
        menu->exec(out->viewport()->mapToGlobal(pos));
    });
    return out;
}
