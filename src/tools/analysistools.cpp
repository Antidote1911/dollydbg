#include "analysistools.h"

#include "analysis.hpp"
#include "disasm.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "style.h"
#include "theme.h"
#include "types.hpp"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

using namespace cm;

namespace {

constexpr int AddressRole = Qt::UserRole;
constexpr int SortRole = Qt::UserRole + 1;
constexpr int SearchRole = Qt::UserRole + 2; // texte cherché en plus de celui affiché (nom complet)

// Ligne triée selon SortRole quand il est renseigné (adresses, tailles, nombres).
class SortItem : public QTreeWidgetItem {
public:
    using QTreeWidgetItem::QTreeWidgetItem;
    bool operator<(const QTreeWidgetItem& o) const override
    {
        const int c = treeWidget() ? treeWidget()->sortColumn() : 0;
        const QVariant a = data(c, SortRole), b = o.data(c, SortRole);
        if (a.isValid() && b.isValid()) return a.toULongLong() < b.toULongLong();
        return text(c).compare(o.text(c), Qt::CaseInsensitive) < 0;
    }
};

QString hex(uint64_t v) { return QString::number(v, 16).toUpper(); }

QTreeWidget* makeList(const QStringList& headers)
{
    auto* t = new QTreeWidget;
    t->setRootIsDecorated(false);
    t->setUniformRowHeights(true);
    t->setAlternatingRowColors(true);
    t->setSortingEnabled(true);
    t->setHeaderLabels(headers);
    t->setSelectionMode(QAbstractItemView::ExtendedSelection);
    t->setContextMenuPolicy(Qt::CustomContextMenu);
    t->header()->setStretchLastSection(true);
    t->setFont(theme::monospaceFont());
    return t;
}

QWidget* stripWidget(QHBoxLayout*& l)
{
    auto* w = new QWidget;
    w->setObjectName("ToolBarStrip");
    w->setAttribute(Qt::WA_StyledBackground);
    l = new QHBoxLayout(w);
    l->setContentsMargins(6, 4, 6, 4);
    l->setSpacing(4);
    return w;
}

void filterList(QTreeWidget* list, const QString& text, QLabel* count)
{
    const QString f = text.trimmed();
    int shown = 0;
    for (int i = 0; i < list->topLevelItemCount(); ++i) {
        auto* it = list->topLevelItem(i);
        bool match = f.isEmpty();
        for (int c = 0; !match && c < list->columnCount(); ++c)
            match = it->text(c).contains(f, Qt::CaseInsensitive) || it->data(c, SearchRole).toString().contains(f, Qt::CaseInsensitive);
        it->setHidden(!match);
        shown += match;
    }
    if (count) count->setText(QObject::tr("%1 / %2").arg(shown).arg(list->topLevelItemCount()));
}

QString instructionText(Workspace& ws, uint64_t address)
{
    auto ins = disassembleOne(ws.process(), address);
    return ins ? QString::fromStdString(ins->text()) : QString();
}

} // namespace

QString codeLocation(Workspace& ws, uint64_t address)
{
    if (auto s = ws.symbols()->lookup(address))
        return s->offset ? QStringLiteral("%1+%2").arg(QString::fromStdString(s->shortName), hex(s->offset))
                         : QString::fromStdString(s->shortName);
    if (auto a = ws.analysis(address))
        if (auto f = a->functionAt(address)) {
            const QString n = QString::fromStdString(f->displayName());
            return address > f->start ? QStringLiteral("%1+%2").arg(n, hex(address - f->start)) : n;
        }
    return QString::fromStdString(ws.process().describeAddress(address));
}

// ====================================================================== base

AnalysisListTool::AnalysisListTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(stripWidget(bar));
    module_ = new QComboBox;
    module_->setMinimumContentsLength(14);
    module_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    module_->setToolTip(tr("Module analysé"));
    bar->addWidget(module_);
    auto* analyze = theme::iconButton("analyze", tr("Analyser le module affiché dans le CPU"));
    bar->addWidget(analyze);
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(tr("Filtrer…"));
    filter_->setClearButtonEnabled(true);
    bar->addWidget(filter_, 1);
    count_ = new QLabel;
    count_->setObjectName("Dim");
    bar->addWidget(count_);
    list_ = nullptr; // créée par la classe dérivée

    connect(analyze, &QToolButton::clicked, this, [this] { ws_.analyze(ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress()); });
    connect(filter_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    connect(module_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(&ws, &Workspace::analysisFinished, this, [this](uint64_t base) {
        refreshModules();
        // Le module qui vient d'être analysé devient celui de la liste.
        const int i = module_->findData(QVariant::fromValue<qulonglong>(base));
        if (i >= 0 && i != module_->currentIndex()) module_->setCurrentIndex(i);
        else rebuild();
    });
    connect(&ws, &Workspace::processChanged, this, [this] { refreshModules(); });
}

void AnalysisListTool::refreshModules()
{
    const QVariant keep = module_->currentData();
    QSignalBlocker block(module_);
    module_->clear();
    for (auto& a : ws_.analyses())
        module_->addItem(QString::fromStdString(a->module.name), QVariant::fromValue<qulonglong>(a->module.base));
    const int i = module_->findData(keep);
    module_->setCurrentIndex(i >= 0 ? i : 0);
    block.unblock();
    rebuild();
}

std::shared_ptr<const ModuleAnalysis> AnalysisListTool::current() const
{
    if (module_->currentIndex() < 0) return nullptr;
    return ws_.analysis(module_->currentData().toULongLong());
}

void AnalysisListTool::rebuild()
{
    list_->setSortingEnabled(false);
    list_->clear();
    if (auto a = current()) fill(*a);
    list_->setSortingEnabled(true);
    applyFilter();
}

void AnalysisListTool::applyFilter() { filterList(list_, filter_->text(), count_); }

// ====================================================================== fonctions

FunctionsTool::FunctionsTool(Workspace& ws, QWidget* parent) : AnalysisListTool(ws, parent)
{
    list_ = makeList({tr("Adresse"), tr("Fonction"), tr("Taille"), tr("Appels")});
    list_->header()->setStretchLastSection(false);
    list_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    layout()->addWidget(list_);
    list_->sortByColumn(0, Qt::AscendingOrder);
    connect(list_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* it) {
        emit ws_.codeRequested(it->data(0, AddressRole).toULongLong());
    });
    connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        auto* it = list_->itemAt(pos);
        if (!it) return;
        const uint64_t a = it->data(0, AddressRole).toULongLong();
        QMenu m(this);
        m.addAction(tr("Afficher dans le CPU"), this, [this, a] { emit ws_.codeRequested(a); });
        m.addAction(tr("Appelants et références"), this, [this, a] { analysisqueries::references(ws_, a); });
        m.addAction(tr("Copier le nom"), this, [it] {
            QApplication::clipboard()->setText(it->toolTip(1).isEmpty() ? it->text(1) : it->toolTip(1));
        });
        m.exec(list_->viewport()->mapToGlobal(pos));
    });
}

void FunctionsTool::fill(const ModuleAnalysis& a)
{
    QList<QTreeWidgetItem*> items;
    items.reserve(static_cast<int>(a.functions.size()));
    for (auto& f : a.functions) {
        auto* it = new SortItem;
        it->setText(0, QString::fromStdString(ws_.process().describeAddress(f.start)));
        it->setData(0, AddressRole, QVariant::fromValue<qulonglong>(f.start));
        it->setData(0, SortRole, QVariant::fromValue<qulonglong>(f.start));
        it->setText(1, QString::fromStdString(f.displayName()));
        if (f.named()) {
            it->setToolTip(1, QString::fromStdString(f.name));
            it->setData(1, SearchRole, it->toolTip(1));
        }
        if (!f.named()) it->setForeground(1, Colors::Dim);
        it->setText(2, hex(f.size));
        it->setData(2, SortRole, QVariant::fromValue<qulonglong>(f.size));
        it->setText(3, QString::number(f.callers));
        it->setData(3, SortRole, QVariant::fromValue<qulonglong>(f.callers));
        items << it;
    }
    list_->addTopLevelItems(items);
    list_->resizeColumnToContents(0);
    list_->resizeColumnToContents(2);
    list_->resizeColumnToContents(3);
}

// ====================================================================== chaînes

StringsTool::StringsTool(Workspace& ws, QWidget* parent) : AnalysisListTool(ws, parent)
{
    list_ = makeList({tr("Adresse"), tr("Réf."), tr("Texte")});
    layout()->addWidget(list_);
    list_->sortByColumn(0, Qt::AscendingOrder);
    // Double-clic : le code qui l'utilise (s'il y en a), sinon la chaîne dans l'hexa.
    connect(list_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* it) {
        const uint64_t a = it->data(0, AddressRole).toULongLong();
        auto an = current();
        auto refs = an ? an->refsTo(a) : std::vector<CodeRef>{};
        if (refs.size() == 1) emit ws_.codeRequested(refs.front().from);
        else if (!refs.empty()) analysisqueries::references(ws_, a);
        else emit ws_.dataRequested(a);
    });
    connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        auto* it = list_->itemAt(pos);
        if (!it) return;
        const uint64_t a = it->data(0, AddressRole).toULongLong();
        QMenu m(this);
        m.addAction(tr("Code qui l'utilise"), this, [this, a] { analysisqueries::references(ws_, a); });
        m.addAction(tr("Afficher dans l'hexa"), this, [this, a] { emit ws_.dataRequested(a); });
        m.addAction(tr("Copier le texte"), this, [it] { QApplication::clipboard()->setText(it->text(2)); });
        m.exec(list_->viewport()->mapToGlobal(pos));
    });
}

void StringsTool::fill(const ModuleAnalysis& a)
{
    QList<QTreeWidgetItem*> items;
    items.reserve(static_cast<int>(a.strings.size()));
    for (auto& s : a.strings) {
        auto* it = new SortItem;
        it->setText(0, QString::fromStdString(ws_.process().describeAddress(s.address)));
        it->setData(0, AddressRole, QVariant::fromValue<qulonglong>(s.address));
        it->setData(0, SortRole, QVariant::fromValue<qulonglong>(s.address));
        const size_t refs = a.refCount(s.address);
        it->setText(1, QString::number(refs));
        it->setData(1, SortRole, QVariant::fromValue<qulonglong>(refs));
        QString text = QString::fromUtf8(s.text.data(), static_cast<qsizetype>(s.text.size()));
        text.replace('\n', QStringLiteral("\\n")).replace('\r', QStringLiteral("\\r")).replace('\t', QStringLiteral("\\t"));
        it->setText(2, s.wide ? QStringLiteral("L\"%1\"").arg(text) : QStringLiteral("\"%1\"").arg(text));
        it->setToolTip(2, text.left(2000));
        if (!refs) it->setForeground(2, Colors::Dim);
        items << it;
    }
    list_->addTopLevelItems(items);
    list_->resizeColumnToContents(0);
}

// ====================================================================== résultats

ResultsTool::ResultsTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    QHBoxLayout* bar = nullptr;
    lay->addWidget(stripWidget(bar));
    title_ = new QLabel(tr("Aucun résultat : X sur une adresse du CPU (références), ou menu clic droit."));
    title_->setObjectName("Dim");
    bar->addWidget(title_, 1);
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(tr("Filtrer (fonction, instruction…)"));
    filter_->setClearButtonEnabled(true);
    filter_->setMaximumWidth(260);
    bar->addWidget(filter_);
    list_ = makeList({tr("Adresse"), tr("Fonction"), tr("Type"), tr("Instruction")});
    lay->addWidget(list_, 1);
    connect(filter_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    // Adresse de code : le CPU ; de données (table, constante rangée en mémoire) : l'éditeur hexa.
    connect(list_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* it) {
        const uint64_t a = it->data(0, AddressRole).toULongLong();
        bool code = false;
        for (const auto& r : ws_.process().regions())
            if (a >= r.base && a < r.end()) code = r.executable;
        if (code) emit ws_.codeRequested(a);
        else emit ws_.dataRequested(a);
    });
    connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        auto* it = list_->itemAt(pos);
        if (!it) return;
        const uint64_t a = it->data(0, AddressRole).toULongLong();
        QMenu m(this);
        m.addAction(tr("Afficher dans le CPU"), this, [this, a] { emit ws_.codeRequested(a); });
        m.addAction(tr("Afficher dans l'éditeur hexa"), this, [this, a] { emit ws_.dataRequested(a); });
        if (auto an = ws_.analysis(a))
            if (const cm::DataTable* t = an->dataTableAt(a)) {
                std::string name = "table";
                if (auto* sy = ws_.symbols())
                    if (auto v = sy->variableAt(a); v && v->offset == 0) name = v->shortName;
                const QString text = QString::fromStdString(cm::dataTableTemplate(*t, name));
                m.addAction(tr("Ouvrir avec un modèle dans l'éditeur hexa"), this, [this, a, text] { emit ws_.templateRequested(a, text); });
            }
        m.addAction(tr("Point d'arrêt"), this, [this, a] { ws_.toggleBreakpoint(a); });
        m.addAction(tr("Copier les lignes sélectionnées"), this, [this] {
            QStringList lines;
            for (auto* s : list_->selectedItems())
                lines << QStringLiteral("%1  %2  %3  %4").arg(s->text(0), s->text(1), s->text(2), s->text(3));
            QApplication::clipboard()->setText(lines.join('\n'));
        });
        m.exec(list_->viewport()->mapToGlobal(pos));
    });
    connect(&ws, &Workspace::resultsReady, this, &ResultsTool::show);
    connect(&ws, &Workspace::processChanged, this, [this] {
        list_->clear();
        title_->setText(tr("Aucun résultat"));
    });
}

void ResultsTool::show(const QString& title, const QList<Workspace::ResultRow>& rows)
{
    list_->setSortingEnabled(false);
    list_->clear();
    QList<QTreeWidgetItem*> items;
    for (auto& r : rows) {
        auto* it = new SortItem;
        it->setText(0, QString::fromStdString(ws_.process().describeAddress(r.address)));
        it->setData(0, AddressRole, QVariant::fromValue<qulonglong>(r.address));
        it->setData(0, SortRole, QVariant::fromValue<qulonglong>(r.address));
        it->setText(1, codeLocation(ws_, r.address));
        it->setText(2, r.kind);
        if (r.kind == tr("écriture") || r.kind.startsWith(tr("écrit"))) it->setForeground(2, Colors::Changed);
        it->setText(3, instructionText(ws_, r.address));
        items << it;
    }
    list_->addTopLevelItems(items);
    list_->setSortingEnabled(true);
    list_->sortByColumn(0, Qt::AscendingOrder);
    for (int c = 0; c < 3; ++c) list_->resizeColumnToContents(c);
    title_->setText(tr("%1 — %n résultat(s)", nullptr, static_cast<int>(rows.size())).arg(title));
    filter_->clear();
    applyFilter();
}

void ResultsTool::applyFilter() { filterList(list_, filter_->text(), nullptr); }

// ====================================================================== requêtes

namespace analysisqueries {

bool references(Workspace& ws, uint64_t target)
{
    // Destination dans un module analysé : les références viennent de ce module. Sinon (pile, tas,
    // autre module), on cherche dans le module principal analysé.
    auto a = ws.analysis(target);
    if (!a) a = ws.analysis(ws.defaultCodeAddress());
    if (!a) return false;
    QList<Workspace::ResultRow> rows;
    for (auto& r : a->refsTo(target)) rows.push_back({r.from, QString::fromUtf8(refKindName(r.kind))});
    ws.showResults(QObject::tr("Références à %1").arg(codeLocation(ws, target)), rows);
    return true;
}

bool fieldAccesses(Workspace& ws, uint64_t near, int64_t disp, uint8_t size)
{
    auto a = ws.analysis(near);
    if (!a) return false;
    QList<Workspace::ResultRow> rows;
    for (auto& u : a->fieldUses(disp)) {
        if (size && u.size && u.size != size) continue;
        rows.push_back({u.at, u.size == 0 ? QObject::tr("adresse") : u.write ? QObject::tr("écriture") : QObject::tr("lecture")});
    }
    const QString off = disp < 0 ? QStringLiteral("-0x%1").arg(hex(static_cast<uint64_t>(-disp))) : QStringLiteral("+0x%1").arg(hex(static_cast<uint64_t>(disp)));
    ws.showResults(size ? QObject::tr("Accès au champ %1 (%n octet(s)) dans %2", nullptr, size).arg(off, QString::fromStdString(a->module.name))
                        : QObject::tr("Accès au champ %1 dans %2").arg(off, QString::fromStdString(a->module.name)),
                   rows);
    return true;
}

bool searchInFunction(Workspace& ws, uint64_t near, const QString& text)
{
    auto a = ws.analysis(near);
    if (!a) return false;
    auto f = a->functionAt(near);
    if (!f || !f->size) return false;
    auto squeeze = [](QString s) { return s.remove(' ').toLower(); };
    const QString needle = squeeze(text);
    QList<Workspace::ResultRow> rows;
    for (auto& i : disassemble(ws.process(), f->start, static_cast<size_t>(f->size))) {
        if (i.address >= f->start + f->size) break;
        if (squeeze(QString::fromStdString(i.text())).contains(needle)) rows.push_back({i.address, QString::fromStdString(i.mnemonic)});
    }
    ws.showResults(QObject::tr("« %1 » dans %2").arg(text, QString::fromStdString(f->displayName())), rows);
    return true;
}

} // namespace analysisqueries
