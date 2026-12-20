#include "importstool.h"

#include "analysis.hpp"
#include "analysistools.h"
#include "debugger.hpp"
#include "emptyhint.h"
#include "style.h"
#include "symbols.hpp"
#include "theme.h"
#include "types.hpp"
#include "workspace.h"

#include <QAbstractTableModel>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QTabBar>
#include <QTableView>
#include <QVBoxLayout>

#include <algorithm>
#include <set>

using namespace cm;

namespace {
enum Column { BreakColumn, NameColumn, WhereColumn, AddressColumn, ColumnCount };
enum Role { AddressRole = Qt::UserRole };

struct Row {
    QString name, where, note;
    uint64_t address = 0; // fonction ou variable ; 0 : inconnue
    uint64_t slot = 0;    // import : case de la GOT ou de l'IAT
    uint64_t stub = 0;    // import : souche « fonction@plt » du module
    bool code = false;    // un point d'arrêt peut y être posé
    bool delayed = false;
    bool pending = false; // import pas encore lié : l'adresse est celle de la souche
};
} // namespace

class ImportsModel : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    std::vector<Row> rows;
    std::set<uint64_t> breakpoints;
    bool exports = false;

    void set(std::vector<Row> list, bool ofExports)
    {
        beginResetModel();
        rows = std::move(list);
        exports = ofExports;
        endResetModel();
    }
    void setBreakpoints(std::set<uint64_t> list)
    {
        if (list == breakpoints) return;
        breakpoints = std::move(list);
        if (!rows.empty()) emit dataChanged(index(0, BreakColumn), index(rowCount() - 1, BreakColumn));
    }
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(rows.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : ColumnCount; }
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
        switch (section) {
        case NameColumn: return ImportsTool::tr("Nom");
        case WhereColumn: return exports ? ImportsTool::tr("Remarque") : ImportsTool::tr("Bibliothèque");
        case AddressColumn: return ImportsTool::tr("Adresse");
        default: return {};
        }
    }
    QVariant data(const QModelIndex& i, int role) const override
    {
        const Row& r = rows[static_cast<size_t>(i.row())];
        const bool stops = r.address && breakpoints.contains(r.address);
        if (role == AddressRole) return QVariant::fromValue<qulonglong>(i.column() == BreakColumn ? (stops ? 0 : r.code ? 1 : 2) : r.address);
        if (role == Qt::DisplayRole) {
            switch (i.column()) {
            case BreakColumn: return r.code ? (stops ? QStringLiteral("●") : QStringLiteral("○")) : QString();
            case NameColumn: return r.name;
            case WhereColumn: return r.where;
            case AddressColumn: return r.address ? QString::fromStdString(hexAddress(r.address)) : QString();
            }
        }
        if (role == Qt::AccessibleTextRole && i.column() == BreakColumn && r.code) return stops ? ImportsTool::tr("Retirer le point d'arrêt") : ImportsTool::tr("Point d'arrêt");
        if (role == Qt::ToolTipRole) {
            if (i.column() == BreakColumn) return r.code ? (stops ? ImportsTool::tr("Retirer le point d'arrêt") : ImportsTool::tr("Point d'arrêt")) : QString();
            const QString title = r.delayed ? r.name + QLatin1Char('\n') + r.where : r.name;
            return r.note.isEmpty() ? title : title + QLatin1Char('\n') + r.note;
        }
        if (role == Qt::ForegroundRole) {
            if (i.column() == BreakColumn) return stops ? theme::Bad : theme::surfaces().TextFaint;
            if (i.column() == AddressColumn) return theme::code::Address;
            if (!r.code || i.column() == WhereColumn) return Colors::Dim;
        }
        if (role == Qt::TextAlignmentRole && i.column() == BreakColumn) return Qt::AlignCenter;
        return {};
    }
};

namespace {
class ImportsProxy : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;

protected:
    bool lessThan(const QModelIndex& a, const QModelIndex& b) const override
    {
        if (a.column() == BreakColumn || a.column() == AddressColumn) return a.data(AddressRole).toULongLong() < b.data(AddressRole).toULongLong();
        return a.data().toString().compare(b.data().toString(), Qt::CaseInsensitive) < 0;
    }
    bool filterAcceptsRow(int row, const QModelIndex&) const override
    {
        const QRegularExpression f = filterRegularExpression();
        const Row& r = static_cast<const ImportsModel*>(sourceModel())->rows[static_cast<size_t>(row)];
        return r.name.contains(f) || r.where.contains(f);
    }
};
} // namespace

ImportsTool::ImportsTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* strip = new QWidget;
    strip->setObjectName("ToolBarStrip");
    strip->setAttribute(Qt::WA_StyledBackground);
    // Deux rangées : le panneau est étroit, à gauche de la page Analyse.
    auto* rows = new QVBoxLayout(strip);
    rows->setContentsMargins(6, 4, 6, 4);
    rows->setSpacing(4);
    auto* bar = new QHBoxLayout;
    auto* search = new QHBoxLayout;
    bar->setSpacing(4);
    search->setSpacing(6);
    rows->addLayout(bar);
    rows->addLayout(search);
    module_ = new QComboBox;
    module_->setObjectName(QStringLiteral("importsModule"));
    module_->setMinimumContentsLength(12);
    module_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    module_->setToolTip(tr("Module"));
    module_->setAccessibleName(tr("Module"));
    kind_ = new QTabBar;
    kind_->setObjectName(QStringLiteral("importsKind"));
    kind_->setDrawBase(false);
    kind_->setExpanding(false);
    kind_->setUsesScrollButtons(false);
    kind_->addTab(tr("Imports"));
    kind_->addTab(tr("Exports"));
    kind_->setTabToolTip(0, tr("Fonctions et variables que le module prend à d'autres"));
    kind_->setTabToolTip(1, tr("Fonctions et variables que le module met à la disposition des autres"));
    filter_ = new QLineEdit;
    filter_->setObjectName(QStringLiteral("filter")); // ui.filter
    filter_->setPlaceholderText(tr("Filtrer…"));
    filter_->setClearButtonEnabled(true);
    count_ = new QLabel;
    count_->setObjectName("Dim");
    bar->addWidget(module_, 1);
    bar->addWidget(kind_);
    search->addWidget(filter_, 1);
    search->addWidget(count_);
    lay->addWidget(strip);

    model_ = new ImportsModel(this);
    proxy_ = new ImportsProxy(this);
    proxy_->setSourceModel(model_);
    view_ = new QTableView;
    view_->setObjectName(QStringLiteral("imports"));
    view_->setAccessibleName(tr("Imports et exports"));
    view_->setModel(proxy_);
    view_->setFont(theme::monospaceFont());
    view_->setWordWrap(false);
    view_->setAlternatingRowColors(true);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->setSelectionMode(QAbstractItemView::SingleSelection);
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    view_->setShowGrid(false);
    view_->verticalHeader()->hide();
    view_->verticalHeader()->setDefaultSectionSize(20);
    view_->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    view_->horizontalHeader()->setMinimumSectionSize(24);
    view_->horizontalHeader()->setSectionResizeMode(NameColumn, QHeaderView::Stretch);
    view_->horizontalHeader()->resizeSection(BreakColumn, 28);
    view_->horizontalHeader()->resizeSection(WhereColumn, 12 * view_->fontMetrics().averageCharWidth());
    view_->horizontalHeader()->resizeSection(AddressColumn, 13 * view_->fontMetrics().averageCharWidth());
    view_->setSortingEnabled(true);
    view_->sortByColumn(NameColumn, Qt::AscendingOrder);
    lay->addWidget(view_, 1);
    new EmptyHint(view_, [this] {
        if (!ws_.isOpen()) return QString();
        if (!model_->rows.empty()) return tr("Aucun nom ne correspond au filtre.");
        return kind_->currentIndex() ? tr("Ce module n'exporte rien.") : tr("Ce module n'importe rien (programme lié statiquement ?).");
    });

    connect(filter_, &QLineEdit::textChanged, this, [this](const QString& text) {
        proxy_->setFilterRegularExpression(QRegularExpression(QRegularExpression::escape(text.trimmed()), QRegularExpression::CaseInsensitiveOption));
        updateCount();
    });
    connect(module_, &QComboBox::currentIndexChanged, this, &ImportsTool::reload);
    connect(kind_, &QTabBar::currentChanged, this, &ImportsTool::reload);
    connect(view_, &QTableView::clicked, this, [this](const QModelIndex& i) {
        if (i.column() == BreakColumn) toggle(proxy_->mapToSource(i).row());
    });
    connect(view_, &QTableView::activated, this, [this](const QModelIndex& i) {
        if (i.column() == BreakColumn) return;
        const Row& r = model_->rows[static_cast<size_t>(proxy_->mapToSource(i).row())];
        if (r.address && r.code) emit ws_.codeRequested(r.address);
        else if (r.address) emit ws_.dataRequested(r.address);
    });
    connect(view_, &QWidget::customContextMenuRequested, this, &ImportsTool::showMenu);
    auto marks = [this] {
        std::set<uint64_t> list;
        for (const Breakpoint& b : ws_.debugger()->breakpoints())
            if (b.kind == WatchKind::Execute && b.enabled) list.insert(b.address);
        model_->setBreakpoints(std::move(list));
    };
    connect(&ws, &Workspace::breakpointsChanged, this, marks);
    connect(&ws, &Workspace::debugStateChanged, this, marks);
    connect(&ws, &Workspace::processChanged, this, &ImportsTool::invalidate);
    // Bibliothèque chargée depuis, ou import lié à son premier appel.
    connect(&ws, &Workspace::stopStateChanged, this, [this](bool newStop) {
        if (!newStop) return;
        const bool pending = std::any_of(model_->rows.begin(), model_->rows.end(), [](const Row& r) { return r.pending || r.delayed; });
        if (pending || static_cast<int>(ws_.process().modules().size()) != module_->count()) invalidate();
    });
    marks();
}

void ImportsTool::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if (dirty_) refreshModules();
}

void ImportsTool::invalidate()
{
    dirty_ = true;
    if (isVisible() || !ws_.isOpen()) refreshModules();
}

void ImportsTool::refreshModules()
{
    dirty_ = false;
    const QVariant keep = module_->currentData();
    {
        const QSignalBlocker block(module_);
        module_->clear();
        if (ws_.isOpen()) {
            const auto main = ws_.process().mainModule();
            for (const ModuleInfo& m : ws_.process().modules()) {
                const QString name = QString::fromStdString(m.name);
                const QVariant base = QVariant::fromValue<qulonglong>(m.base);
                if (main && m.base == main->base) module_->insertItem(0, name, base);
                else module_->addItem(name, base);
            }
        }
        module_->setCurrentIndex(module_->count() ? std::max(0, module_->findData(keep)) : -1);
    }
    reload();
}

void ImportsTool::reload()
{
    std::vector<Row> rows;
    const bool exports = kind_->currentIndex() == 1;
    if (ws_.isOpen() && module_->currentIndex() >= 0) {
        const uint64_t base = module_->currentData().toULongLong();
        const Process& proc = ws_.process();
        std::vector<MemoryRegion> code;
        for (const MemoryRegion& r : proc.regions())
            if (r.executable) code.push_back(r);
        auto executable = [&](uint64_t a) { return std::any_of(code.begin(), code.end(), [&](const MemoryRegion& r) { return a >= r.base && a < r.end(); }); };
        if (exports) {
            for (const ExportedSymbol& e : ws_.symbols()->moduleExports(base)) {
                Row r;
                r.name = QString::fromStdString(e.name);
                r.address = e.address;
                r.code = e.address && !e.data && !e.resolver && executable(e.address);
                if (!e.forward.empty()) r.where = QStringLiteral("→ ") + QString::fromStdString(e.forward);
                else if (e.data) r.where = tr("variable");
                else if (e.resolver) {
                    r.where = tr("choisie au chargement");
                    r.note = tr("Ce code choisit, au chargement, la variante adaptée au processeur ; l'adresse de la fonction qui sert vraiment est dans les imports des autres modules.");
                }
                rows.push_back(std::move(r));
            }
        } else {
            for (const ImportedSymbol& s : ws_.symbols()->moduleImports(base)) {
                Row r;
                r.name = QString::fromStdString(s.name);
                r.slot = s.slot;
                r.stub = s.stub;
                r.where = QString::fromStdString(s.library);
                const auto binding = s.binding(proc);
                const uint64_t target = binding.address;
                r.delayed = s.delayed;
                if (binding.pending) {
                    r.pending = true;
                    r.address = s.stub ? s.stub : target;
                    r.code = executable(r.address);
                    if (r.delayed) r.where = tr("différé, en attente · %1").arg(r.where);
                    else r.where = tr("(pas encore liée)");
                    r.note = tr("La bibliothèque sera cherchée au premier appel. D'ici là, l'adresse est celle de la souche du module.");
                } else if (target) {
                    r.address = target;
                    r.code = executable(target);
                    if (r.delayed) r.where = tr("différé, lié · %1").arg(r.where);
                    if (r.where.isEmpty())
                        if (const auto owner = proc.moduleAt(target)) r.where = QString::fromStdString(owner->name);
                    if (!r.code) r.note = tr("variable");
                } else {
                    if (r.delayed) r.where = tr("différé · %1").arg(r.where);
                    if (r.where.isEmpty()) r.where = tr("(absente)");
                    r.note = tr("Aucune bibliothèque chargée ne la fournit.");
                }
                rows.push_back(std::move(r));
            }
        }
    }
    model_->set(std::move(rows), exports);
    updateCount();
}

void ImportsTool::updateCount() { count_->setText(tr("%1 / %2").arg(proxy_->rowCount()).arg(model_->rowCount())); }

void ImportsTool::toggle(int row)
{
    const Row& r = model_->rows[static_cast<size_t>(row)];
    if (r.code) ws_.toggleBreakpoint(r.address);
}

void ImportsTool::showMenu(const QPoint& pos)
{
    const QModelIndex i = view_->indexAt(pos);
    if (!i.isValid()) return;
    const int row = proxy_->mapToSource(i).row();
    const Row r = model_->rows[static_cast<size_t>(row)];
    QMenu m(this);
    if (r.code) {
        m.addAction(theme::icon("breakpoint"), model_->breakpoints.contains(r.address) ? tr("Retirer le point d'arrêt") : tr("Point d'arrêt"), this, [this, a = r.address] { ws_.toggleBreakpoint(a); });
        m.addAction(tr("Afficher dans le CPU"), this, [this, a = r.address] { emit ws_.codeRequested(a); });
    } else if (r.address) {
        m.addAction(tr("Afficher en mémoire"), this, [this, a = r.address] { emit ws_.dataRequested(a); });
    }
    if (r.slot) {
        if (const auto analysis = ws_.analysis(r.slot)) {
            m.addAction(tr("Appels dans ce module"), this, [this, r, analysis] {
                // Par la souche, ou directement par la case.
                QList<Workspace::ResultRow> rows;
                for (const uint64_t target : {r.slot, r.stub})
                    if (target)
                        for (const CodeRef& ref : analysis->refsTo(target))
                            if (ref.from < r.stub || ref.from >= r.stub + 16 || !r.stub) rows.push_back({ref.from, QString::fromUtf8(refKindName(ref.kind))});
                ws_.showResults(tr("Appels de %1").arg(r.name), rows);
            });
        } else {
            m.addAction(theme::icon("analysis"), tr("Analyser ce module"), this, [this, slot = r.slot] { ws_.analyze(slot); })
                ->setToolTip(tr("Nécessaire pour trouver les appels."));
        }
        m.addAction(tr("Case de l'adresse en mémoire"), this, [this, slot = r.slot] { emit ws_.dataRequested(slot); });
    } else if (r.address) {
        m.addAction(tr("Appelants et références"), this, [this, a = r.address] { analysisqueries::references(ws_, a); });
    }
    m.addAction(theme::icon("copy"), tr("Copier le nom"), this, [name = r.name] { QApplication::clipboard()->setText(name); });
    m.exec(view_->viewport()->mapToGlobal(pos));
}
