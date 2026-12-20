#include "analysistools.h"

#include "analysis.hpp"
#include "disasm.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "style.h"
#include "theme.h"
#include "toolregistry.h"
#include "emptyhint.h"
#include "types.hpp"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSettings>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QAbstractTableModel>
#include <QProgressBar>
#include <QSortFilterProxyModel>
#include <QTreeView>

#include <algorithm>
#include <array>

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
    if (const std::string name = symbolicName(ws.symbols(), ws.analysis(address).get(), address); !name.empty())
        return QString::fromStdString(name);
    return QString::fromStdString(ws.process().describeAddress(address));
}

// ====================================================================== modèle des listes

// Une ligne : adresse, et par colonne un texte, une clé de tri numérique éventuelle et une bulle.
// Texte vide en colonne 0 : l'adresse décrite (module+décalage) à la demande, puis gardée.
struct AnalysisRow {
    uint64_t address = 0;
    std::array<QString, 4> text, tip;
    std::array<uint64_t, 4> key{};
    uint8_t keyed = 0;     // bit c : la colonne c se trie sur key[c]
    int8_t dimColumn = -1; // colonne grisée (fonction sans nom, chaîne sans référence)
    QString search;        // texte cherché en plus de celui affiché (nom complet)
    bool library = false;  // fonction de bibliothèque reconnue
};

class AnalysisRowsModel : public QAbstractTableModel {
public:
    AnalysisRowsModel(Workspace& ws, QStringList headers, QObject* parent)
        : QAbstractTableModel(parent), ws_(ws), headers_(std::move(headers)) {}
    void setRows(std::vector<AnalysisRow> rows)
    {
        beginResetModel();
        rows_ = std::move(rows);
        endResetModel();
    }
    int rowCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : static_cast<int>(rows_.size()); }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : static_cast<int>(headers_.size()); }
    QVariant headerData(int section, Qt::Orientation o, int role) const override
    {
        if (o == Qt::Horizontal && role == Qt::DisplayRole && section < headers_.size()) return headers_[section];
        return {};
    }
    const QString& text(int row, int c) const
    {
        AnalysisRow& r = rows_[static_cast<size_t>(row)];
        if (c == 0 && r.text[0].isEmpty()) r.text[0] = QString::fromStdString(ws_.process().describeAddress(r.address));
        return r.text[static_cast<size_t>(c)];
    }
    const AnalysisRow& row(int r) const { return rows_[static_cast<size_t>(r)]; }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || index.row() >= static_cast<int>(rows_.size())) return {};
        const int c = index.column();
        const AnalysisRow& r = rows_[static_cast<size_t>(index.row())];
        switch (role) {
        case Qt::DisplayRole: {
            // Le module est déjà nommé au-dessus de la liste : « +1450 » laisse la place aux autres colonnes.
            const QString& full = text(index.row(), c);
            const qsizetype plus = c == 0 ? full.lastIndexOf(QLatin1Char('+')) : -1;
            return plus > 0 ? full.mid(plus) : full;
        }
        case Qt::ToolTipRole:
            if (c == 0) return text(index.row(), c);
            return r.tip[static_cast<size_t>(c)].isEmpty() ? QVariant() : QVariant(r.tip[static_cast<size_t>(c)]);
        case Qt::ForegroundRole:
            if (c == 1 && r.library && r.dimColumn != 1) return QColor(Colors::Call);
            return c == r.dimColumn ? QVariant(QColor(Colors::Dim)) : QVariant();
        case AddressRole: return QVariant::fromValue<qulonglong>(r.address);
        case SortRole: return (r.keyed >> c) & 1 ? QVariant::fromValue<qulonglong>(r.key[static_cast<size_t>(c)]) : QVariant();
        case SearchRole: return r.search;
        default: return {};
        }
    }

private:
    Workspace& ws_;
    QStringList headers_;
    mutable std::vector<AnalysisRow> rows_;
};

class AnalysisRowsProxy : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    void setNeedle(const QString& n)
    {
        beginFilterChange();
        needle_ = n;
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
    }
    void setLibraryShown(bool shown)
    {
        beginFilterChange();
        library_ = shown;
        endFilterChange(QSortFilterProxyModel::Direction::Rows);
    }

protected:
    bool lessThan(const QModelIndex& a, const QModelIndex& b) const override
    {
        const auto* m = static_cast<const AnalysisRowsModel*>(sourceModel());
        const AnalysisRow& x = m->row(a.row());
        const AnalysisRow& y = m->row(b.row());
        const int c = a.column();
        if ((x.keyed >> c) & 1 && (y.keyed >> c) & 1) return x.key[static_cast<size_t>(c)] < y.key[static_cast<size_t>(c)];
        return m->text(a.row(), c).compare(m->text(b.row(), c), Qt::CaseInsensitive) < 0;
    }
    bool filterAcceptsRow(int row, const QModelIndex&) const override
    {
        const auto* m = static_cast<const AnalysisRowsModel*>(sourceModel());
        if (!library_ && m->row(row).library) return false;
        if (needle_.isEmpty()) return true;
        if (m->row(row).search.contains(needle_, Qt::CaseInsensitive)) return true;
        for (int c = 0; c < m->columnCount(); ++c)
            if (m->text(row, c).contains(needle_, Qt::CaseInsensitive)) return true;
        return false;
    }

private:
    QString needle_;
    bool library_ = true;
};

// ====================================================================== base

AnalysisListTool::AnalysisListTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    lay->addWidget(stripWidget(bar_));
    module_ = new QComboBox;
    module_->setMinimumContentsLength(14);
    module_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    module_->setToolTip(tr("Module analysé"));
    bar_->addWidget(module_);
    auto* analyze = theme::iconButton("analyze", tr("Analyser le module affiché dans le CPU"));
    bar_->addWidget(analyze);
    filter_ = new QLineEdit;
    filter_->setObjectName(QStringLiteral("filter")); // ui.filter
    filter_->setPlaceholderText(tr("Filtrer…"));
    filter_->setClearButtonEnabled(true);
    bar_->addWidget(filter_, 1);
    // Analyse en cours (elle tourne en arrière-plan) : barre animée, la liste se remplit à la fin.
    busy_ = new QProgressBar;
    busy_->setObjectName("AnalysisBusy");
    busy_->setRange(0, 0);
    busy_->setTextVisible(false);
    busy_->setFixedSize(60, 8);
    busy_->setToolTip(tr("Analyse en cours : la liste se remplira à la fin."));
    busy_->hide();
    bar_->addWidget(busy_);
    count_ = new QLabel;
    count_->setObjectName("Dim");
    bar_->addWidget(count_);

    connect(analyze, &QToolButton::clicked, this, [this] { ws_.analyze(ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress()); });
    connect(filter_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    connect(module_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(&ws, &Workspace::analysisStarted, this, [this] { showBusy(); });
    connect(&ws, &Workspace::analysisFinished, this, [this](uint64_t base) {
        showBusy();
        const uint64_t shown = module_->currentIndex() >= 0 ? module_->currentData().toULongLong() : 0;
        refreshModules(false);
        // Le module qui vient d'être analysé devient celui de la liste (une seule reconstruction).
        const int i = module_->findData(QVariant::fromValue<qulonglong>(base));
        if (i >= 0 && i != module_->currentIndex()) module_->setCurrentIndex(i);
        else if (base == shown || !model_->rowCount()) rebuild();
    });
    connect(&ws, &Workspace::processChanged, this, [this] {
        showBusy();
        refreshModules(true);
    });
}

void AnalysisListTool::setupList(const QStringList& headers, int sortColumn)
{
    list_ = new QTreeView;
    list_->setRootIsDecorated(false);
    list_->setUniformRowHeights(true);
    list_->setAlternatingRowColors(true);
    list_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    list_->setSelectionBehavior(QAbstractItemView::SelectRows);
    list_->setContextMenuPolicy(Qt::CustomContextMenu);
    list_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    list_->header()->setStretchLastSection(true);
    list_->setFont(theme::monospaceFont());
    model_ = new AnalysisRowsModel(ws_, headers, this);
    proxy_ = new AnalysisRowsProxy(this);
    proxy_->setSourceModel(model_);
    proxy_->setDynamicSortFilter(false);
    list_->setModel(proxy_);
    list_->setSortingEnabled(true);
    // X : références à l'adresse de la ligne courante, comme dans le CPU.
    auto* refs = new QAction(list_);
    refs->setShortcut(Qt::Key_X);
    refs->setShortcutContext(Qt::WidgetShortcut);
    connect(refs, &QAction::triggered, this, [this] {
        if (const uint64_t a = addressAt(list_->currentIndex())) analysisqueries::references(ws_, a);
    });
    list_->addAction(refs);
    list_->sortByColumn(sortColumn, Qt::AscendingOrder);
    layout()->addWidget(list_);
    showBusy();
    refreshModules(true); // outil ouvert après l'analyse : déjà rempli
}

void AnalysisListTool::showBusy()
{
    busy_->setVisible(ws_.analyzing());
}

void AnalysisListTool::refreshModules(bool rebuildList)
{
    const QVariant keep = module_->currentData();
    QSignalBlocker block(module_);
    module_->clear();
    for (auto& a : ws_.analyses())
        module_->addItem(QString::fromStdString(a->module.name), QVariant::fromValue<qulonglong>(a->module.base));
    const int i = module_->findData(keep);
    module_->setCurrentIndex(i >= 0 ? i : 0);
    block.unblock();
    if (rebuildList) rebuild();
}

std::shared_ptr<const ModuleAnalysis> AnalysisListTool::current() const
{
    if (module_->currentIndex() < 0) return nullptr;
    return ws_.analysis(module_->currentData().toULongLong());
}

void AnalysisListTool::rebuild()
{
    if (auto a = current()) fill(*a);
    else model_->setRows({});
    // Tri de la colonne choisie (les lignes arrivent dans l'ordre des adresses).
    const int c = list_->header()->sortIndicatorSection();
    proxy_->sort(c, list_->header()->sortIndicatorOrder());
    // Largeurs mesurées sur les lignes visibles seulement (QTreeView) : rapide même pour 50 000 lignes.
    auto* h = list_->header();
    for (int col = 0; col < model_->columnCount(); ++col)
        if (h->sectionResizeMode(col) != QHeaderView::Stretch && !(h->stretchLastSection() && col == model_->columnCount() - 1)) {
            list_->resizeColumnToContents(col);
            if (const int cap = maxChars_.value(col) * list_->fontMetrics().averageCharWidth(); cap > 0 && h->sectionSize(col) > cap)
                h->resizeSection(col, cap);
        }
    applyFilter();
}

void AnalysisListTool::applyFilter()
{
    proxy_->setNeedle(filter_->text().trimmed());
    count_->setText(tr("%1 / %2").arg(proxy_->rowCount()).arg(model_->rowCount()));
}

uint64_t AnalysisListTool::addressAt(const QModelIndex& index) const
{
    return index.isValid() ? index.data(AddressRole).toULongLong() : 0;
}

// ====================================================================== fonctions

FunctionsTool::FunctionsTool(Workspace& ws, QWidget* parent) : AnalysisListTool(ws, parent)
{
    // Nom ajusté à son contenu (48 caractères au plus) : un panneau étroit défile au lieu de couper les noms,
    // la dernière colonne prend la place restante.
    library_ = theme::iconButton("library", tr("Afficher les fonctions de bibliothèque reconnues"));
    library_->setObjectName(QStringLiteral("libraryFunctions"));
    library_->setCheckable(true);
    library_->setChecked(QSettings().value(QStringLiteral("functions/library"), true).toBool());
    library_->hide();
    bar_->insertWidget(bar_->indexOf(filter_), library_);
    connect(library_, &QToolButton::toggled, this, [this](bool shown) {
        QSettings().setValue(QStringLiteral("functions/library"), shown);
        showLibrary();
    });
    setupList({tr("Adresse"), tr("Fonction"), tr("Taille"), tr("Appels")}, 0);
    // Le nom prend la place que laissent les autres colonnes : toutes se voient sans défiler.
    list_->header()->setStretchLastSection(false);
    list_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    new EmptyHint(list_, [this] {
        if (model_->rowCount()) return tr("Aucune fonction ne correspond au filtre.");
        return ws_.isOpen() ? tr("Module pas encore analysé : bouton loupe ci-dessus.") : QString();
    });
    connect(list_, &QTreeView::activated, this, [this](const QModelIndex& i) {
        if (const uint64_t a = addressAt(i)) emit ws_.codeRequested(a);
    });
    connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex i = list_->indexAt(pos);
        if (!i.isValid()) return;
        const uint64_t a = addressAt(i);
        const QModelIndex nameIndex = i.siblingAtColumn(1);
        const QString full = nameIndex.data(Qt::ToolTipRole).toString().section(QLatin1Char('\n'), 0, 0);
        const QString name = full.isEmpty() ? nameIndex.data().toString() : full;
        QMenu m(this);
        m.addAction(tr("Afficher dans le CPU"), this, [this, a] { emit ws_.codeRequested(a); });
        m.addAction(theme::icon("callstack"), tr("Arbre des appels"), this, [this, a] { emit ws_.callTreeRequested(a); });
        if (std::ranges::any_of(tools::all(), [](const ToolInfo& t) { return t.id == QLatin1String("calltrace"); })) {
            auto* trace = m.addAction(theme::icon("trace"), tr("Ajouter au traceur d'appels"), this, [this, a] { emit ws_.callTraceRequested(a); });
            trace->setObjectName("addToCallTrace");
        }
        m.addAction(tr("Appelants et références"), this, [this, a] { analysisqueries::references(ws_, a); })->setShortcut(Qt::Key_X);
        m.addAction(theme::icon("lab"), tr("Étudier dans le Labo"), this, [this, a] { emit ws_.labRequested(a); });
        m.addAction(theme::icon("string"), tr("Textes déchiffrés par cette fonction"), this, [this, a] { ws_.findHiddenTexts(a, a); });
        m.addAction(tr("Copier le nom"), this, [name] { QApplication::clipboard()->setText(name); });
        m.exec(list_->viewport()->mapToGlobal(pos));
    });
}

void FunctionsTool::showLibrary()
{
    proxy_->setLibraryShown(library_->isChecked());
    applyFilter();
}

void FunctionsTool::fill(const ModuleAnalysis& a)
{
    int recognized = 0;
    QHash<QString, int> origins;
    std::vector<AnalysisRow> rows;
    rows.reserve(a.functions.size());
    for (auto& f : a.functions) {
        AnalysisRow r;
        r.address = f.start;
        r.key = {f.start, 0, f.size, static_cast<uint64_t>(f.callers)};
        r.keyed = 0b1101;
        r.text[1] = QString::fromStdString(f.displayName());
        if (f.named()) {
            r.tip[1] = QString::fromStdString(f.name);
            r.search = r.tip[1];
        } else {
            r.dimColumn = 1;
        }
        if (!f.library.empty()) {
            r.library = true;
            ++recognized;
            ++origins[QString::fromStdString(f.library)];
            r.tip[1] = (f.named() ? r.tip[1] : r.text[1]) + QLatin1Char('\n') +
                       (f.named() ? tr("Bibliothèque : %1") : tr("Bibliothèque : %1 (elle seule s'en sert)")).arg(QString::fromStdString(f.library));
            r.search += QLatin1Char(' ') + QString::fromStdString(f.library);
        }
        if (!f.learned.empty()) {
            r.tip[1] += QLatin1Char('\n') + tr("Nom appris de : %1").arg(QString::fromStdString(f.learned));
            r.search += QLatin1Char(' ') + QString::fromStdString(f.learned);
        }
        if (!f.source.empty()) {
            const QString source = QString::fromStdString(f.source);
            r.tip[1] += QLatin1Char('\n') + tr("Source : %1").arg(source);
            r.search += QLatin1Char(' ') + source;
        }
        r.text[2] = hex(f.size);
        r.text[3] = QString::number(f.callers);
        rows.push_back(std::move(r));
    }
    library_->setVisible(recognized);
    const auto origin = std::max_element(origins.cbegin(), origins.cend());
    if (recognized) library_->setToolTip(tr("Afficher les fonctions de bibliothèque reconnues : %1 (%2)").arg(recognized).arg(origin.key()));
    proxy_->setLibraryShown(library_->isChecked());
    model_->setRows(std::move(rows));
}

// ====================================================================== chaînes

StringsTool::StringsTool(Workspace& ws, QWidget* parent) : AnalysisListTool(ws, parent)
{
    setupList({tr("Adresse"), tr("Réf."), tr("Texte")}, 0);
    // Double-clic : le code qui l'utilise (s'il y en a), sinon la chaîne dans l'hexa.
    connect(list_, &QTreeView::activated, this, [this](const QModelIndex& i) {
        const uint64_t a = addressAt(i);
        auto an = current();
        auto refs = an ? an->refsTo(a) : std::vector<CodeRef>{};
        if (refs.size() == 1) emit ws_.codeRequested(refs.front().from);
        else if (!refs.empty()) analysisqueries::references(ws_, a);
        else emit ws_.dataRequested(a);
    });
    connect(list_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        const QModelIndex i = list_->indexAt(pos);
        if (!i.isValid()) return;
        const uint64_t a = addressAt(i);
        const QString text = i.siblingAtColumn(2).data().toString();
        QMenu m(this);
        m.addAction(tr("Code qui l'utilise"), this, [this, a] { analysisqueries::references(ws_, a); })->setShortcut(Qt::Key_X);
        m.addAction(tr("Afficher dans l'hexa"), this, [this, a] { emit ws_.dataRequested(a); });
        m.addAction(tr("Copier le texte"), this, [text] { QApplication::clipboard()->setText(text); });
        m.exec(list_->viewport()->mapToGlobal(pos));
    });
}

void StringsTool::fill(const ModuleAnalysis& a)
{
    std::vector<AnalysisRow> rows;
    rows.reserve(a.strings.size());
    for (auto& s : a.strings) {
        AnalysisRow r;
        r.address = s.address;
        const size_t refs = a.refCount(s.address);
        r.key = {s.address, refs, 0, 0};
        r.keyed = 0b011;
        r.text[1] = QString::number(refs);
        QString text = QString::fromUtf8(s.text.data(), static_cast<qsizetype>(s.text.size()));
        text.replace('\n', QStringLiteral("\\n")).replace('\r', QStringLiteral("\\r")).replace('\t', QStringLiteral("\\t"));
        r.text[2] = s.wide ? QStringLiteral("L\"%1\"").arg(text) : QStringLiteral("\"%1\"").arg(text);
        r.tip[2] = text.left(2000);
        if (!refs) r.dimColumn = 2;
        rows.push_back(std::move(r));
    }
    model_->setRows(std::move(rows));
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
    filter_->setObjectName(QStringLiteral("filter")); // ui.filter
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
    const auto regions = ws_.process().regions();
    for (auto& r : rows) {
        auto* it = new SortItem;
        it->setText(0, QString::fromStdString(ws_.process().describeAddress(r.address)));
        it->setData(0, AddressRole, QVariant::fromValue<qulonglong>(r.address));
        it->setData(0, SortRole, QVariant::fromValue<qulonglong>(r.address));
        it->setText(1, codeLocation(ws_, r.address));
        it->setText(2, r.kind);
        if (r.kind == tr("écriture") || r.kind.startsWith(tr("écrit"))) it->setForeground(2, Colors::Changed);
        const auto region = std::find_if(regions.begin(), regions.end(), [&](const MemoryRegion& x) { return r.address >= x.base && r.address < x.end(); });
        if (region != regions.end() && region->executable) it->setText(3, instructionText(ws_, r.address));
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
