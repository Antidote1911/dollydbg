#include "classestool.h"

#include "analysis.hpp"
#include "analysistools.h"
#include "delphi.hpp"
#include "emptyhint.h"
#include "symbols.hpp"
#include "style.h"
#include "theme.h"
#include "workspace.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSettings>
#include <QSet>
#include <QSignalBlocker>
#include <QToolButton>
#include <QTreeWidget>

using namespace cm;

namespace {
enum Role { AddressRole = Qt::UserRole, ClassRole, SearchRole, LibraryRole, SortRole, TableRole, FullNameRole, ParentVmtRole };
enum Column { NameColumn, BasesColumn, SizeColumn, UnitColumn, VmtColumn };

class Row : public QTreeWidgetItem {
public:
    using QTreeWidgetItem::QTreeWidgetItem;
    bool operator<(const QTreeWidgetItem& o) const override
    {
        if (parent()) return data(0, SortRole).toULongLong() < o.data(0, SortRole).toULongLong(); // méthodes : ordre de la table
        const int c = treeWidget()->sortColumn();
        if (c == SizeColumn || c == VmtColumn) return data(c, SortRole).toULongLong() < o.data(c, SortRole).toULongLong();
        return text(c).compare(o.text(c), Qt::CaseInsensitive) < 0;
    }
};

QString brief(QString name) { return name.remove(QLatin1String("(anonymous namespace)::")).remove(QLatin1String("`anonymous namespace'::")); }

QString baseText(const CppClass& c)
{
    QStringList out;
    for (const CppClass::Base& b : c.bases) out << (b.isVirtual ? QStringLiteral("virtual ") : QString()) + QString::fromStdString(b.name);
    return out.join(QStringLiteral(", "));
}
} // namespace

ClassesTool::ClassesTool(Workspace& ws, QWidget* parent) : QWidget(parent), ws_(ws)
{
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* strip = new QWidget;
    strip->setObjectName("ToolBarStrip");
    strip->setAttribute(Qt::WA_StyledBackground);
    auto* bar = new QHBoxLayout(strip);
    bar->setContentsMargins(6, 4, 6, 4);
    bar->setSpacing(4);
    lay->addWidget(strip);
    module_ = new QComboBox;
    module_->setMinimumContentsLength(14);
    module_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    module_->setToolTip(tr("Module analysé"));
    bar->addWidget(module_);
    library_ = theme::iconButton("library", tr("Afficher les classes de la bibliothèque C++"));
    library_->setObjectName(QStringLiteral("libraryClasses"));
    library_->setCheckable(true);
    library_->setChecked(QSettings().value(QStringLiteral("classes/library"), false).toBool());
    library_->hide();
    bar->addWidget(library_);
    filter_ = new QLineEdit;
    filter_->setObjectName(QStringLiteral("filter")); // ui.filter
    filter_->setPlaceholderText(tr("Filtrer…"));
    filter_->setClearButtonEnabled(true);
    bar->addWidget(filter_, 1);
    count_ = new QLabel;
    count_->setObjectName("Dim");
    bar->addWidget(count_);

    lookupBar_ = new QWidget;
    auto* lookup = new QHBoxLayout(lookupBar_);
    lookup->setContentsMargins(6, 2, 6, 2);
    object_ = new QLineEdit;
    object_->setObjectName("delphiObject");
    object_->setPlaceholderText(tr("Adresse d’un objet Delphi ou de sa VMT"));
    object_->setAccessibleName(object_->placeholderText());
    object_->setClearButtonEnabled(true);
    auto* find = theme::iconButton("search", tr("Identifier la classe Delphi"));
    lookup->addWidget(object_, 1);
    lookup->addWidget(find);
    lay->addWidget(lookupBar_);
    hierarchy_ = new QLabel;
    hierarchy_->setObjectName("delphiHierarchy");
    hierarchy_->setTextFormat(Qt::PlainText);
    hierarchy_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    hierarchy_->setWordWrap(true);
    hierarchy_->setMargin(4);
    lay->addWidget(hierarchy_);
    connect(find, &QToolButton::clicked, this, &ClassesTool::findDelphiObject);
    connect(object_, &QLineEdit::returnPressed, this, &ClassesTool::findDelphiObject);
    connect(object_, &QLineEdit::textEdited, this, [this] { hierarchy_->hide(); });

    tree_ = new QTreeWidget;
    tree_->setObjectName(QStringLiteral("classes"));
    tree_->setHeaderLabels({tr("Classe"), tr("Hérite de"), tr("Taille"), tr("Unité"), QStringLiteral("VMT")});
    tree_->setAccessibleName(tr("Classes et méthodes"));
    connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item) { showHierarchy(item); });
    tree_->setUniformRowHeights(true);
    tree_->setAlternatingRowColors(true);
    tree_->setFont(theme::monospaceFont());
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    tree_->setExpandsOnDoubleClick(false);
    tree_->header()->setStretchLastSection(false);
    tree_->header()->setSectionResizeMode(BasesColumn, QHeaderView::Stretch);
    tree_->setColumnWidth(NameColumn, 26 * tree_->fontMetrics().averageCharWidth());
    tree_->setSortingEnabled(true);
    tree_->sortByColumn(NameColumn, Qt::AscendingOrder);
    lay->addWidget(tree_, 1);
    new EmptyHint(tree_, [this] {
        if (!ws_.isOpen()) return QString();
        if (module_->count() == 0) return tr("Module pas encore analysé : Analyse › Analyser le module du CPU.");
        return byName_.isEmpty() ? tr("Ce module ne décrit aucune classe C++ ou Delphi.") : tr("Aucune classe ne correspond au filtre.");
    });

    connect(filter_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    connect(module_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(library_, &QToolButton::toggled, this, [this](bool shown) {
        QSettings().setValue(QStringLiteral("classes/library"), shown);
        applyFilter();
    });
    connect(tree_, &QTreeWidget::itemExpanded, this, &ClassesTool::addMethods);
    connect(tree_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* it) { activate(it); });
    connect(tree_, &QWidget::customContextMenuRequested, this, &ClassesTool::showMenu);
    connect(&ws, &Workspace::analysisFinished, this, [this] { refreshModules(); });
    connect(&ws, &Workspace::processChanged, this, [this] { refreshModules(); });
    refreshModules();
}

void ClassesTool::refreshModules()
{
    const QVariant keep = module_->currentData();
    {
        const QSignalBlocker block(module_);
        module_->clear();
        for (const auto& a : ws_.analyses()) module_->addItem(QString::fromStdString(a->module.name), QVariant::fromValue<qulonglong>(a->module.base));
        module_->setCurrentIndex(std::max(0, module_->findData(keep)));
    }
    rebuild();
}

void ClassesTool::rebuild()
{
    tree_->clear();
    byName_.clear();
    byVmt_.clear();
    object_->clear();
    hierarchy_->hide();
    const uint64_t base = module_->currentData().toULongLong();
    const auto a = module_->currentIndex() >= 0 ? ws_.analysis(base) : nullptr;
    QList<QTreeWidgetItem*> items;
    bool library = false;
    auto add = [&](const QString& name, const QString& bases, uint64_t size, size_t methods, uint64_t address, int index) {
        auto* it = new Row;
        it->setText(NameColumn, brief(name));
        it->setToolTip(NameColumn, name);
        it->setData(0, FullNameRole, name);
        it->setText(BasesColumn, brief(bases));
        it->setToolTip(BasesColumn, bases);
        if (size) it->setText(SizeColumn, QString::number(size, 16).toUpper());
        it->setData(SizeColumn, SortRole, QVariant::fromValue<qulonglong>(size));
        it->setTextAlignment(SizeColumn, Qt::AlignRight);
        it->setData(0, AddressRole, QVariant::fromValue<qulonglong>(address));
        it->setData(0, ClassRole, index);
        if (methods) it->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        byName_.insert(name, it);
        items << it;
        return it;
    };
    if (a) {
        for (size_t i = 0; i < a->classes.size(); ++i) {
            const CppClass& c = a->classes[i];
            // Fonction anonyme rangée dans un std::function : décrite, mais ce n'est pas une classe du programme.
            if (c.tables.empty() && (c.name.find("{lambda") != std::string::npos || c.name.find("<lambda") != std::string::npos)) continue;
            size_t methods = 0;
            QString search;
            for (const CppClass::Table& t : c.tables) {
                if (t.offset == 0 && !methods) methods = t.methods.size();
                for (const std::string& n : t.names) search += QString::fromStdString(n) + QLatin1Char(' ');
            }
            for (const auto& ctor : c.constructors) search += QString::fromStdString(ctor.name) + QLatin1Char(' ');
            for (const auto& field : c.fields) search += QString::fromStdString(field.name()) + QLatin1Char(' ');
            QTreeWidgetItem* it = add(QString::fromStdString(c.name), baseText(c), c.size, methods + c.constructors.size() + c.fields.size(), c.tables.empty() ? 0 : c.tables.front().address, static_cast<int>(i));
            it->setData(0, SearchRole, search);
            it->setData(0, LibraryRole, c.library());
            library |= c.library();
            if (c.abstract) it->setToolTip(NameColumn, it->toolTip(NameColumn) + QLatin1Char('\n') + tr("Classe abstraite : aucun objet n'a exactement ce type."));
            if (c.tables.empty()) it->setForeground(NameColumn, Colors::Dim);
        }
        const auto delphi = ws_.symbols()->delphiClasses(base);
        for (const DelphiClass& c : delphi) {
            const auto p = c.parentVmt ? ws_.symbols()->delphiClassAt(c.parentVmt) : std::nullopt;
            QTreeWidgetItem* it = add(QString::fromStdString(c.name), p ? QString::fromStdString(p->name) : QString(), c.instanceSize, 0, c.vmt, -1);
            const auto vmt = QString::fromStdString(hexAddress(c.vmt));
            it->setData(0, SearchRole, QString::fromStdString(c.unit) + QLatin1Char(' ') + vmt);
            it->setData(0, ParentVmtRole, QVariant::fromValue<qulonglong>(c.parentVmt));
            it->setText(UnitColumn, QString::fromStdString(c.unit));
            it->setText(VmtColumn, vmt);
            it->setData(VmtColumn, SortRole, QVariant::fromValue<qulonglong>(c.vmt));
            byVmt_.insert(c.vmt, it);
            if (!c.unit.empty()) it->setToolTip(NameColumn, it->text(NameColumn) + QLatin1Char('\n') + tr("Unité : %1").arg(QString::fromStdString(c.unit)));
            it->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        }
    }
    lookupBar_->setVisible(!byVmt_.isEmpty());
    tree_->setColumnHidden(UnitColumn, byVmt_.isEmpty());
    tree_->setColumnHidden(VmtColumn, byVmt_.isEmpty());
    library_->setVisible(library);
    tree_->setSortingEnabled(false);
    tree_->addTopLevelItems(items);
    tree_->setSortingEnabled(true);
    tree_->resizeColumnToContents(SizeColumn);
    if (!byVmt_.isEmpty()) tree_->resizeColumnToContents(VmtColumn);
    applyFilter();
}

void ClassesTool::applyFilter()
{
    const QString f = filter_->text().trimmed();
    int shown = 0;
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        QTreeWidgetItem* it = tree_->topLevelItem(i);
        const bool match = f.isEmpty() || it->data(0, FullNameRole).toString().contains(f, Qt::CaseInsensitive) || it->text(BasesColumn).contains(f, Qt::CaseInsensitive) ||
                           it->data(0, SearchRole).toString().contains(f, Qt::CaseInsensitive);
        const bool visible = match && (library_->isChecked() || !it->data(0, LibraryRole).toBool());
        it->setHidden(!visible);
        shown += visible;
    }
    count_->setText(tr("%1 / %2").arg(shown).arg(tree_->topLevelItemCount()));
}

void ClassesTool::addMethods(QTreeWidgetItem* item)
{
    if (item->childCount() || item->parent()) return;
    const auto a = ws_.analysis(module_->currentData().toULongLong());
    if (!a) return;
    qulonglong order = 0;
    auto add = [&](const QString& name, const QString& detail, uint64_t address) {
        auto* m = new Row(item);
        m->setText(NameColumn, name);
        m->setText(BasesColumn, detail);
        m->setToolTip(BasesColumn, detail);
        m->setData(0, AddressRole, QVariant::fromValue<qulonglong>(address));
        m->setData(0, SortRole, order++);
        if (!address) m->setForeground(NameColumn, Colors::Dim);
        return m;
    };
    const int index = item->data(0, ClassRole).toInt();
    if (index < 0) { // Delphi : les méthodes portent le nom de la classe
        const std::string prefix = item->data(0, FullNameRole).toString().toStdString() + ".";
        for (const AnalyzedFunction& f : a->functions)
            if (f.name.starts_with(prefix)) add(QString::fromStdString(f.name.substr(prefix.size())), {}, f.start);
        if (!item->childCount()) item->setChildIndicatorPolicy(QTreeWidgetItem::DontShowIndicator);
        return;
    }
    const CppClass& c = a->classes[static_cast<size_t>(index)];
    for (const auto& f : c.fields) {
        const auto detail = f.methods == 1 ? tr("Champ déduit dans une méthode") : tr("Champ déduit dans %1 méthodes").arg(f.methods);
        auto* field = add(QString::fromStdString(f.name()), detail, f.firstUse);
        field->setText(SizeColumn, QString::number(f.size));
        field->setTextAlignment(SizeColumn, Qt::AlignRight);
        field->setToolTip(NameColumn, tr("Premier accès observé dans le code"));
    }
    for (const auto& ctor : c.constructors)
        add(QString::fromStdString(ctor.name), tr("Constructeur"), ctor.address);
    int64_t last = -1;
    for (const CppClass::Table& t : c.tables) {
        if (t.offset == last) continue; // table de construction
        last = t.offset;
        if (t.offset) {
            const auto b = std::find_if(c.bases.begin(), c.bases.end(), [&](const auto& x) { return x.offset == t.offset; });
            auto* head = add(b != c.bases.end() ? tr("Objet de base %1, à +0x%2").arg(QString::fromStdString(b->name)).arg(t.offset, 0, 16) : tr("Objet de base à +0x%1").arg(t.offset, 0, 16), {}, t.address);
            head->setData(0, TableRole, true);
            head->setForeground(NameColumn, Colors::Dim);
        }
        for (size_t i = 0; i < t.methods.size(); ++i) {
            const uint64_t m = t.methods[i];
            QString name = i < t.names.size() ? QString::fromStdString(t.names[i]) : QString();
            if (name == QLatin1String("~")) name = QLatin1Char('~') + QString::fromStdString(c.shortName());
            else if (name == QLatin1String("~delete")) name = tr("~%1 (libère l'objet)").arg(QString::fromStdString(c.shortName()));
            const QString code = m ? codeLocation(ws_, m) : QString();
            const bool pure = !m || code.contains(QLatin1String("__cxa_pure_virtual")) || code.contains(QLatin1String("_purecall"));
            add(name, pure ? tr("non définie ici") : code, pure ? 0 : m);
        }
    }
}

void ClassesTool::activate(QTreeWidgetItem* item)
{
    const uint64_t at = item->data(0, AddressRole).toULongLong();
    if (!item->parent()) item->setExpanded(!item->isExpanded());
    else if (at && item->data(0, TableRole).toBool()) emit ws_.dataRequested(at);
    else if (at) emit ws_.codeRequested(at);
}

void ClassesTool::select(const QString& name)
{
    showItem(byName_.value(name));
}

void ClassesTool::showItem(QTreeWidgetItem* it)
{
    if (!it) return;
    if (it->data(0, LibraryRole).toBool()) library_->setChecked(true);
    if (it->isHidden()) filter_->clear();
    tree_->setCurrentItem(it);
    tree_->scrollToItem(it);
}

void ClassesTool::showHierarchy(QTreeWidgetItem* item)
{
    if (item && item->parent()) item = item->parent();
    if (!item || item->data(0, ClassRole).toInt() >= 0) return hierarchy_->hide();
    QStringList names;
    QSet<QTreeWidgetItem*> visited;
    while (item && !visited.contains(item) && visited.size() < 64) {
        visited.insert(item);
        const auto unit = item->text(UnitColumn);
        names << (unit.isEmpty() ? QString() : unit + QLatin1Char('.')) + item->text(NameColumn);
        item = byVmt_.value(item->data(0, ParentVmtRole).toULongLong());
    }
    hierarchy_->setText(names.join(QStringLiteral(" → ")));
    hierarchy_->show();
}

void ClassesTool::findDelphiObject()
{
    const auto address = ws_.resolve(object_->text().trimmed());
    if (address) {
        const auto match = ws_.symbols()->delphiObjectAt(*address);
        if (!match.hierarchy.empty()) {
            const auto& c = match.hierarchy.front();
            if (auto* item = byVmt_.value(c.vmt)) {
                showItem(item);
                showHierarchy(item);
                tree_->setFocus();
                return;
            }
        }
    }
    hierarchy_->setText(address ? tr("Aucune classe Delphi de ce module ne correspond à cette adresse.") : tr("Adresse inconnue."));
    hierarchy_->show();
}

void ClassesTool::showMenu(const QPoint& pos)
{
    QTreeWidgetItem* it = tree_->itemAt(pos);
    if (!it) return;
    const uint64_t at = it->data(0, AddressRole).toULongLong();
    const QString name = it->parent() ? it->text(NameColumn) : it->data(0, FullNameRole).toString();
    QMenu m(this);
    if (it->parent()) {
        if (at && !it->data(0, TableRole).toBool()) {
            m.addAction(tr("Afficher dans le CPU"), this, [this, at] { emit ws_.codeRequested(at); });
            m.addAction(tr("Appelants et références"), this, [this, at] { analysisqueries::references(ws_, at); });
            m.addAction(theme::icon("lab"), tr("Étudier dans le Labo"), this, [this, at] { emit ws_.labRequested(at); });
            m.addAction(tr("Point d'arrêt"), this, [this, at] { ws_.toggleBreakpoint(at); });
        }
    } else {
        const uint64_t place = module_->currentData().toULongLong();
        const bool cpp = it->data(0, ClassRole).toInt() >= 0;
        m.addAction(theme::icon("search"), tr("Objets de cette classe en mémoire"), this, [this, place, name] { ws_.findObjects(place, name); })->setEnabled(at || cpp);
        if (at) {
            m.addAction(tr("Code qui crée ou détruit l'objet"), this, [this, at] { analysisqueries::references(ws_, at); });
            m.addAction(tr("Table des méthodes dans l'hexa"), this, [this, at] { emit ws_.dataRequested(at); });
        }
        const QStringList bases = it->toolTip(BasesColumn).split(QStringLiteral(", "), Qt::SkipEmptyParts);
        if (auto* parent = byVmt_.value(it->data(0, ParentVmtRole).toULongLong())) {
            const auto vmt = parent->data(0, AddressRole).toULongLong();
            m.addAction(tr("Aller à %1").arg(parent->text(NameColumn)), this, [this, vmt] { showItem(byVmt_.value(vmt)); });
        }
        if (cpp) for (QString base : bases) {
            if (base.startsWith(QLatin1String("virtual "))) base.remove(0, 8);
            if (byName_.contains(base)) m.addAction(tr("Aller à %1").arg(base), this, [this, base] { select(base); });
        }
    }
    m.addAction(tr("Copier le nom"), this, [name] { QApplication::clipboard()->setText(name); });
    m.exec(tree_->viewport()->mapToGlobal(pos));
}
