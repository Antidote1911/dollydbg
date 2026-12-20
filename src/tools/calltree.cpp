#include "analysistools.h"
#include "analysis.hpp"
#include "theme.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QShowEvent>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>
#include <unordered_map>

namespace {
using Sites = std::vector<uint64_t>;
using Branches = std::map<uint64_t, Sites>;

class CallTree final : public QWidget {
public:
    explicit CallTree(Workspace& ws) : ws_(ws)
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(4, 4, 4, 4);
        auto* bar = new QHBoxLayout;
        function_ = new QLineEdit;
        function_->setPlaceholderText(tr("Fonction ou adresse"));
        function_->setAccessibleName(function_->placeholderText());
        auto* cpu = theme::iconButton("cpu", tr("Prendre la fonction du CPU comme racine"));
        direction_ = new QComboBox;
        direction_->setAccessibleName(tr("Sens des appels"));
        direction_->addItems({tr("Appelées"), tr("Appelants")});
        bar->addWidget(function_, 1);
        bar->addWidget(cpu);
        bar->addWidget(direction_);
        layout->addLayout(bar);
        hint_ = new QLabel;
        hint_->setTextFormat(Qt::PlainText);
        hint_->setWordWrap(true);
        hint_->setObjectName("Dim");
        layout->addWidget(hint_);
        tree_ = new QTreeWidget;
        tree_->setAccessibleName(tr("Arbre des appels"));
        tree_->setUniformRowHeights(true);
        tree_->setAlternatingRowColors(true);
        tree_->setHeaderHidden(true);
        tree_->setExpandsOnDoubleClick(false);
        tree_->setContextMenuPolicy(Qt::CustomContextMenu);
        layout->addWidget(tree_, 1);
        connect(&ws_, &Workspace::callTreeRequested, this, [this](uint64_t address) {
            selectRoot(address);
            emit ws_.toolRequested(QStringLiteral("calltree"));
        });
        connect(&ws_, &Workspace::processChanged, this, [this] {
            index_.reset();
            links_.clear();
            root_ = 0;
            tree_->clear();
            function_->clear();
            hint_->setText(ws_.isOpen() ? tr("Choisissez une fonction dans le CPU.") : tr("Aucun processus ouvert"));
            if (isVisible() && ws_.isOpen()) fromCpu();
        });
        connect(&ws_, &Workspace::analysisFinished, this, [this](uint64_t base) {
            if (auto mod = ws_.process().moduleAt(root_); mod && mod->base == base) rebuild();
        });
        connect(&ws_, &Workspace::labelsChanged, this, [this] { if (root_) rebuild(); });
        connect(cpu, &QToolButton::clicked, this, &CallTree::fromCpu);
        connect(function_, &QLineEdit::returnPressed, this, [this] {
            if (const auto a = ws_.resolve(function_->text().trimmed())) selectRoot(*a);
            else hint_->setText(tr("Adresse ou fonction introuvable."));
        });
        connect(direction_, &QComboBox::currentIndexChanged, this, [this] { index_.reset(); rebuild(); });
        connect(tree_, &QTreeWidget::itemExpanded, this, &CallTree::populate);
        connect(tree_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* item) { emit ws_.codeRequested(addressOf(item)); });
        connect(tree_, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
            auto* item = tree_->itemAt(pos);
            if (!item) return;
            const uint64_t a = addressOf(item);
            QMenu menu(this);
            menu.addAction(tr("Afficher dans le CPU"), this, [this, a] { emit ws_.codeRequested(a); });
            menu.addAction(tr("Prendre comme racine"), this, [this, a] { selectRoot(a); });
            if (item->parent()) {
                const auto& sites = links_.at(addressOf(item->parent())).at(a);
                auto* calls = menu.addMenu(tr("Sites d'appel (%1)").arg(sites.size()));
                for (uint64_t at : sites)
                    calls->addAction(codeLocation(ws_, at), this, [this, at] { emit ws_.codeRequested(at); });
            }
            menu.exec(tree_->viewport()->mapToGlobal(pos));
        });
        hint_->setText(tr("Aucun processus ouvert"));
    }

protected:
    void showEvent(QShowEvent* event) override
    {
        QWidget::showEvent(event);
        if (!root_ && ws_.isOpen()) fromCpu();
    }

private:
    static uint64_t addressOf(QTreeWidgetItem* item) { return item->data(0, Qt::UserRole).toULongLong(); }
    void fromCpu() { selectRoot(ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress()); }
    void selectRoot(uint64_t a)
    {
        root_ = a;
        function_->setText(a ? QStringLiteral("0x%1").arg(a, 0, 16) : QString());
        rebuild();
        if (a && !ws_.analysis(a) && ws_.process().moduleAt(a)) ws_.analyze(a);
    }

    void rebuild()
    {
        tree_->clear();
        const auto analysis = ws_.analysis(root_);
        if (!analysis) {
            hint_->setText(!ws_.isOpen() ? tr("Aucun processus ouvert") :
                           ws_.process().moduleAt(root_) ? tr("Analyse du module en cours…") : tr("Choisissez une fonction dans le CPU."));
            return;
        }
        const auto* f = analysis->functionAt(root_);
        if (!f) {
            hint_->setText(tr("Aucune fonction à cette adresse."));
            return;
        }
        // Un index pour le sens affiché. Déplier un nœud ne reparcourt jamais le module.
        if (index_ != analysis) {
            index_ = analysis;
            links_.clear();
            for (const auto& ref : analysis->refs) {
                if (ref.kind != cm::RefKind::Call) continue;
                const auto* caller = analysis->functionAt(ref.from);
                if (!caller) continue;
                const auto* callee = analysis->functionAt(ref.to);
                uint64_t from = caller->start, to = callee ? callee->start : ref.to;
                if (direction_->currentIndex()) std::swap(from, to);
                links_[from][to].push_back(ref.from);
            }
        }
        auto* root = node(nullptr, f->start, 0);
        root->setExpanded(true);
        hint_->setText(links_.contains(f->start) ? tr("Appels directs du module. Clic droit pour voir les sites d'appel.")
                                               : direction_->currentIndex() ? tr("Aucun appelant direct dans ce module.")
                                                                            : tr("Aucun appel direct dans cette fonction."));
    }

    QTreeWidgetItem* node(QTreeWidgetItem* parent, uint64_t address, size_t count)
    {
        bool cycle = false;
        for (auto* p = parent; p; p = p->parent())
            if (addressOf(p) == address) { cycle = true; break; }
        auto* item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
        item->setData(0, Qt::UserRole, QVariant::fromValue<qulonglong>(address));
        QString name = codeLocation(ws_, address);
        if (count > 1) name += QStringLiteral(" ×%1").arg(count);
        if (cycle) name += tr(" (récursion)");
        item->setText(0, name);
        item->setToolTip(0, name + QLatin1Char('\n') + QString::fromStdString(ws_.process().describeAddress(address)));
        if (!cycle && links_.contains(address)) item->setChildIndicatorPolicy(QTreeWidgetItem::ShowIndicator);
        return item;
    }
    void populate(QTreeWidgetItem* item)
    {
        if (item->childCount() || item->childIndicatorPolicy() != QTreeWidgetItem::ShowIndicator) return;
        for (const auto& [a, sites] : links_.at(addressOf(item))) node(item, a, sites.size());
    }

    Workspace& ws_;
    QLineEdit* function_;
    QComboBox* direction_;
    QLabel* hint_;
    QTreeWidget* tree_;
    uint64_t root_ = 0;
    std::shared_ptr<const cm::ModuleAnalysis> index_;
    std::unordered_map<uint64_t, Branches> links_;
};
} // namespace

QWidget* createCallTreeTool(Workspace& ws) { return new CallTree(ws); }
