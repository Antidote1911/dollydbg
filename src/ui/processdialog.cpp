// Repris de CheatMagic (licence MIT).
#include "processdialog.h"

#include "process.hpp"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QTreeWidget>
#include <QVBoxLayout>

ProcessDialog::ProcessDialog(QWidget* parent) : QDialog(parent)
{
    setWindowTitle(tr("Ouvrir un processus"));
    resize(720, 560);
    auto* lay = new QVBoxLayout(this);
    filter_ = new QLineEdit;
    filter_->setPlaceholderText(tr("Filtrer par nom, PID ou chemin…"));
    filter_->setClearButtonEnabled(true);
    lay->addWidget(filter_);
    tree_ = new QTreeWidget;
    tree_->setAccessibleName(tr("Processus"));
    tree_->setHeaderLabels({tr("PID"), tr("Nom"), tr("Chemin")});
    tree_->setRootIsDecorated(false);
    tree_->setSortingEnabled(true);
    tree_->setAlternatingRowColors(true);
    tree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    lay->addWidget(tree_);
    debug_ = new QCheckBox(tr("Attacher le débogueur"));
    debug_->setToolTip(tr("Attache aussi le débogueur (points d'arrêt, pas à pas). Le programme continue de tourner."));
    debug_->setChecked(QSettings().value("attachDebuggerOnOpen", true).toBool());
    lay->addWidget(debug_);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Open | QDialogButtonBox::Cancel);
    auto* refreshBtn = box->addButton(tr("Rafraîchir"), QDialogButtonBox::ActionRole);
    lay->addWidget(box);

    connect(filter_, &QLineEdit::textChanged, this, &ProcessDialog::applyFilter);
    connect(refreshBtn, &QPushButton::clicked, this, &ProcessDialog::refresh);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    auto accept = [this] {
        auto* it = tree_->currentItem();
        if (!it || it->isHidden()) return;
        pid_ = it->data(0, Qt::UserRole).toUInt();
        QSettings().setValue("attachDebuggerOnOpen", debug_->isChecked());
        QDialog::accept();
    };
    connect(box, &QDialogButtonBox::accepted, this, accept);
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, accept);
    refresh();
    filter_->setFocus();
}

bool ProcessDialog::attachDebugger() const { return debug_->isChecked(); }

void ProcessDialog::refresh()
{
    tree_->clear();
    for (auto& p : cm::Process::enumerate()) {
        auto* it = new QTreeWidgetItem;
        it->setData(0, Qt::DisplayRole, p.pid);
        it->setData(0, Qt::UserRole, p.pid);
        it->setText(1, QString::fromStdString(p.name));
        it->setText(2, QString::fromStdString(p.path));
        tree_->addTopLevelItem(it);
    }
    tree_->sortItems(0, Qt::DescendingOrder); // les plus récents d'abord
    tree_->resizeColumnToContents(0);
    tree_->setColumnWidth(1, 220);
    applyFilter();
}

void ProcessDialog::applyFilter()
{
    const QString f = filter_->text().trimmed();
    QTreeWidgetItem* first = nullptr;
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        auto* it = tree_->topLevelItem(i);
        bool show = f.isEmpty() || it->text(0).contains(f) || it->text(1).contains(f, Qt::CaseInsensitive) ||
                    it->text(2).contains(f, Qt::CaseInsensitive);
        it->setHidden(!show);
        if (show && !first) first = it;
    }
    if (first && (!tree_->currentItem() || tree_->currentItem()->isHidden())) tree_->setCurrentItem(first);
}
