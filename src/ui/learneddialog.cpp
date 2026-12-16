#include "learneddialog.h"

#include "process.hpp"
#include "theme.h"
#include "workspace.h"

#include <QApplication>
#include <QCheckBox>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>

LearnedDialog::LearnedDialog(Workspace& ws, uint64_t address, QWidget* parent) : QDialog(parent), ws_(ws), address_(address)
{
    setWindowTitle(tr("Noms appris"));
    resize(620, 460);
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("DollyDbg peut retenir les noms des fonctions d'un programme qui a ses symboles, et les redonner aux mêmes fonctions "
                                "dans un programme qui ne les a plus : une autre version, ou un autre programme qui utilise la même bibliothèque."));
    intro->setWordWrap(true);
    lay->addWidget(intro);

    const auto analysis = ws.analysis(address);
    const auto named = analysis ? std::count_if(analysis->functions.begin(), analysis->functions.end(), [](const cm::AnalyzedFunction& f) { return f.named() && !f.deduced; }) : 0;
    const QString module = analysis ? QString::fromStdString(analysis->module.name) : QString();
    auto* what = new QLabel(analysis ? tr("Module du CPU : %1, %2 fonctions nommées sur %3").arg(module, QLocale().toString(qint64(named)), QLocale().toString(qint64(analysis->functions.size())))
                                     : tr("Ouvrez un programme et analysez-le pour retenir ses noms."));
    what->setWordWrap(true);
    lay->addWidget(what);
    auto* row = new QHBoxLayout;
    name_ = new QLineEdit(QFileInfo(module).completeBaseName());
    name_->setObjectName(QStringLiteral("learnedName"));
    name_->setPlaceholderText(tr("Nom de la base"));
    learn_ = new QPushButton(tr("Apprendre"));
    learn_->setObjectName(QStringLiteral("learnNames"));
    row->addWidget(name_, 1);
    row->addWidget(learn_);
    lay->addLayout(row);
    library_ = new QCheckBox(tr("C'est une bibliothèque : mettre ses fonctions à part dans la liste"));
    lay->addWidget(library_);
    result_ = new QLabel;
    result_->setWordWrap(true);
    result_->hide();
    lay->addWidget(result_);
    for (QWidget* w : {static_cast<QWidget*>(name_), static_cast<QWidget*>(learn_), static_cast<QWidget*>(library_)}) w->setEnabled(analysis != nullptr);

    list_ = new QTreeWidget;
    list_->setObjectName(QStringLiteral("learnedBases"));
    list_->setRootIsDecorated(false);
    list_->setAlternatingRowColors(true);
    list_->setHeaderLabels({tr("Base"), tr("Fonctions"), tr("Programme"), tr("Contenu")});
    list_->header()->setStretchLastSection(false);
    list_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    list_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    lay->addWidget(list_, 1);

    auto* box = new QDialogButtonBox(QDialogButtonBox::Close);
    forget_ = box->addButton(tr("Supprimer"), QDialogButtonBox::ActionRole);
    forget_->setObjectName(QStringLiteral("forgetNames"));
    auto* open = box->addButton(tr("Ouvrir le dossier"), QDialogButtonBox::ActionRole);
    open->setToolTip(tr("Une base est un fichier : copiez-la pour la donner à quelqu'un ou l'installer sur une autre machine."));
    lay->addWidget(box);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(open, &QPushButton::clicked, this, [] {
        QDir().mkpath(learnedfunctions::folder());
        QDesktopServices::openUrl(QUrl::fromLocalFile(learnedfunctions::folder()));
    });
    connect(learn_, &QPushButton::clicked, this, &LearnedDialog::learn);
    connect(forget_, &QPushButton::clicked, this, &LearnedDialog::forget);
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this] { forget_->setEnabled(!list_->selectedItems().isEmpty()); });
    fill();
}

void LearnedDialog::fill()
{
    bases_ = learnedfunctions::all();
    list_->clear();
    for (const LearnedBase& b : bases_) {
        auto* i = new QTreeWidgetItem(list_, {b.name, QLocale().toString(b.functions), tr("%1 bits").arg(b.bits), b.library ? tr("Bibliothèque") : tr("Programme")});
        i->setTextAlignment(1, Qt::AlignRight | Qt::AlignVCenter);
    }
    forget_->setEnabled(false);
}

void LearnedDialog::learn()
{
    const QString name = name_->text().simplified();
    if (std::any_of(bases_.begin(), bases_.end(), [&](const LearnedBase& b) { return b.name == name; }) &&
        QMessageBox::question(this, windowTitle(), tr("Remplacer la base « %1 » ?").arg(name)) != QMessageBox::Yes)
        return;
    QString error;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const int count = ws_.learnFunctions(address_, name, library_->isChecked(), error);
    QApplication::restoreOverrideCursor();
    result_->setText(error.isEmpty() ? tr("%1 fonctions retenues. Elles seront reconnues à la prochaine analyse d'un programme sans symboles.").arg(QLocale().toString(count)) : error);
    result_->show();
    fill();
}

void LearnedDialog::forget()
{
    const int i = list_->indexOfTopLevelItem(list_->currentItem());
    if (i < 0 || i >= bases_.size()) return;
    if (QMessageBox::question(this, windowTitle(), tr("Supprimer la base « %1 » ?").arg(bases_[i].name)) != QMessageBox::Yes) return;
    learnedfunctions::forget(bases_[i]);
    fill();
}
