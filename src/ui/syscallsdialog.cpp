#include "syscallsdialog.h"

#include "syscalls.hpp"

#include <QComboBox>
#include <QCompleter>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

using namespace cm;

namespace {
enum Col { ColName, ColNumber, ColAction };
}

SyscallsDialog::SyscallsDialog(const std::vector<SyscallCatch>& catches, QWidget* parent) : QDialog(parent)
{
    setWindowTitle(tr("Appels système"));
    resize(560, 440);
    auto* lay = new QVBoxLayout(this);
    auto* label = new QLabel(tr("Appels système surveillés (programmes Linux 64 bits). « Arrêter » : le programme s'arrête à "
                                "l'entrée de l'appel (arguments dans rdi, rsi, rdx, r10, r8, r9), puis à sa sortie (résultat "
                                "dans rax). « Journal » : une ligne par appel, avec ses arguments et son résultat, sans arrêt. "
                                "Un appel nommé l'emporte sur « tous les appels »."));
    label->setWordWrap(true);
    lay->addWidget(label);

    auto* add = new QHBoxLayout;
    name_ = new QComboBox;
    name_->setEditable(true);
    name_->setInsertPolicy(QComboBox::NoInsert);
    name_->setAccessibleName(tr("Appel système"));
    name_->addItem(tr("(tous les appels)"), -1);
    QStringList names;
    for (const auto& [nr, n] : syscallTable()) names << QString::fromLatin1(n);
    names.sort();
    for (const QString& n : names) name_->addItem(n, static_cast<qlonglong>(syscallNumber(n.toStdString())));
    name_->completer()->setCompletionMode(QCompleter::PopupCompletion);
    name_->completer()->setFilterMode(Qt::MatchContains);
    name_->setCurrentIndex(name_->findText(QStringLiteral("openat")));
    action_ = new QComboBox;
    action_->setAccessibleName(tr("Action"));
    action_->addItem(tr("Arrêter"), true);
    action_->addItem(tr("Journal"), false);
    auto* addBtn = new QPushButton(tr("Ajouter"));
    add->addWidget(name_, 1);
    add->addWidget(action_);
    add->addWidget(addBtn);
    lay->addLayout(add);

    table_ = new QTableWidget(0, 3);
    table_->setAccessibleName(tr("Appels système surveillés"));
    table_->setHorizontalHeaderLabels({tr("Appel système"), tr("Numéro"), tr("Action")});
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(22);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->resizeSection(ColName, 260);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    lay->addWidget(table_, 1);
    for (const SyscallCatch& c : catches) addRow(c.nr, c.stop);

    auto* row = new QHBoxLayout;
    auto* remove = new QPushButton(tr("Retirer"));
    auto* clear = new QPushButton(tr("Tout retirer"));
    row->addWidget(remove);
    row->addWidget(clear);
    row->addStretch();
    lay->addLayout(row);

    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    lay->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    // Entrée dans le champ : ajoute l'appel au lieu de fermer le dialogue.
    box->button(QDialogButtonBox::Ok)->setAutoDefault(false);
    box->button(QDialogButtonBox::Cancel)->setAutoDefault(false);
    addBtn->setDefault(true);
    connect(addBtn, &QPushButton::clicked, this, [this] {
        const QString text = name_->currentText().trimmed();
        const int idx = name_->findText(text);
        const long nr = idx >= 0 ? static_cast<long>(name_->itemData(idx).toLongLong()) : syscallNumber(text.toStdString());
        if (idx < 0 && nr < 0) {
            QMessageBox::warning(this, windowTitle(), tr("Appel système inconnu : %1").arg(text));
            return;
        }
        addRow(nr, action_->currentData().toBool());
    });
    connect(remove, &QPushButton::clicked, this, [this] {
        if (table_->currentRow() >= 0) table_->removeRow(table_->currentRow());
    });
    connect(clear, &QPushButton::clicked, this, [this] { table_->setRowCount(0); });
}

void SyscallsDialog::addRow(long nr, bool stop)
{
    int row = -1;
    for (int r = 0; r < table_->rowCount() && row < 0; ++r)
        if (table_->item(r, ColName)->data(Qt::UserRole).toLongLong() == nr) row = r; // déjà là : l'action est remplacée
    if (row < 0) {
        row = table_->rowCount();
        table_->insertRow(row);
        auto* name = new QTableWidgetItem(nr < 0 ? tr("(tous les appels)") : QString::fromStdString(syscallName(nr)));
        name->setData(Qt::UserRole, static_cast<qlonglong>(nr));
        table_->setItem(row, ColName, name);
        table_->setItem(row, ColNumber, new QTableWidgetItem(nr < 0 ? QString() : QString::number(nr)));
        table_->setItem(row, ColAction, new QTableWidgetItem);
    }
    table_->item(row, ColAction)->setText(stop ? tr("Arrêter") : tr("Journal"));
    table_->item(row, ColAction)->setData(Qt::UserRole, stop);
    table_->setCurrentCell(row, ColName);
}

std::vector<SyscallCatch> SyscallsDialog::catches() const
{
    std::vector<SyscallCatch> out;
    for (int r = 0; r < table_->rowCount(); ++r)
        out.push_back({static_cast<long>(table_->item(r, ColName)->data(Qt::UserRole).toLongLong()),
                       table_->item(r, ColAction)->data(Qt::UserRole).toBool()});
    return out;
}
