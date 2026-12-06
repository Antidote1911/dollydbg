#include "signalsdialog.h"

#include "debugger.hpp"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSettings>
#include <QTableWidget>
#include <QVBoxLayout>

using namespace cm;

namespace {
enum Col { ColStop, ColPass, ColName, ColDescription };

QTableWidgetItem* checkItem(bool on)
{
    auto* i = new QTableWidgetItem;
    i->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable | Qt::ItemIsSelectable);
    i->setCheckState(on ? Qt::Checked : Qt::Unchecked);
    return i;
}
} // namespace

SignalsDialog::SignalsDialog(QWidget* parent) : QDialog(parent)
{
#ifdef _WIN32
    setWindowTitle(tr("Exceptions"));
    const QString intro = tr("Exceptions levées par le programme. « Arrêter » : le débogueur s'arrête dessus (première chance). "
                             "« Transmettre » : le programme la reçoit à la reprise et peut la traiter ; sinon elle est "
                             "considérée comme réglée.");
#else
    setWindowTitle(tr("Signaux"));
    const QString intro = tr("Signaux reçus par le programme. « Arrêter » : le débogueur s'arrête dessus. « Transmettre » : "
                             "le programme le reçoit à la reprise (son gestionnaire s'exécute, ou il se termine) ; sinon le "
                             "signal est perdu pour lui. À l'arrêt, Débogage › Continuer sans le signal l'annule une fois.");
#endif
    resize(780, 560);
    auto* lay = new QVBoxLayout(this);
    auto* label = new QLabel(intro);
    label->setWordWrap(true);
    lay->addWidget(label);

    table_ = new QTableWidget(0, 4);
    table_->setHorizontalHeaderLabels({tr("Arrêter"), tr("Transmettre"), tr("Nom"), tr("Description")});
    table_->verticalHeader()->hide();
    table_->verticalHeader()->setDefaultSectionSize(20);
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->horizontalHeader()->resizeSection(ColStop, 70);
    table_->horizontalHeader()->resizeSection(ColPass, 90);
    table_->horizontalHeader()->resizeSection(ColName, 260);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->setAlternatingRowColors(true);
    QSettings s;
    s.beginGroup(QStringLiteral("signals"));
    for (const SignalInfo& i : DebugSession::knownSignals()) {
        const QString key = QString::number(i.code);
        const int row = table_->rowCount();
        table_->insertRow(row);
        table_->setItem(row, ColStop, checkItem(s.value(key + "/stop", i.defaults.stop).toBool()));
        table_->setItem(row, ColPass, checkItem(s.value(key + "/pass", i.defaults.pass).toBool()));
        auto* name = new QTableWidgetItem(QString::fromLatin1(i.name));
        name->setData(Qt::UserRole, i.code);
        table_->setItem(row, ColName, name);
        table_->setItem(row, ColDescription, new QTableWidgetItem(tr(i.description)));
    }
    lay->addWidget(table_, 1);

    auto* other = new QHBoxLayout;
    other->addWidget(new QLabel(tr("Autres codes :")));
    otherStop_ = new QCheckBox(tr("Arrêter"));
    otherPass_ = new QCheckBox(tr("Transmettre"));
    otherStop_->setChecked(s.value("other/stop", false).toBool());
    otherPass_->setChecked(s.value("other/pass", true).toBool());
    other->addWidget(otherStop_);
    other->addWidget(otherPass_);
    other->addStretch();
    lay->addLayout(other);
    s.endGroup();

    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel | QDialogButtonBox::RestoreDefaults);
    lay->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, [this] {
        save();
        accept();
    });
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(box->button(QDialogButtonBox::RestoreDefaults), &QPushButton::clicked, this, [this] {
        const auto& list = DebugSession::knownSignals();
        for (int r = 0; r < table_->rowCount(); ++r) {
            table_->item(r, ColStop)->setCheckState(list[static_cast<size_t>(r)].defaults.stop ? Qt::Checked : Qt::Unchecked);
            table_->item(r, ColPass)->setCheckState(list[static_cast<size_t>(r)].defaults.pass ? Qt::Checked : Qt::Unchecked);
        }
        otherStop_->setChecked(false);
        otherPass_->setChecked(true);
    });
}

void SignalsDialog::save()
{
    QSettings s;
    s.beginGroup(QStringLiteral("signals"));
    for (int r = 0; r < table_->rowCount(); ++r) {
        const QString key = QString::number(table_->item(r, ColName)->data(Qt::UserRole).toUInt());
        s.setValue(key + "/stop", table_->item(r, ColStop)->checkState() == Qt::Checked);
        s.setValue(key + "/pass", table_->item(r, ColPass)->checkState() == Qt::Checked);
    }
    s.setValue("other/stop", otherStop_->isChecked());
    s.setValue("other/pass", otherPass_->isChecked());
}
