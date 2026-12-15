#include "trainerdialog.h"

#include "stubform.h"
#include "trainer.hpp"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

using namespace cm;

namespace {
enum Col { ColInclude, ColName, ColAction, ColValue, ColMods, ColKey, ColCount };
}

TrainerDialog::TrainerDialog(const std::vector<CheatEntry>& entries, const QString& processName, QWidget* parent)
    : QDialog(parent), entries_(entries)
{
    setWindowTitle(tr("Générer un trainer autonome"));
    resize(900, 720);
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Le trainer est un petit exécutable <b>sans aucune dépendance</b>, avec une fenêtre façon "
                                "« keygen » (scroller, musique tracker) : il attend le jeu, puis active les cheats par "
                                "raccourcis clavier globaux ou d'un clic."));
    intro->setWordWrap(true);
    lay->addWidget(intro);
    process_ = new QLineEdit(processName);
    process_->setPlaceholderText(tr("Nom de l'exécutable du jeu, ex : game.exe"));
    form_ = new StubForm(tr("Trainer"), processName.isEmpty() ? tr("Mon trainer") : tr("Trainer %1").arg(processName),
                         tr("Processus du jeu :"), process_, QStringLiteral("trainer"), QDir::homePath());
    lay->addWidget(form_);

    table_ = new QTableWidget(0, ColCount);
    table_->setHorizontalHeaderLabels(
        {tr("Inclure"), tr("Nom du cheat"), tr("Action"), tr("Valeur"), tr("Modificateurs"), tr("Raccourci")});
    table_->horizontalHeaderItem(ColMods)->setToolTip(
        tr("Touches à maintenir avec le raccourci. Une lettre ou un chiffre seul se déclenche dès qu'on le tape en "
           "jeu : ajoutez-lui Ctrl, Alt ou Maj."));
    table_->horizontalHeader()->setSectionResizeMode(ColName, QHeaderView::Stretch);
    table_->verticalHeader()->hide();
    int nextKey = 1;
    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (e.kind == CheatEntry::Group) continue; // les groupes ne font qu'organiser la table
        int r = table_->rowCount();
        table_->insertRow(r);
        auto* inc = new QTableWidgetItem;
        inc->setCheckState(Qt::Checked);
        inc->setData(Qt::UserRole, static_cast<int>(i));
        table_->setItem(r, ColInclude, inc);
        table_->setItem(r, ColName, new QTableWidgetItem(e.description));
        auto* action = new QComboBox;
        if (e.kind == CheatEntry::Script) {
            action->addItem(QString::fromUtf8(trainerActionLabel(TrainerAction::ToggleScript)),
                            static_cast<int>(TrainerAction::ToggleScript));
        } else {
            for (auto a : {TrainerAction::ToggleFreeze, TrainerAction::SetValue, TrainerAction::AddValue}) {
                if (a == TrainerAction::AddValue && !isNumeric(e.type)) continue;
                action->addItem(QString::fromUtf8(trainerActionLabel(a)), static_cast<int>(a));
            }
        }
        table_->setCellWidget(r, ColAction, action);
        auto* val = new QTableWidgetItem(e.kind == CheatEntry::Script ? QString() : (e.display == "??" ? "" : e.display));
        if (e.kind == CheatEntry::Script) val->setFlags(Qt::NoItemFlags);
        table_->setItem(r, ColValue, val);
        auto* mods = new QComboBox;
        for (uint16_t m : {uint16_t(0), kHotkeyCtrl, kHotkeyAlt, kHotkeyShift, uint16_t(kHotkeyCtrl | kHotkeyAlt),
                           uint16_t(kHotkeyCtrl | kHotkeyShift), uint16_t(kHotkeyAlt | kHotkeyShift), kHotkeyModMask}) {
            QString label = QString::fromStdString(hotkeyModsName(m));
            label.chop(1); // « + » final
            mods->addItem(m ? label : QString::fromStdString(hotkeyName(HotKey::None)), m);
        }
        table_->setCellWidget(r, ColMods, mods);
        auto* key = new QComboBox;
        for (auto k : allHotkeys()) key->addItem(QString::fromStdString(hotkeyName(k)), static_cast<int>(k));
        if (nextKey <= 12) key->setCurrentIndex(nextKey++);
        table_->setCellWidget(r, ColKey, key);
    }
    table_->resizeColumnsToContents();
    table_->horizontalHeader()->setSectionResizeMode(ColName, QHeaderView::Stretch);
    lay->addWidget(table_, 1);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* gen = box->addButton(tr("Générer le trainer"), QDialogButtonBox::AcceptRole);
    gen->setObjectName("primary");
    lay->addWidget(box);

    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(gen, &QPushButton::clicked, this, &TrainerDialog::generate);
}

void TrainerDialog::generate()
{
    TrainerConfig cfg;
    cfg.processName = process_->text().trimmed().toStdString();
    if (cfg.processName.empty()) {
        QMessageBox::warning(this, tr("Trainer"), tr("Indiquez le nom du processus du jeu."));
        return;
    }
    for (int r = 0; r < table_->rowCount(); ++r) {
        if (table_->item(r, ColInclude)->checkState() != Qt::Checked) continue;
        const auto& e = entries_[static_cast<size_t>(table_->item(r, ColInclude)->data(Qt::UserRole).toInt())];
        TrainerCheat c;
        c.name = table_->item(r, ColName)->text().toStdString();
        c.action = static_cast<TrainerAction>(static_cast<QComboBox*>(table_->cellWidget(r, ColAction))->currentData().toInt());
        c.key = makeHotkey(static_cast<HotKey>(static_cast<QComboBox*>(table_->cellWidget(r, ColKey))->currentData().toInt()),
                           static_cast<uint16_t>(static_cast<QComboBox*>(table_->cellWidget(r, ColMods))->currentData().toUInt()));
        c.address = e.address.toStdString();
        c.type = e.type;
        c.hex = e.hex;
        c.sign = e.sign;
        c.value = table_->item(r, ColValue)->text().trimmed().toStdString();
        c.script = e.script.toStdString();
        if (c.action != TrainerAction::ToggleScript && !encodeValue(c.type, c.value, c.hex)) {
            QMessageBox::warning(this, tr("Trainer"),
                                 tr("Valeur invalide pour « %1 » : « %2 »").arg(QString::fromStdString(c.name),
                                                                               QString::fromStdString(c.value)));
            return;
        }
        if (c.key == HotKey::None)
            if (QMessageBox::question(this, tr("Trainer"),
                                      tr("« %1 » n'a pas de raccourci : il ne pourra pas être activé. Continuer ?")
                                          .arg(QString::fromStdString(c.name))) != QMessageBox::Yes)
                return;
        cfg.cheats.push_back(std::move(c));
    }
    if (cfg.cheats.empty()) {
        QMessageBox::warning(this, tr("Trainer"), tr("Aucun cheat sélectionné."));
        return;
    }
    if (!form_->fill(cfg)) return;
    const std::string stub = form_->stub();
    if (stub.empty()) return;
    std::string err;
    const QString out = form_->output();
    if (!buildTrainer(stub, QDir::toNativeSeparators(out).toStdString(), cfg, &err)) {
        QMessageBox::critical(this, tr("Trainer"), QString::fromStdString(err));
        return;
    }
    const QString packed = form_->finishCompression(out);
    QMessageBox::information(
        this, tr("Trainer généré"),
        tr("Trainer créé :\n%1\n\n%2 cheat(s). Lancez-le puis démarrez le jeu.%3")
                .arg(out)
                .arg(cfg.cheats.size())
                .arg(out.endsWith(".exe") ? QString() : tr("\nSous Linux : sudo %1 (accès mémoire + raccourcis globaux).").arg(out)) +
            (packed.isEmpty() ? QString() : QStringLiteral("\n\n") + packed));
    accept();
}
