#include "patcherdialog.h"

#include "hexeditor.h"
#include "patcher.hpp"
#include "stubform.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QGuiApplication>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>

using namespace cm;

PatcherDialog::PatcherDialog(HexDocument* a, HexDocument* b, QWidget* parent) : QDialog(parent), a_(a), b_(b)
{
    setWindowTitle(tr("Générer un patcher autonome"));
    resize(780, 520);
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Le patcher est un petit exécutable <b>sans aucune dépendance</b>, avec la même fenêtre que les "
                                "trainers. Il ne contient que les octets différents, vérifie que le fichier est bien celui "
                                "d'origine avant de le modifier, et peut le rétablir."));
    intro->setWordWrap(true);
    lay->addWidget(intro);
    auto* top = new QFormLayout;
    direction_ = new QComboBox;
    direction_->addItem(tr("%1  →  %2").arg(a->name(), b->name()));
    direction_->addItem(tr("%1  →  %2").arg(b->name(), a->name()));
    top->addRow(tr("Origine → modifié :"), direction_);
    lay->addLayout(top);
    unsaved_ = new QLabel(tr("Le fichier d'origine a des modifications non enregistrées : le patcher n'acceptera que le contenu "
                             "affiché, pas le fichier du disque."));
    unsaved_->setWordWrap(true);
    lay->addWidget(unsaved_);
    target_ = new QLineEdit;
    target_->setPlaceholderText(tr("Nom du fichier à modifier, ex : programme.exe"));
    const QString folder = a->path().isEmpty() ? QDir::homePath() : QFileInfo(a->path()).absolutePath();
    form_ = new StubForm(tr("Patcher"), QString(), tr("Fichier à modifier :"), target_, QStringLiteral("patcher"), folder);
    lay->addWidget(form_);
    backup_ = new QCheckBox(tr("Garder une copie .bak du fichier avant de le modifier"));
    backup_->setChecked(true);
    lay->addWidget(backup_);
    lay->addStretch(1);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Cancel);
    auto* gen = box->addButton(tr("Générer le patcher"), QDialogButtonBox::ActionRole);
    gen->setObjectName("primary");
    gen->setDefault(true);
    lay->addWidget(box);
    connect(direction_, &QComboBox::currentIndexChanged, this, &PatcherDialog::directionChanged);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(gen, &QPushButton::clicked, this, &PatcherDialog::generate);
    directionChanged();
}

HexDocument* PatcherDialog::original() const { return direction_->currentIndex() == 0 ? a_ : b_; }
HexDocument* PatcherDialog::patched() const { return direction_->currentIndex() == 0 ? b_ : a_; }

void PatcherDialog::directionChanged()
{
    if (!a_ || !b_) return;
    const QString name = original()->name();
    target_->setText(name);
    form_->setTitle(tr("Patch %1").arg(name));
    unsaved_->setVisible(!original()->path().isEmpty() && original()->dirty());
}

void PatcherDialog::generate()
{
    if (!a_ || !b_) return reject();
    PatcherConfig cfg;
    cfg.targetName = target_->text().trimmed().toStdString();
    cfg.backup = backup_->isChecked();
    if (!validTargetName(cfg.targetName)) {
        QMessageBox::warning(this, tr("Patcher"), tr("Indiquez le nom du fichier à modifier, sans dossier."));
        return;
    }
    const QString out = form_->output();
    for (HexDocument* d : {a_.data(), b_.data()})
        if (!d->path().isEmpty() && QFileInfo(out) == QFileInfo(d->path())) {
            QMessageBox::warning(this, tr("Patcher"), tr("Le patcher écraserait l'un des deux fichiers comparés : changez le fichier de sortie."));
            return;
        }
    if (!form_->fill(cfg.look)) return;
    const std::string stub = form_->stub();
    if (stub.empty()) return;
    const auto input = [](HexDocument* d) {
        const hex::ByteSource& src = d->source();
        return PatchInput{src.size(), [&src](uint64_t at, uint8_t* to, size_t n) { return src.read(at, to, n); }};
    };
    std::string err;
    QGuiApplication::setOverrideCursor(Qt::WaitCursor);
    const bool ok = diffForPatch(input(original()), input(patched()), cfg, &err) &&
                    buildPatcher(stub, QDir::toNativeSeparators(out).toStdString(), cfg, &err);
    QGuiApplication::restoreOverrideCursor();
    if (!ok) {
        QMessageBox::critical(this, tr("Patcher"), QString::fromStdString(err));
        return;
    }
    const QString packed = form_->finishCompression(out);
    QMessageBox::information(this, tr("Patcher généré"),
                             tr("Patcher créé :\n%1\n\n%2 plage(s) modifiée(s). Placez-le à côté de « %3 » et lancez-le.")
                                     .arg(out)
                                     .arg(cfg.chunks.size())
                                     .arg(QString::fromStdString(cfg.targetName)) +
                                 (packed.isEmpty() ? QString() : QStringLiteral("\n\n") + packed));
    accept();
}
