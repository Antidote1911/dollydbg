#include "localmodelsdialog.h"

#include "assistant.h"
#include "assistantsettings.h"
#include "localmodels.h"
#include "theme.h"

#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QMessageBox>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>

namespace {

QString sizeText(qint64 bytes)
{
    return bytes >= 1'000'000'000 ? LocalModelsDialog::tr("%1 Go").arg(QLocale().toString(double(bytes) / 1e9, 'f', 1))
                                  : LocalModelsDialog::tr("%1 Mo").arg(QLocale().toString(double(bytes) / 1e6, 'f', 0));
}

QLabel* dim(const QString& text = {})
{
    auto* label = new QLabel(text);
    label->setObjectName(QStringLiteral("Dim"));
    label->setWordWrap(true);
    return label;
}

} // namespace

LocalModelsDialog::LocalModelsDialog(QWidget* parent) : QDialog(parent)
{
    setObjectName(QStringLiteral("LocalModelsDialog"));
    setWindowTitle(tr("Modèles gratuits"));
    setAttribute(Qt::WA_DeleteOnClose);
    setMinimumWidth(620);
    auto& models = LocalModels::instance();
    auto* lay = new QVBoxLayout(this);
    auto* intro = new QLabel(tr("Ces modèles sont libres et gratuits. DollyDbg les télécharge, les vérifie et les lance lui-même ; une fois installés, "
                                "ils fonctionnent sans connexion et rien ne quitte cet ordinateur."));
    intro->setWordWrap(true);
    lay->addWidget(intro);
    machine_ = dim();
    lay->addWidget(machine_);

    for (const auto& model : LocalModels::catalog()) {
        auto* line = new QFrame;
        line->setFrameShape(QFrame::HLine);
        lay->addWidget(line);
        auto* row = new QHBoxLayout;
        auto* text = new QVBoxLayout;
        auto* title = new QLabel(QStringLiteral("<b>%1</b> · %2 · <a href=\"%3\">%4</a>").arg(model.title, sizeText(model.size()), model.page, model.license));
        title->setOpenExternalLinks(true);
        text->addWidget(title);
        auto* description = new QLabel(LocalModels::description(model));
        description->setWordWrap(true);
        text->addWidget(description);
        auto* advice = new QLabel;
        advice->setWordWrap(true);
        text->addWidget(advice);
        row->addLayout(text, 1);
        auto* buttons = new QVBoxLayout;
        auto* main = new QPushButton;
        main->setObjectName(QStringLiteral("LocalModel_") + model.id);
        auto* removeBtn = new QPushButton(tr("Supprimer"));
        removeBtn->setAccessibleName(tr("Supprimer %1").arg(model.title));
        buttons->addWidget(main);
        buttons->addWidget(removeBtn);
        buttons->addStretch();
        row->addLayout(buttons);
        lay->addLayout(row);
        rows_ << Row{model.id, advice, main, removeBtn};
        connect(main, &QPushButton::clicked, this, [this, id = model.id] {
            if (LocalModels::installed(*LocalModels::find(id)) && LocalModels::engineInstalled()) emit modelChosen(id);
            else install(id);
            refresh();
        });
        connect(removeBtn, &QPushButton::clicked, this, [this, id = model.id] { remove(id); });
    }
    auto* line = new QFrame;
    line->setFrameShape(QFrame::HLine);
    lay->addWidget(line);

    auto* engineRow = new QHBoxLayout;
    engineRow->addWidget(new QLabel(tr("Calcul :")));
    engine_ = new QComboBox;
    engine_->setObjectName(QStringLiteral("LocalModelsEngine"));
    engine_->setAccessibleName(tr("Moteur de calcul"));
    engine_->addItem(tr("Carte graphique (Vulkan)"), int(LocalModels::Engine::Vulkan));
    engine_->addItem(tr("Carte NVIDIA (CUDA)"), int(LocalModels::Engine::Cuda));
    engine_->addItem(tr("Processeur seul"), int(LocalModels::Engine::Cpu));
    engine_->setCurrentIndex(engine_->findData(int(LocalModels::engine())));
    engineRow->addWidget(engine_);
    engineNote_ = dim();
    engineRow->addWidget(engineNote_, 1);
    lay->addLayout(engineRow);
    connect(engine_, &QComboBox::currentIndexChanged, this, [this] {
        LocalModels::setEngine(LocalModels::Engine(engine_->currentData().toInt()));
        refresh();
    });

    auto* folderRow = new QHBoxLayout;
    folder_ = dim();
    folderRow->addWidget(folder_, 1);
    changeFolder_ = new QPushButton(tr("Dossier…"));
    changeFolder_->setToolTip(tr("Choisir où ranger les modèles, par exemple sur un autre disque. Ceux déjà installés ne sont pas déplacés."));
    changeFolder_->setVisible(!assistantSettings::usingSudoProfile() && !qEnvironmentVariableIsSet("DOLLYDBG_MODELS_DIR"));
    folderRow->addWidget(changeFolder_);
    lay->addLayout(folderRow);
    connect(changeFolder_, &QPushButton::clicked, this, [this] {
        const QString path = QFileDialog::getExistingDirectory(this, tr("Dossier des modèles"), LocalModels::directory());
        if (!path.isEmpty()) LocalModels::setDirectory(path);
    });

    state_ = new QLabel;
    state_->setObjectName(QStringLiteral("LocalModelsState"));
    state_->setWordWrap(true);
    state_->setTextFormat(Qt::PlainText);
    lay->addWidget(state_);
    auto* bottom = new QHBoxLayout;
    progress_ = new QProgressBar;
    cancel_ = new QPushButton(tr("Interrompre"));
    cancel_->setToolTip(tr("Le téléchargement reprendra où il en était."));
    bottom->addWidget(progress_, 1);
    bottom->addWidget(cancel_);
    lay->addLayout(bottom);
    connect(cancel_, &QPushButton::clicked, &models, &LocalModels::cancelInstall);

    connect(&models, &LocalModels::changed, this, &LocalModelsDialog::refresh);
    connect(&models, &LocalModels::progressed, this, &LocalModelsDialog::showProgress);
    connect(&models, &LocalModels::installFinished, this, [this](const QString& id) {
        refresh();
        state_->setText(tr("%1 est prêt : posez votre question dans le panneau Assistant.").arg(LocalModels::find(id)->title));
    });
    connect(&models, &LocalModels::installFailed, this, [this](const QString& error) {
        refresh();
        state_->setText(error.isEmpty() ? tr("Installation interrompue.") : error);
    });
    refresh();
}

void LocalModelsDialog::refresh()
{
    const auto& hardware = LocalModels::hardware();
    const auto engine = LocalModels::engine();
    const QString installing = LocalModels::instance().installing();
    // Mémoire comme l'annoncent les fabricants (16 Go pour 17,2 milliards d'octets).
    auto memory = [](double gb) { return QLocale().toString(gb / 1.073741824, 'f', 0); };
    machine_->setText(hardware.gpu.isEmpty()
                          ? tr("Cet ordinateur : %1 Go de mémoire, aucune carte graphique dédiée reconnue.").arg(memory(hardware.ramGb))
                          : tr("Cet ordinateur : %1 Go de mémoire, carte %2 (%3 Go).")
                                .arg(memory(hardware.ramGb), hardware.gpu, memory(hardware.gpuGb)));
    const auto* best = LocalModels::recommended(hardware, engine);
    for (const Row& row : std::as_const(rows_)) {
        const auto& model = *LocalModels::find(row.id);
        const bool present = LocalModels::installed(model);
        const bool usable = present && LocalModels::engineInstalled();
        const bool used = usable && LocalModels::selected() && Assistant::model() == model.id;
        const auto fit = LocalModels::fit(model, hardware, engine);
        QString advice;
        switch (fit) {
        case LocalModels::Fit::Good: advice = tr("Rapide : il tient dans la carte graphique."); break;
        case LocalModels::Fit::Shared: advice = tr("Correct : il se partage entre la carte graphique et la mémoire."); break;
        case LocalModels::Fit::Slow: advice = tr("Lent : le processeur fera l'essentiel du calcul."); break;
        case LocalModels::Fit::TooBig: advice = tr("Trop gros pour la mémoire de cet ordinateur."); break;
        }
        if (best == &model) advice = tr("Recommandé ici.") + QLatin1Char(' ') + advice;
        row.advice->setText(advice);
        const QColor color = fit == LocalModels::Fit::TooBig ? theme::Bad : best == &model ? theme::Good : theme::surfaces().TextDim;
        row.advice->setStyleSheet(QStringLiteral("color: %1").arg(color.name()));
        row.main->setText(installing == row.id ? tr("Installation…")
                          : used               ? tr("Utilisé")
                          : usable             ? tr("Utiliser")
                                               : tr("Installer (%1)").arg(sizeText(LocalModels::missingBytes(model))));
        row.main->setAccessibleName(QStringLiteral("%1 : %2").arg(model.title, row.main->text()));
        row.main->setEnabled(!used && (usable || (!assistantSettings::usingSudoProfile() && installing.isEmpty())));
        row.remove->setVisible(present && !assistantSettings::usingSudoProfile());
        row.remove->setEnabled(installing != row.id);
    }
    const bool busy = !installing.isEmpty();
    engine_->setEnabled(!busy);
    changeFolder_->setEnabled(!busy);
    engineNote_->setText(engine == LocalModels::Engine::Cuda
                             ? (hardware.nvidia ? tr("Plus rapide que Vulkan, %1 à télécharger une fois. Demande un pilote NVIDIA récent.")
                                                      .arg(sizeText(LocalModels::engineBytes(engine)))
                                                : tr("Aucune carte NVIDIA reconnue : choisissez plutôt Vulkan."))
                         : engine == LocalModels::Engine::Cpu ? tr("Marche partout, mais lentement.")
                                                              : tr("NVIDIA, AMD et Intel. Convient dans presque tous les cas."));
    folder_->setText(tr("Rangés dans %1").arg(QDir::toNativeSeparators(LocalModels::directory())));
    progress_->setVisible(busy);
    cancel_->setVisible(busy);
    if (assistantSettings::usingSudoProfile()) state_->setText(tr("Lancez DollyDbg sans sudo pour installer ou supprimer un modèle."));
    else if (!busy) state_->clear();
}

void LocalModelsDialog::showProgress(const QString& what, qint64 done, qint64 total)
{
    state_->setText(total > 0 ? tr("%1 — %2 sur %3").arg(what, sizeText(done), sizeText(total)) : what);
    progress_->setRange(0, total > 0 ? 1000 : 0);
    if (total > 0) progress_->setValue(int(done * 1000 / total));
}

void LocalModelsDialog::install(const QString& id)
{
    const auto& model = *LocalModels::find(id);
    if (LocalModels::fit(model, LocalModels::hardware(), LocalModels::engine()) == LocalModels::Fit::TooBig &&
        QMessageBox::question(this, windowTitle(), tr("%1 est trop gros pour la mémoire de cet ordinateur. L'installer quand même ?").arg(model.title)) !=
            QMessageBox::Yes)
        return;
    LocalModels::instance().install(id);
}

void LocalModelsDialog::remove(const QString& id)
{
    const auto& model = *LocalModels::find(id);
    if (QMessageBox::question(this, windowTitle(), tr("Supprimer %1 (%2) de cet ordinateur ?").arg(model.title, sizeText(model.size()))) != QMessageBox::Yes) return;
    QString error;
    if (!LocalModels::instance().remove(id, &error) && !error.isEmpty()) state_->setText(error);
}
