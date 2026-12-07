#include "dollydbgplugin.h"

#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QProcess>
#include <QPushButton>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QVBoxLayout>

#include <memory>

namespace {

QString outputPath(const QFileInfo& input)
{
    QString name = input.fileName();
    const int dot = name.lastIndexOf('.');
    const QString suffix = dot > 0 ? name.mid(dot) : QString();
    name.chop(suffix.size());
    const QString stem = name + QStringLiteral(".unpacked");
    for (int i = 0; ; ++i) {
        const QString number = i ? QStringLiteral("-%1").arg(i) : QString();
        const QFileInfo candidate(input.dir(), stem + number + suffix);
        if (!candidate.exists() && !candidate.isSymLink()) return candidate.absoluteFilePath();
    }
}

class UnpackTool : public QWidget {
public:
    UnpackTool()
    {
        auto* layout = new QVBoxLayout(this);
        choose_ = new QPushButton(tr("Choisir un fichier UPX à décompresser…"));
        layout->addWidget(choose_);
        status_ = new QLabel;
        status_->setTextFormat(Qt::PlainText);
        status_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        status_->setWordWrap(true);
        layout->addWidget(status_);
        layout->addStretch();
        connect(choose_, &QPushButton::clicked, this, [this] {
            const QString path = QFileDialog::getOpenFileName(this, tr("Choisir un fichier UPX à décompresser…"));
            if (!path.isEmpty()) unpack(path);
        });
        connect(&process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) finish(process_.errorString());
        });
        connect(&process_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus exitStatus) {
            if (exitStatus != QProcess::NormalExit || code != 0) {
                const QString detail = QString::fromLocal8Bit(process_.readAllStandardError()).trimmed();
                finish(tr("Échec de la décompression UPX. %1").arg(detail.isEmpty() ? process_.errorString() : detail));
                return;
            }
            QFile result(staging_->filePath("output"));
            const QString destination = outputPath(input_);
            if (!result.rename(destination)) {
                finish(tr("Impossible d’enregistrer %1. %2").arg(destination, result.errorString()));
                return;
            }
            finish(tr("Fichier décompressé : %1").arg(QDir::toNativeSeparators(destination)));
        });
    }

private:
    void unpack(const QString& path)
    {
        const QString upx = QStandardPaths::findExecutable("upx");
        if (upx.isEmpty()) {
            status_->setText(tr("UPX est introuvable. Installez upx et ajoutez-le au PATH."));
            return;
        }
        input_ = QFileInfo(path);
        staging_ = std::make_unique<QTemporaryDir>(input_.dir().filePath(".dollydbg-upx-XXXXXX"));
        if (!staging_->isValid()) {
            finish(tr("Impossible de créer un fichier dans %1. %2").arg(input_.absolutePath(), staging_->errorString()));
            return;
        }
        choose_->setEnabled(false);
        status_->setText(tr("Décompression de %1…").arg(input_.fileName()));
        process_.setStandardOutputFile(QProcess::nullDevice());
        process_.start(upx, {"--no-env", "-q", "-d", "-o", staging_->filePath("output"), input_.absoluteFilePath()});
    }

    void finish(const QString& message)
    {
        staging_.reset();
        status_->setText(message);
        choose_->setEnabled(true);
    }

    QPushButton* choose_;
    QLabel* status_;
    QFileInfo input_;
    std::unique_ptr<QTemporaryDir> staging_;
    QProcess process_;
};
} // namespace

class UpxUnpackPlugin : public QObject, public DollyDbgPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID DollyDbgPlugin_iid)
    Q_INTERFACES(DollyDbgPlugin)

public:
    QString name() const override { return QStringLiteral("UPX Unpack"); }
    QString description() const override { return tr("Décompresse un fichier UPX dans une copie à côté de l’original."); }
    void registerTools() override
    {
        tools::add({"upxunpack", name(), "file", tr("Greffons"), [](Workspace&) { return new UnpackTool; }});
    }
};

#include "upxunpack.moc"
