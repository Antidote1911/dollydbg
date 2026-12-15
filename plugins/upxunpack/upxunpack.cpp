#include "dollydbgplugin.h"
#include "packer.h"
#include "upx.h"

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
            if ((exitStatus != QProcess::NormalExit || code != 0) && repaired_.isEmpty() && retryRepaired()) return;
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
            finish(repaired_.isEmpty()
                       ? tr("Fichier décompressé : %1").arg(QDir::toNativeSeparators(destination))
                       : tr("Signature UPX modifiée (« %1 ») réparée. Fichier décompressé : %2")
                             .arg(repaired_, QDir::toNativeSeparators(destination)));
        });
    }

private:
    void unpack(const QString& path)
    {
        const QString upx = upx::ensure(this); // fourni, téléchargé (avec accord) ou installé
        if (upx.isEmpty()) {
            status_->setText(tr("UPX est introuvable : décompression impossible."));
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
        upx_ = upx;
        repaired_.clear();
        process_.start(upx, {"--no-env", "-q", "-d", "-o", staging_->filePath("output"), input_.absoluteFilePath()});
    }

    // upx -d a refusé le fichier : second essai sur une copie dont la signature (et les noms de sections d'un PE) est réparée.
    bool retryRepaired()
    {
        QFile in(input_.absoluteFilePath());
        if (!in.open(QIODevice::ReadOnly) || in.size() > (qint64(1) << 30)) return false;
        QByteArray data = in.readAll();
        const QString altered = repairUpxHeader(data);
        if (altered.isEmpty()) return false;
        QFile copy(staging_->filePath("repaired"));
        if (!copy.open(QIODevice::WriteOnly) || copy.write(data) != data.size()) return false;
        copy.close();
        repaired_ = altered;
        QFile::remove(staging_->filePath("output"));
        process_.start(upx_, {"--no-env", "-q", "-d", "-o", staging_->filePath("output"), copy.fileName()});
        return true;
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
    QString upx_;
    QString repaired_; // signature (et sections) d'origine quand le fichier a dû être réparé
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
