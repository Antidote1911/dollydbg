#include "upx.h"

#include <QApplication>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProcess>
#include <QProgressDialog>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QUrl>

namespace upx {
namespace {

#ifdef _WIN32
const QString kExe = QStringLiteral("upx.exe");
// Release officielle github.com/upx/upx, v5.3.1 : archive et empreinte SHA-256 publiées par GitHub.
const QString kArchive = QStringLiteral("upx-5.3.1-win64.zip");
const QString kSha256 = QStringLiteral("9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04");
const QString kFolder = QStringLiteral("upx-5.3.1-win64");
#else
const QString kExe = QStringLiteral("upx");
const QString kArchive = QStringLiteral("upx-5.3.1-amd64_linux.tar.xz");
const QString kSha256 = QStringLiteral("a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad");
const QString kFolder = QStringLiteral("upx-5.3.1-amd64_linux");
#endif

bool usable(const QString& path)
{
    const QFileInfo info(path);
    return info.isFile() && info.isExecutable();
}

QString tr(const char* text) { return QCoreApplication::translate("upx", text); }

} // namespace

QString downloadDirectory()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/DollyDbg/upx");
}

QString find()
{
    const QString app = QCoreApplication::applicationDirPath();
    // Fourni avec DollyDbg (archive Windows, installateur, AppImage), puis téléchargé, puis installé.
    for (const QString& dir : {app, app + QStringLiteral("/../lib/dollydbg"), downloadDirectory()}) {
        const QString path = QDir::cleanPath(dir + QLatin1Char('/') + kExe);
        if (usable(path)) return path;
    }
    return QStandardPaths::findExecutable(QStringLiteral("upx"));
}

namespace {

// Télécharge l'archive, vérifie son empreinte, en extrait upx dans downloadDirectory().
QString download(QWidget* parent)
{
    const QUrl url(QStringLiteral("https://github.com/upx/upx/releases/download/v%1/%2").arg(QLatin1String(kVersion), kArchive));
    QNetworkAccessManager net;
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    QNetworkReply* reply = net.get(request);
    QProgressDialog progress(tr("Téléchargement de UPX %1…").arg(QLatin1String(kVersion)), tr("Annuler"), 0, 0, parent);
    progress.setWindowTitle(QStringLiteral("UPX"));
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    QEventLoop loop;
    QObject::connect(reply, &QNetworkReply::downloadProgress, &progress, [&](qint64 got, qint64 total) {
        if (total > 0) {
            progress.setMaximum(int(total / 1024));
            progress.setValue(int(got / 1024));
        }
        // Une archive UPX fait moins de 1 Mo : au-delà, ce n'est pas le bon fichier.
        if (got > (qint64(16) << 20)) reply->abort();
    });
    bool canceled = false;
    QObject::connect(&progress, &QProgressDialog::canceled, reply, [&] {
        canceled = true;
        reply->abort();
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    // Fermer la fenêtre émet aussi « canceled » : déconnecté avant.
    QObject::disconnect(&progress, &QProgressDialog::canceled, nullptr, nullptr);
    progress.close();
    const QByteArray data = reply->readAll();
    const QString netError = reply->error() == QNetworkReply::NoError ? QString() : reply->errorString();
    reply->deleteLater();
    if (canceled) return {};
    auto fail = [&](const QString& message) {
        QMessageBox::warning(parent, QStringLiteral("UPX"), message);
        return QString();
    };
    if (!netError.isEmpty()) return fail(tr("Téléchargement impossible : %1").arg(netError));
    if (QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex()) != kSha256)
        return fail(tr("Le fichier téléchargé n'a pas l'empreinte attendue : UPX n'est pas installé."));

    QTemporaryDir staging;
    if (!staging.isValid()) return fail(tr("Impossible de créer un dossier temporaire : %1").arg(staging.errorString()));
    QFile archive(staging.filePath(kArchive));
    if (!archive.open(QIODevice::WriteOnly) || archive.write(data) != data.size())
        return fail(tr("Impossible d'écrire %1 : %2").arg(archive.fileName(), archive.errorString()));
    archive.close();
    // tar lit le .tar.xz sous Linux et le .zip sous Windows 10 et plus (bsdtar fourni par Windows).
    QProcess tar;
    tar.setWorkingDirectory(staging.path());
    tar.start(QStringLiteral("tar"), {QStringLiteral("-xf"), kArchive});
    if (!tar.waitForFinished(60000) || tar.exitStatus() != QProcess::NormalExit || tar.exitCode() != 0)
        return fail(tr("Extraction de l'archive impossible (tar) : %1")
                        .arg(QString::fromLocal8Bit(tar.readAllStandardError()).trimmed() + tar.errorString()));

    const QString target = downloadDirectory();
    if (!QDir().mkpath(target)) return fail(tr("Impossible de créer %1.").arg(QDir::toNativeSeparators(target)));
    // L'exécutable et sa licence (GPL-2.0 ou ultérieure, avec l'exception UPX).
    for (const QString& name : {kExe, QStringLiteral("COPYING"), QStringLiteral("LICENSE"), QStringLiteral("README")}) {
        const QString from = staging.filePath(kFolder + QLatin1Char('/') + name), to = target + QLatin1Char('/') + name;
        if (!QFileInfo::exists(from)) continue;
        QFile::remove(to);
        if (!QFile::copy(from, to)) return fail(tr("Impossible de copier %1 dans %2.").arg(name, QDir::toNativeSeparators(target)));
    }
    const QString exe = target + QLatin1Char('/') + kExe;
    QFile::setPermissions(exe, QFile::permissions(exe) | QFile::ExeOwner | QFile::ExeUser | QFile::ReadOwner);
    if (!usable(exe)) return fail(tr("UPX n'a pas été trouvé dans l'archive téléchargée."));
    return exe;
}

} // namespace

QString ensure(QWidget* parent)
{
    const QString found = find();
    if (!found.isEmpty()) return found;
    if (!qobject_cast<QApplication*>(QCoreApplication::instance()) || QGuiApplication::platformName() == QLatin1String("offscreen"))
        return {};
#ifdef _WIN32
    const QString package;
#else
    const QString package = tr("\n\nVous pouvez aussi l'installer avec votre gestionnaire de paquets "
                               "(sudo pacman -S upx, sudo apt install upx-ucl, sudo dnf install upx).");
#endif
    const auto answer = QMessageBox::question(
        parent, QStringLiteral("UPX"),
        tr("UPX est introuvable. Le télécharger ?\n\nVersion %1 (moins de 1 Mo), depuis la release officielle "
           "github.com/upx/upx. Son empreinte est vérifiée avant usage ; il est rangé dans %2.%3")
            .arg(QLatin1String(kVersion), QDir::toNativeSeparators(downloadDirectory()), package));
    if (answer != QMessageBox::Yes) return {};
    return download(parent);
}

bool run(const QString& exe, const QStringList& args, QString* error, int timeoutMs)
{
    QProcess process;
    process.setStandardOutputFile(QProcess::nullDevice());
    process.start(exe, QStringList{QStringLiteral("--no-env")} + args);
    if (!process.waitForStarted(10000)) {
        if (error) *error = process.errorString();
        return false;
    }
    if (!process.waitForFinished(timeoutMs)) {
        process.kill();
        process.waitForFinished(3000);
        if (error) *error = tr("UPX ne répond plus.");
        return false;
    }
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
        if (error) {
            *error = QString::fromLocal8Bit(process.readAllStandardError()).trimmed();
            if (error->isEmpty()) *error = tr("UPX a échoué (code %1).").arg(process.exitCode());
        }
        return false;
    }
    return true;
}

bool compress(const QString& exe, const QString& input, const QString& output, QString* error)
{
    QFile::remove(output);
    if (!run(exe, {QStringLiteral("-q"), QStringLiteral("--overlay=copy"), QStringLiteral("-o"), output, input}, error) ||
        !run(exe, {QStringLiteral("-q"), QStringLiteral("-t"), output}, error)) {
        QFile::remove(output);
        return false;
    }
    return true;
}

} // namespace upx
