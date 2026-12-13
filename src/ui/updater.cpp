#include "updater.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QProgressDialog>
#include <QSettings>
#include <QStandardPaths>
#include <QVersionNumber>
#include <vector>

namespace updater {

namespace {

QString tr(const char* text)
{
    return QCoreApplication::translate("updater", text);
}

QVersionNumber versionOf(QString tag)
{
    if (tag.startsWith(QLatin1Char('v'), Qt::CaseInsensitive)) tag.remove(0, 1);
    return QVersionNumber::fromString(tag);
}

QNetworkRequest request(const QUrl& url)
{
    QNetworkRequest r(url);
    r.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("DollyDbg/%1").arg(QCoreApplication::applicationVersion()));
    r.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    return r;
}

} // namespace

bool isNewer(const QString& tag, const QString& current)
{
    const auto latest = versionOf(tag), mine = versionOf(current);
    return !latest.isNull() && !mine.isNull() && latest > mine;
}

std::optional<Release> parseRelease(const QByteArray& json, QString* error)
{
    QJsonParseError pe;
    const auto doc = QJsonDocument::fromJson(json, &pe);
    const auto o = doc.object();
    const QString tag = o.value("tag_name").toString();
    if (pe.error != QJsonParseError::NoError || tag.isEmpty() || versionOf(tag).isNull()) {
        if (error) *error = tr("Réponse de GitHub illisible.");
        return std::nullopt;
    }
    Release r;
    r.version = versionOf(tag).toString();
    r.pageUrl = o.value("html_url").toString();
    r.notes = o.value("body").toString();
    for (const auto& v : o.value("assets").toArray()) {
        const auto a = v.toObject();
        const QString name = a.value("name").toString();
        Asset* target = name.endsWith(QLatin1String("-windows-x64.zip"), Qt::CaseInsensitive)         ? &r.zip
                      : name.endsWith(QLatin1String("-windows-x64-setup.exe"), Qt::CaseInsensitive) ? &r.setup
                                                                                                    : nullptr;
        if (!target) continue;
        target->name = name;
        target->url = a.value("browser_download_url").toString();
        target->size = a.value("size").toInteger();
        const QString digest = a.value("digest").toString();
        if (digest.startsWith(QLatin1String("sha256:"))) target->sha256 = digest.mid(7).toLower();
    }
    return r;
}

bool replaceInstallation(const QString& from, const QString& to, QString* error)
{
    struct Done {
        QString target, backup;
    };
    std::vector<Done> done;
    auto rollback = [&] {
        for (auto it = done.rbegin(); it != done.rend(); ++it) {
            QFile::remove(it->target);
            if (!it->backup.isEmpty()) QFile::rename(it->backup, it->target);
        }
    };
    const QDir src(from), dst(to);
    QDirIterator it(from, QDir::Files | QDir::Hidden, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString file = it.next();
        const QString rel = src.relativeFilePath(file);
        const QString target = dst.filePath(rel);
        Done d{target, {}};
        if (!QDir().mkpath(QFileInfo(target).absolutePath())) {
            rollback();
            if (error) *error = tr("Impossible de créer le dossier de %1.").arg(QDir::toNativeSeparators(target));
            return false;
        }
        if (QFileInfo::exists(target)) {
            // Une sauvegarde encore utilisée (mise à jour précédente sans redémarrage) ne peut être supprimée :
            // un autre nom est choisi.
            d.backup = target + QLatin1String(OldSuffix);
            for (int n = 1; QFileInfo::exists(d.backup) && !QFile::remove(d.backup); ++n)
                d.backup = target + QLatin1String(OldSuffix) + QString::number(n);
            if (!QFile::rename(target, d.backup)) {
                rollback();
                if (error) *error = tr("Impossible de remplacer %1.").arg(QDir::toNativeSeparators(target));
                return false;
            }
        }
        if (!QFile::copy(file, target)) {
            if (!d.backup.isEmpty()) QFile::rename(d.backup, target);
            rollback();
            if (error) *error = tr("Impossible de copier %1.").arg(QDir::toNativeSeparators(target));
            return false;
        }
        done.push_back(d);
    }
    return true;
}

void removeReplacedFiles(const QString& dir)
{
    QDirIterator it(dir, QDir::Files | QDir::Hidden, QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString file = it.next();
        if (QFileInfo(file).fileName().contains(QLatin1String(OldSuffix))) QFile::remove(file);
    }
}

QString workDirectory()
{
    return QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation)).filePath(QStringLiteral("dollydbg-update"));
}

bool installedBySetup()
{
#ifdef Q_OS_WIN
    const QString dir = QSettings(QStringLiteral("HKEY_CURRENT_USER\\Software\\DollyDbg"), QSettings::NativeFormat)
                            .value(QStringLiteral("InstallDir")).toString();
    return !dir.isEmpty() &&
           QDir::cleanPath(QDir::fromNativeSeparators(dir)).compare(QDir::cleanPath(QCoreApplication::applicationDirPath()),
                                                                    Qt::CaseInsensitive) == 0;
#else
    return false;
#endif
}

std::optional<QString> download(const Release& release, const Asset& asset, QWidget* parent, QString* error)
{
    auto fail = [error](const QString& e) -> std::optional<QString> {
        if (error) *error = e;
        return std::nullopt;
    };
    if (asset.url.isEmpty()) return fail(tr("La release %1 n'a pas de fichier pour Windows.").arg(release.version));
    if (asset.sha256.isEmpty()) return fail(tr("GitHub ne donne pas l'empreinte du fichier : installation refusée."));
    QDir work(workDirectory());
    work.removeRecursively();
    if (!work.mkpath(QStringLiteral("."))) return fail(tr("Dossier temporaire inaccessible."));
    const QString path = work.filePath(asset.name);
    QFile out(path);
    if (!out.open(QIODevice::WriteOnly)) return fail(tr("Impossible d'écrire %1.").arg(QDir::toNativeSeparators(path)));

    QNetworkAccessManager net;
    QProgressDialog progress(tr("Téléchargement de DollyDbg %1…").arg(release.version), tr("Annuler"), 0, 1000, parent);
    progress.setWindowTitle(tr("Mise à jour"));
    progress.setMinimumDuration(0);
    progress.setValue(0);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QNetworkReply* reply = net.get(request(QUrl(asset.url)));
    bool writeError = false;
    QObject::connect(reply, &QNetworkReply::readyRead, reply, [&] {
        const QByteArray chunk = reply->readAll();
        hash.addData(chunk);
        if (out.write(chunk) != chunk.size()) {
            writeError = true;
            reply->abort();
        }
    });
    QObject::connect(reply, &QNetworkReply::downloadProgress, &progress, [&](qint64 got, qint64 total) {
        if (total <= 0) total = asset.size;
        if (total > 0) progress.setValue(int(got * 1000 / total));
    });
    QObject::connect(&progress, &QProgressDialog::canceled, reply, &QNetworkReply::abort);
    QEventLoop loop;
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    const bool canceled = progress.wasCanceled();
    out.close();
    const QString netError = reply->errorString();
    const auto status = reply->error();
    reply->deleteLater();
    if (canceled) return fail(QString());
    if (writeError) return fail(tr("Impossible d'écrire %1.").arg(QDir::toNativeSeparators(path)));
    if (status != QNetworkReply::NoError) return fail(tr("Téléchargement interrompu : %1").arg(netError));
    if (QString::fromLatin1(hash.result().toHex()) != asset.sha256)
        return fail(tr("Le fichier téléchargé ne correspond pas à son empreinte SHA-256 : installation refusée."));
    return path;
}

std::optional<QString> extract(const QString& zip, QWidget* parent, QString* error)
{
    auto fail = [error](const QString& e) -> std::optional<QString> {
        if (error) *error = e;
        return std::nullopt;
    };
    // tar de Windows (Windows 10 1803 et suivants) lit les archives zip.
    QString tar = QDir(qEnvironmentVariable("SystemRoot")).filePath(QStringLiteral("System32/tar.exe"));
    if (!QFileInfo::exists(tar)) tar = QStandardPaths::findExecutable(QStringLiteral("tar"));
    if (tar.isEmpty()) return fail(tr("tar.exe introuvable : impossible d'extraire l'archive."));
    const QDir work(workDirectory());
    const QString extracted = work.filePath(QStringLiteral("extracted"));
    QDir(extracted).removeRecursively();
    QDir().mkpath(extracted);
    // Extraction sans bloquer l'interface, fenêtre de progression en mode « occupé ».
    QProgressDialog progress(tr("Extraction…"), QString(), 0, 0, parent);
    progress.setWindowTitle(tr("Mise à jour"));
    progress.setMinimumDuration(0);
    progress.show();
    QProcess unzip;
    QEventLoop wait;
    QObject::connect(&unzip, &QProcess::finished, &wait, &QEventLoop::quit);
    QObject::connect(&unzip, &QProcess::errorOccurred, &wait, &QEventLoop::quit);
    unzip.start(tar, {QStringLiteral("-xf"), zip, QStringLiteral("-C"), extracted});
    if (unzip.state() != QProcess::NotRunning) wait.exec();
    if (unzip.state() != QProcess::NotRunning || unzip.exitStatus() != QProcess::NormalExit || unzip.exitCode() != 0)
        return fail(tr("Extraction de l'archive impossible : %1").arg(QString::fromLocal8Bit(unzip.readAllStandardError()).trimmed()));
    // L'archive contient un dossier DollyDbg/ ; celui qui contient l'exécutable est retenu.
    const QString exe = QFileInfo(QCoreApplication::applicationFilePath()).fileName();
    QDirIterator find(extracted, {exe}, QDir::Files, QDirIterator::Subdirectories);
    if (!find.hasNext()) return fail(tr("L'archive ne contient pas %1.").arg(exe));
    return QFileInfo(find.next()).absolutePath();
}

bool runSetup(const QString& setup, QString* error)
{
    // Dossier d'installation : celui de l'installation précédente (InstallDirRegKey de l'installateur).
    if (QProcess::startDetached(setup, {QStringLiteral("/S"), QStringLiteral("/UPDATE")})) return true;
    if (error) *error = tr("Impossible de lancer l'installateur %1.").arg(QDir::toNativeSeparators(setup));
    return false;
}

Checker::Checker(QObject* parent) : QObject(parent), net_(new QNetworkAccessManager(this)) {}

void Checker::check()
{
    if (busy_) return;
    busy_ = true;
    auto r = request(QUrl(QStringLiteral("https://api.github.com/repos/%1/releases/latest").arg(QLatin1String(Repository))));
    r.setRawHeader("Accept", "application/vnd.github+json");
    r.setTransferTimeout(15000);
    QNetworkReply* reply = net_->get(r);
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        busy_ = false;
        if (reply->error() != QNetworkReply::NoError) return emit failed(reply->errorString());
        QString error;
        const auto release = parseRelease(reply->readAll(), &error);
        if (!release) return emit failed(error);
        if (isNewer(release->version, QCoreApplication::applicationVersion())) emit available(*release);
        else emit upToDate(release->version);
    });
}

} // namespace updater
