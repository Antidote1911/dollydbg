#include "assistantsettings.h"

#include <QCoreApplication>
#include <QFile>
#include <QSettings>

#ifdef Q_OS_LINUX
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <cerrno>
#include <grp.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace assistantSettings {
namespace {

QVariantMap profile;

QSettings keyStore()
{
    return QSettings(QSettings::IniFormat, QSettings::UserScope, QCoreApplication::organizationName(), QStringLiteral("DollyDbg-keys"));
}

QString keyName(const QString& server)
{
    return QStringLiteral("keys/") + QString::fromLatin1(server.trimmed().toUtf8().toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

#ifdef Q_OS_LINUX
uid_t uid;
gid_t gid;
QList<gid_t> groups;

// Lire les deux fichiers avec les droits de leur propriétaire. Ni la disposition, ni les greffons, ni les
// scripts ou le journal de l'utilisateur ne doivent passer dans la session root.
QByteArray readProfile(const QString& home)
{
    const QString dir = home + QStringLiteral("/.config/DollyDbg/");
    QSettings settings(dir + QStringLiteral("DollyDbg.conf"), QSettings::NativeFormat);
    settings.beginGroup(QStringLiteral("assistant"));
    if (!settings.contains("url") && !settings.contains("model")) return {};
    QJsonObject data;
    for (const char* name : {"url", "model", "context", "maxRounds", "servers", "recentModels", "modelOrder", "engine", "modelsDir"})
        if (settings.contains(name)) data.insert(name, QJsonValue::fromVariant(settings.value(name)));
    if (!QDir::isAbsolutePath(data.value("modelsDir").toString()))
        data.insert("modelsDir", home + QStringLiteral("/.local/share/DollyDbg/models"));

    QSettings keys(dir + QStringLiteral("DollyDbg-keys.ini"), QSettings::IniFormat);
    QStringList servers = settings.value("servers").toStringList();
    servers << settings.value("url", QStringLiteral("http://localhost:11434")).toString();
    for (const QString& server : servers) {
        const QString name = keyName(server);
        if (keys.contains(name)) data.insert(name, keys.value(name).toString());
    }
    return QJsonDocument(data).toJson(QJsonDocument::Compact);
}
#endif

} // namespace

#ifdef Q_OS_LINUX
bool dropPrivileges()
{
    return uid != 0 && ::setgroups(groups.size(), groups.constData()) == 0 && ::setgid(gid) == 0 && ::setuid(uid) == 0 &&
           ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
}
#endif

void loadSudoProfile()
{
#ifdef Q_OS_LINUX
    if (::geteuid() != 0 || usingSudoProfile()) return;
    bool ok = false;
    uid = qgetenv("SUDO_UID").toUInt(&ok);
    if (!ok || uid == 0) return;
    const passwd* user = ::getpwuid(uid);
    if (!user || !user->pw_dir || user->pw_dir[0] != '/' || qgetenv("SUDO_USER") != user->pw_name) return;
    const QString home = QFile::decodeName(user->pw_dir);
    const QByteArray name(user->pw_name);
    gid = user->pw_gid;
    int count = 0;
    ::getgrouplist(name.constData(), gid, nullptr, &count);
    groups.resize(count);
    if (::getgrouplist(name.constData(), gid, groups.data(), &count) < 0) return;
    groups.resize(count);

    // Un seul message privé et borné. Aucun secret sur la ligne de commande, dans l'environnement ou sur disque.
    int sockets[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0) return;
    const pid_t child = ::fork();
    if (child == 0) {
        ::close(sockets[0]);
        ::alarm(3);
        if (!dropPrivileges()) ::_exit(1);
        const QByteArray data = readProfile(home);
        ::_exit(::send(sockets[1], data.constData(), data.size(), MSG_NOSIGNAL) == data.size() ? 0 : 1);
    }
    ::close(sockets[1]);
    if (child > 0) {
        QByteArray data(65536, Qt::Uninitialized);
        ssize_t size;
        do {
            size = ::recv(sockets[0], data.data(), data.size(), MSG_TRUNC);
        } while (size < 0 && errno == EINTR);
        int status = 0;
        pid_t waited;
        do {
            waited = ::waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 && size > 0 && size <= data.size()) {
            profile = QJsonDocument::fromJson(data.left(size)).object().toVariantMap();
            if (!profile.isEmpty()) profile.insert("home", home);
        }
    }
    ::close(sockets[0]);
#endif
}

bool usingSudoProfile() { return !profile.isEmpty(); }

QVariant value(const QString& name, const QVariant& fallback)
{
    if (usingSudoProfile()) return profile.value(name, fallback);
    return QSettings().value(QStringLiteral("assistant/") + name, fallback);
}

void setValue(const QString& name, const QVariant& value)
{
    if (usingSudoProfile()) profile.insert(name, value);
    else QSettings().setValue(QStringLiteral("assistant/") + name, value);
}

QString apiKey(const QString& server)
{
    const QString name = keyName(server);
    return usingSudoProfile() ? profile.value(name).toString() : keyStore().value(name).toString();
}

void setApiKey(const QString& server, const QString& key)
{
    const QString name = keyName(server);
    if (usingSudoProfile()) {
        profile.insert(name, key.trimmed());
        return;
    }
    QSettings store = keyStore();
    if (key.trimmed().isEmpty()) store.remove(name);
    else store.setValue(name, key.trimmed());
    store.sync();
    QFile::setPermissions(store.fileName(), QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}

} // namespace assistantSettings
