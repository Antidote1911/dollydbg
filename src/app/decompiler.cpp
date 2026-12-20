#include "decompiler.h"

#include "ghidrajob.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLockFile>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QThread>

#include <algorithm>

#ifdef Q_OS_LINUX
#include <signal.h>
#include <unistd.h>
#endif

namespace {
const QString kScript = QStringLiteral("DollyDbgDecompiler.java");
constexpr int kKeptProjects = 10;

QString cacheRoot() { return QStandardPaths::writableLocation(QStandardPaths::CacheLocation) + QStringLiteral("/ghidra"); }

} // namespace

DecompiledFunction decompiledFunction(const QJsonObject& o, uint64_t base)
{
    auto offset = [base](const QJsonObject& from, const char* key) -> std::optional<uint64_t> {
        const QJsonValue v = from.value(QLatin1String(key));
        return v.isDouble() ? std::optional(static_cast<uint64_t>(v.toInteger()) - base) : std::nullopt;
    };
    DecompiledFunction f;
    f.error = o.value("error").toString();
    f.start = offset(o, "start").value_or(0);
    f.name = o.value("name").toString();
    f.prototype = o.value("prototype").toString();
    for (const QJsonValue& r : o.value("ranges").toArray())
        f.ranges.append({static_cast<uint64_t>(r.toArray().at(0).toInteger()) - base, static_cast<uint64_t>(r.toArray().at(1).toInteger()) - base});
    for (const QJsonValue& l : o.value("lines").toArray()) {
        DecompiledLine line;
        line.indent = l.toObject().value("indent").toInt();
        for (const QJsonValue& v : l.toObject().value("tokens").toArray()) {
            const QJsonObject t = v.toObject();
            line.tokens.append({t.value("s").toString(), t.value("k").toInt(DecompiledToken::Default), offset(t, "a"), offset(t, "to"),
                                t.value("f").toBool(), t.value("v").toBool(), t.value("t").toString(), t.value("p").toString(), t.value("arg").toInt(-1),
                                static_cast<uint32_t>(std::max(0, t.value("size").toInt())), t.value("reg").toString()});
        }
        f.lines.append(line);
    }
    return f;
}

bool DecompiledFunction::contains(uint64_t offset) const
{
    return std::any_of(ranges.begin(), ranges.end(), [&](const auto& r) { return offset >= r.first && offset <= r.second; });
}

QString DecompiledFunction::text() const
{
    QString out;
    for (const DecompiledLine& l : lines) {
        if (out.isEmpty() && l.tokens.isEmpty()) continue;
        if (!l.tokens.isEmpty()) out += QString(l.indent, QLatin1Char(' '));
        for (const DecompiledToken& t : l.tokens) out += t.text;
        out += QLatin1Char('\n');
    }
    return out;
}

Decompiler::Decompiler(const QString& binary, QObject* parent) : QObject(parent), binary_(binary) {}

Decompiler::~Decompiler()
{
    blockSignals(true);
    stop();
}

bool Decompiler::supported()
{
#ifdef Q_OS_LINUX
    return true;
#else
    return false;
#endif
}

QString Decompiler::cacheKey(const QString& binary)
{
    const QFileInfo file(binary);
    const QString id = QStringLiteral("%1|%2|%3").arg(file.canonicalFilePath()).arg(file.size()).arg(file.lastModified().toMSecsSinceEpoch());
    return QString::fromLatin1(QCryptographicHash::hash(id.toUtf8(), QCryptographicHash::Sha1).toHex().left(20));
}

bool Decompiler::analyzed(const QString& binary) { return QFile::exists(cacheRoot() + QLatin1Char('/') + cacheKey(binary) + QStringLiteral("/ready")); }

void Decompiler::setState(State state, const QString& error)
{
    state_ = state;
    error_ = error;
    emit stateChanged();
}

void Decompiler::start()
{
    stop();
    program_ = GhidraJob::executable();
    run_ = std::make_unique<QTemporaryDir>();
    if (program_.isEmpty() || !run_->isValid() || !QFile::copy(QStringLiteral(":/ghidra/") + kScript, run_->filePath(kScript)))
        return setState(Failed, tr("Ghidra est introuvable ou le dossier temporaire ne peut pas être créé."));

    const QString key = cacheKey(binary_);
    QDir().mkpath(cacheRoot());
    project_ = cacheRoot() + QLatin1Char('/') + key;
    lock_ = std::make_unique<QLockFile>(project_ + QStringLiteral(".lock"));
    lock_->setStaleLockTime(0); // pris tant que son programme vit, même des heures
    if (!lock_->tryLock(0)) {   // ouvert par une autre fenêtre de DollyDbg, et Ghidra ne partage pas un projet
        lock_.reset();
        project_ = run_->filePath(QStringLiteral("project"));
    }
    reused_ = QFile::exists(project_ + QStringLiteral("/ready"));
    reused_ ? serve() : import();
}

void Decompiler::stop()
{
    wanted_.reset();
    asked_.reset();
    if (QProcess* old = std::exchange(process_, nullptr)) {
        old->disconnect(this);
#ifdef Q_OS_LINUX
        // Le lanceur et sa JVM. Rien à perdre : un projet ouvert est en lecture seule, un projet en cours d'analyse
        // n'a pas encore sa marque « ready » et sera refait.
        if (old->processId() > 0) ::kill(-static_cast<pid_t>(old->processId()), SIGKILL);
#endif
        old->kill();
        old->waitForFinished(2000);
        delete old;
    }
    socket_ = nullptr;
    server_.reset();
    run_.reset();
    lock_.reset();
    if (state_ != Closed) setState(Closed);
}

void Decompiler::run(const QStringList& arguments)
{
    process_ = new QProcess(this);
#ifdef Q_OS_LINUX
    process_->setChildProcessModifier([] { ::setpgid(0, 0); });
#endif
    process_->setStandardInputFile(QProcess::nullDevice());
    process_->setProcessChannelMode(QProcess::MergedChannels);
    process_->setStandardOutputFile(run_->filePath(QStringLiteral("log")));
    process_->setWorkingDirectory(run_->path());
    connect(process_, &QProcess::finished, this, [this, p = process_] { finished(p); });
    connect(process_, &QProcess::errorOccurred, this, [this, p = process_](QProcess::ProcessError e) {
        if (e == QProcess::FailedToStart) finished(p);
    });
    // Ghidra refuse un chemin qui passe par un dossier caché (~/.cache) : il voit le projet à travers un lien.
    const QString visible = run_->filePath(QStringLiteral("link"));
    QFile::link(project_, visible); // déjà là au second appel
    process_->start(program_, QStringList{visible, QStringLiteral("program")} + arguments);
}

void Decompiler::import()
{
    reused_ = false;
    QDir(project_).removeRecursively();
    QDir().mkpath(project_);
    setState(Analyzing);
    run({QStringLiteral("-import"), binary_, QStringLiteral("-analysisTimeoutPerFile"), QStringLiteral("900"), QStringLiteral("-max-cpu"),
         QString::number(std::max(1, QThread::idealThreadCount() / 2))});
}

void Decompiler::serve()
{
    // Verrous d'un Ghidra tué : personne d'autre n'a ce projet, notre propre verrou l'assure.
    for (const QString& name : QDir(project_).entryList({QStringLiteral("*.lock"), QStringLiteral("*.lock~")}, QDir::Files | QDir::Hidden))
        QFile::remove(project_ + QLatin1Char('/') + name);
    server_ = std::make_unique<QLocalServer>();
    const QString path = run_->filePath(QStringLiteral("s"));
    if (!server_->listen(path)) return setState(Failed, server_->errorString());
    connect(server_.get(), &QLocalServer::newConnection, this, [this] {
        socket_ = server_->nextPendingConnection();
        connect(socket_, &QLocalSocket::readyRead, this, &Decompiler::readAnswers);
    });
    setState(Starting);
    run({QStringLiteral("-process"), QStringLiteral("-noanalysis"), QStringLiteral("-readOnly"), QStringLiteral("-scriptPath"), run_->path(),
         QStringLiteral("-postScript"), kScript, path});
}

void Decompiler::finished(QProcess* process)
{
    if (process != process_) return;
    const bool ok = process->error() != QProcess::FailedToStart && process->exitStatus() == QProcess::NormalExit && process->exitCode() == 0;
    process_ = nullptr;
    process->deleteLater();
    if (state_ == Analyzing && ok) return serve();
    if (state_ == Starting && reused_) { // projet abîmé, ou d'une autre version de Ghidra
        server_.reset();
        return import();
    }
    QString detail = process->errorString();
    if (QFile log(run_->filePath(QStringLiteral("log"))); process->error() != QProcess::FailedToStart && log.open(QIODevice::ReadOnly)) {
        // Ce que Ghidra a signalé en dernier, sans le reste du journal.
        detail.clear();
        for (const QString& line : QString::fromUtf8(log.readAll()).split(QLatin1Char('\n')))
            if (line.contains(QLatin1String("ERROR")) || line.contains(QLatin1String("Exception"))) detail = line.trimmed().left(300);
    }
    socket_ = nullptr;
    server_.reset();
    lock_.reset();
    setState(Failed, detail.isEmpty() ? tr("Ghidra s'est arrêté sans donner de résultat.") : detail);
}

void Decompiler::readAnswers()
{
    while (socket_ && socket_->canReadLine()) {
        const QJsonObject o = QJsonDocument::fromJson(socket_->readLine()).object();
        if (o.value("ready").toBool()) {
            QFile marker(project_ + QStringLiteral("/ready"));
            if (marker.open(QIODevice::WriteOnly)) marker.write("1"); // sa date : dernière utilisation
            marker.close();
            trimCache();
            setState(Ready);
        } else if (const auto request = std::exchange(asked_, std::nullopt)) {
            emit answered(*request, decompiledFunction(o));
        }
        send();
    }
}

void Decompiler::request(uint64_t offset)
{
    if (asked_ == offset) {
        wanted_.reset();
        return;
    }
    wanted_ = offset;
    send();
}

void Decompiler::send()
{
    if (state_ != Ready || !socket_ || asked_ || !wanted_) return;
    asked_ = std::exchange(wanted_, std::nullopt);
    socket_->write(QByteArray::number(static_cast<qulonglong>(*asked_), 16) + '\n');
}

void Decompiler::trimCache() const
{
    QFileInfoList projects = QDir(cacheRoot()).entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot);
    std::sort(projects.begin(), projects.end(), [](const QFileInfo& a, const QFileInfo& b) {
        return QFileInfo(a.filePath() + QStringLiteral("/ready")).lastModified() > QFileInfo(b.filePath() + QStringLiteral("/ready")).lastModified();
    });
    for (const QFileInfo& old : projects.mid(kKeptProjects)) {
        const QString lockPath = old.filePath() + QStringLiteral(".lock");
        QLockFile lock(lockPath);
        lock.setStaleLockTime(0);
        if (old.filePath() != project_ && lock.tryLock(0)) QDir(old.filePath()).removeRecursively();
    }
}
