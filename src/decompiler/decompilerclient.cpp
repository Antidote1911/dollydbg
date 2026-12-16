#include "decompilerclient.h"

#include "decompilerprocess.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QProcess>
#include <QScopeGuard>

#include <utility>

namespace {
constexpr int kTimeout = 30000; // fonction démesurée ou boucle du moteur
constexpr int kPatience = 700;  // au-delà, une nouvelle demande interrompt celle en cours
} // namespace

int DecompilerClient::timeoutSeconds() { return kTimeout / 1000; }

DecompilerClient::DecompilerClient(Answer answer, QObject* parent) : QObject(parent), answer_(std::move(answer))
{
    limit_.setSingleShot(true);
    limit_.setInterval(kTimeout);
    connect(&limit_, &QTimer::timeout, this, [this] { fail(tr("le décompilateur n'a pas fini en %1 s").arg(timeoutSeconds())); });
}

DecompilerClient::~DecompilerClient()
{
    blockSignals(true);
    stop();
}

void DecompilerClient::stop()
{
    limit_.stop();
    wanted_.reset();
    asked_.reset();
    if (QProcess* old = std::exchange(process_, nullptr)) {
        old->disconnect(this);
        old->kill(); // rien à perdre : il ne garde que des tables lues dans l'exécutable
        old->waitForFinished(2000);
        old->deleteLater();
    }
}

void DecompilerClient::request(uint64_t address, uint64_t base, const QJsonObject& query)
{
    Request r{address, base, query};
    if (asked_ && running_.elapsed() > kPatience && asked_->address != address) stop();
    wanted_ = std::move(r);
    send();
}

QJsonObject DecompilerClient::ask(const QJsonObject& query, int timeoutMs)
{
    timeout_ = timeoutMs;
    const auto ordinary = qScopeGuard([this] { timeout_ = 0; });
    std::optional<QJsonObject> result;
    reply_ = [&](const QJsonObject& o) { result = o; };
    const auto done = qScopeGuard([this] { reply_ = nullptr; });
    if (asked_) stop(); // une demande en cours n'intéresse plus personne
    request(0, 0, query);
    while (!result && process_) {
        const int most = timeout_ ? timeout_ : kTimeout;
        const qint64 left = most - running_.elapsed();
        if (left <= 0) fail(tr("le décompilateur n'a pas fini en %1 s").arg(most / 1000));
        else process_->waitForReadyRead(static_cast<int>(left)); // passe par read() ou finished()
    }
    return result.value_or(QJsonObject{{"error", tr("le décompilateur n'a pas pu démarrer")}});
}

void DecompilerClient::send()
{
    if (asked_ || !wanted_) return;
    if (!process_) {
        process_ = new QProcess(this);
        process_->setStandardErrorFile(QProcess::nullDevice());
        connect(process_, &QProcess::readyReadStandardOutput, this, &DecompilerClient::read);
        connect(process_, &QProcess::finished, this, &DecompilerClient::finished);
        connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError e) {
            if (e == QProcess::FailedToStart) fail(process_ ? process_->errorString() : QString());
        });
        process_->start(QCoreApplication::applicationFilePath(), {QString::fromLatin1(kDecompilerEngineOption)});
        if (!process_) return; // l'échec est déjà signalé
    }
    asked_ = std::exchange(wanted_, std::nullopt);
    running_.start();
    limit_.start(timeout_ ? timeout_ : kTimeout);
    process_->write(QJsonDocument(asked_->query).toJson(QJsonDocument::Compact) + '\n');
}

void DecompilerClient::read()
{
    while (process_ && process_->canReadLine()) {
        const QJsonObject o = QJsonDocument::fromJson(process_->readLine()).object();
        if (o.contains(QLatin1String("need"))) {
            process_->write(QJsonDocument(answer_(o)).toJson(QJsonDocument::Compact) + '\n');
            continue;
        }
        limit_.stop();
        const auto request = std::exchange(asked_, std::nullopt);
        if (request && reply_) reply_(o);
        else if (request) emit answered(request->address, decompiledFunction(o, request->base));
        send();
    }
}

void DecompilerClient::finished() { fail(tr("le décompilateur s'est arrêté sur cette fonction")); }

void DecompilerClient::fail(const QString& error)
{
    const auto request = std::exchange(asked_, std::nullopt);
    const auto next = std::exchange(wanted_, std::nullopt);
    stop(); // le prochain appel en lancera un neuf
    if (reply_) return reply_({{"error", error}});
    DecompiledFunction f;
    f.error = error;
    if (request) emit answered(request->address, f);
    else if (next) emit answered(next->address, f);
    if (request && next) {
        wanted_ = next;
        send();
    }
}
