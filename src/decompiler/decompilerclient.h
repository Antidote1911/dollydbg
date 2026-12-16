// Le moteur de décompilation vu du débogueur : lance le processus (decompilerprocess.h), répond à ses questions et rend
// les fonctions. Un moteur qui plante ou ne finit pas est arrêté, puis relancé à la demande suivante.
#pragma once

#include "decompiler.h"

#include <QElapsedTimer>
#include <QJsonObject>
#include <QObject>
#include <QTimer>

#include <functional>
#include <optional>

class QProcess;

class DecompilerClient : public QObject {
    Q_OBJECT
public:
    using Answer = std::function<QJsonObject(const QJsonObject& question)>;
    explicit DecompilerClient(Answer answer, QObject* parent = nullptr);
    ~DecompilerClient() override;

    // Les adresses de la fonction rendue sont comptées depuis 'base'. Seule la dernière demande en attente est gardée.
    void request(uint64_t address, uint64_t base, const QJsonObject& query);
    // Même chose en attendant la réponse, sans boucle d'événements. Réponse brute du moteur, adresses absolues.
    QJsonObject ask(const QJsonObject& query, int timeoutMs = 0); // 0 : le délai ordinaire
    void stop();
    bool busy() const { return asked_.has_value(); }

    static int timeoutSeconds();

signals:
    void answered(uint64_t address, const DecompiledFunction& function); // function.error : pourquoi il n'y a pas de code

private:
    struct Request {
        uint64_t address = 0, base = 0;
        QJsonObject query;
    };
    void send();
    void read();
    void finished();
    void fail(const QString& error);

    Answer answer_;
    std::function<void(const QJsonObject&)> reply_; // ask() attend
    QProcess* process_ = nullptr;
    std::optional<Request> wanted_, asked_;
    QTimer limit_;
    int timeout_ = 0; // ms ; 0 : le délai ordinaire
    QElapsedTimer running_;
};
