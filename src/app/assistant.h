// Assistant : dialogue avec un modèle de langage local (serveur Ollama, http://localhost:11434 par défaut).
// Rien ne sort de la machine. Le modèle ne devine pas : il interroge DollyDbg par des outils en lecture seule
// (désassembler, lister les fonctions et les chaînes, références, mémoire, état du débogueur), plus des
// annotations (étiquettes, commentaires) et trois actions qui font avancer le programme après accord de
// l'utilisateur (record_trace, run_to, step).
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QStringList>

class QNetworkAccessManager;
class QNetworkReply;
class Workspace;

class Assistant : public QObject {
    Q_OBJECT
public:
    explicit Assistant(Workspace& ws, QObject* parent = nullptr);

    // Réglages (préférences) : adresse du serveur et modèle.
    static QString serverUrl();
    static void setServerUrl(const QString& url);
    static QString model();
    static void setModel(const QString& name);
    // Taille du contexte demandée au serveur, en jetons (16 384 par défaut) : plus grand, le modèle garde plus de
    // résultats d'outils en tête mais occupe plus de mémoire vidéo.
    static int contextTokens();
    static void setContextTokens(int tokens);

    // Modèles installés sur le serveur : modelsListed(), ou failed() si le serveur ne répond pas.
    void listModels();
    // Pose une question ; la réponse arrive par morceaux (textAdded), puis finished() ou failed().
    void ask(const QString& question);
    void stop();
    void clear(); // nouvelle conversation
    bool busy() const { return reply_ != nullptr || !pendingCalls_.isEmpty() || awaiting_ != Awaiting::None; }
    // Outils qui agissent sur le programme (record_trace, run_to, step : le font avancer) : demandés par actionRequested,
    // exécutés après answerAction(true). Sans personne pour répondre (aucun panneau), refusés, sauf si
    // setActionsAllowed(true) (scripts, banc d'essai).
    void answerAction(bool allowed);
    void setActionsAllowed(bool allowed) { actionsAllowed_ = allowed; }

    // Outils offerts au modèle (schémas au format « function calling ») et leur exécution : le résultat est
    // un texte, y compris pour une erreur (le modèle la lit et corrige sa demande).
    static QJsonArray toolSchemas();
    QString callTool(const QString& name, const QJsonObject& args) const;

signals:
    void modelsListed(const QStringList& names);
    void textAdded(const QString& chunk);
    void thinking(); // le modèle réfléchit (rien à afficher encore)
    // La réponse donnée jusqu'ici n'est qu'un premier jet : le modèle la vérifie avec les outils et la redonne
    // en entier. Ce qui a été affiché de cette réponse est à retirer.
    void revising();
    void toolCalled(const QString& name, const QString& arguments, const QString& result);
    // Le modèle veut agir sur le programme : 'description' dit quoi ; répondre par answerAction().
    void actionRequested(const QString& description);
    void finished();
    void failed(const QString& error);

private:
    void send();
    void onData();
    void onDone();
    QString context() const;
    void runPendingCalls();          // appels d'outils de la réponse, un à un ; puis envoi des résultats
    void toolDone(const QString& name, const QJsonObject& args, const QString& result);
    static bool isAction(const QString& name); // record_trace, run_to, step : font avancer le programme
    void startAction();              // vérification, puis confirmation
    void executeAction();
    void finishAction(const QString& result);
    enum class Awaiting { None, Confirmation, Run };
    QString actionName_;
    Awaiting awaiting_ = Awaiting::None;
    QJsonArray pendingCalls_;        // appels restant à exécuter pour la réponse en cours
    QJsonObject actionArgs_;         // arguments de l'action en attente
    QMetaObject::Connection traceConn_;
    bool actionsAllowed_ = false;

    Workspace& ws_;
    QNetworkAccessManager* net_;
    QNetworkReply* reply_ = nullptr;
    QJsonArray messages_;   // conversation, sans le message système (refait à chaque envoi)
    QByteArray pending_;    // ligne JSON incomplète
    QString answer_;        // réponse en cours
    qsizetype shown_ = 0;   // caractères de la réponse déjà transmis (textAdded)
    QJsonArray toolCalls_;  // appels demandés par la réponse en cours
    QString streamError_;
    int rounds_ = 0;        // allers-retours d'outils pour la question en cours
    bool finalOnly_ = false; // budget d'outils épuisé : réponse finale demandée, sans outils
    bool verified_ = false; // la vérification de la réponse a été demandée pour cette question
    int nudges_ = 0;        // relances pour une action annoncée sans appel d'outil (question en cours)
    QString draft_;         // premier jet, redonné si la vérification ne produit rien
    // Variantes de hachage relevées par disassemble dans cette conversation : hash_text les rappelle, et refuse
    // de calculer tant que le modèle n'a pas lu la fonction qui hache (il prenait une ligne au hasard).
    mutable QStringList hashNotes_;
};
