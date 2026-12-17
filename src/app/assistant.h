// Assistant : dialogue avec un modèle de langage local (serveur Ollama, http://localhost:11434 par
// défaut, ou serveur compatible OpenAI comme llama-server de llama.cpp, reconnu à sa réponse).
// Rien ne sort de la machine. Le modèle ne devine pas : il interroge DollyDbg par des outils en lecture seule
// (désassembler, lister les fonctions et les chaînes, références, mémoire, état du débogueur), plus des
// annotations et des actions de débogage confirmées depuis le panneau.
#pragma once

#include "programstudy.h"
#include "workfolder.h"
#include <atomic>
#include <functional>
#include <memory>
#include <QJsonArray>
#include <QJsonObject>
#include <QLocale>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <optional>

class QFile;
class QNetworkAccessManager;
class QNetworkReply;
class QProcess;
class Workspace;
namespace cm { struct StopEvent; }

class LabExperiment;
class QuickDecompiler;
template <class T> class QFutureWatcher;

class Assistant : public QObject {
    Q_OBJECT
public:
    explicit Assistant(Workspace& ws, QObject* parent = nullptr);

    ~Assistant() override;

    // Réglages (préférences) : adresse du serveur et modèle.
    // Adresse : http://hôte:port, chemin absolu d'un socket local (« unix:/run/… » ou « /run/… »), ou
    // LocalModels::address() pour les modèles installés par DollyDbg.
    static QString serverUrl();
    static void setServerUrl(const QString& url);
    static QString model();
    // Modèle gratuit selon le serveur (OpenRouter : prix nuls, ou nom en « :free ») ; OpenAI ne donne pas de prix.
    static bool isFree(const QString& model);
    // Prix annoncé par le serveur, en dollars par million de jetons (entrée, sortie) ; vide s'il n'en donne pas.
    static std::optional<std::pair<double, double>> price(const QString& model);
    static void setModel(const QString& name);
    // Clé d'API du serveur actuel (service en ligne : OpenRouter, OpenAI, Anthropic, DeepSeek…), envoyée en
    // « Authorization: Bearer » à ce serveur seulement. Rangée par adresse dans un fichier à part (DollyDbg-keys.ini,
    // lisible par l'utilisateur seul), hors des réglages. DOLLYDBG_API_KEY, si elle est définie, la remplace.
    static QString apiKey(const QString& server = serverUrl());
    static void setApiKey(const QString& key, const QString& server = serverUrl());
    // Adresses proposées par la fenêtre Serveur… : celles déjà choisies (la plus récente d'abord, rememberServer()),
    // puis Ollama local et les services en ligne compatibles OpenAI.
    static QStringList knownServers();
    static void rememberServer(const QString& url);
    static bool apiKeyFromEnvironment();
    // Service en ligne (OpenAI, Anthropic…) plutôt que serveur de la machine ou du réseau local : socket local,
    // localhost, adresse de bouclage ou privée, nom sans domaine (« pc-salon ») ou en .local / .lan sont locaux.
    static bool onlineServer();
    // Journal de séance : questions, réflexion, appels d'outils avec leurs résultats et réponses, écrits au fil de l'eau
    // (pour suivre une séance depuis l'extérieur). Chemin vide : arrêté. DOLLYDBG_AI_LOG l'impose au démarrage.
    void setLogFile(const QString& path);
    QString logFile() const;
    static QString observationLogPath(); // fichier de l'option « Journal d'observation » du panneau
    static bool observationLog();        // option enregistrée
    // Allers-retours d'outils par question : réglage (0 = automatique : 16 en local, 48 en ligne) et valeur appliquée.
    static int maxRoundsSetting();
    static void setMaxRoundsSetting(int rounds);
    static int maxRounds();
    static void setObservationLog(bool on);
    bool cachesPrompt() const; // modèle à cache de prompt explicite (Claude)
    // Taille du contexte demandée au serveur, en jetons (16 384 par défaut) : plus grand, le modèle garde plus de
    // résultats d'outils en tête mais occupe plus de mémoire vidéo.
    static int contextTokens();
    static void setContextTokens(int tokens);

    // Modèles installés sur le serveur : modelsListed(), ou failed() si le serveur ne répond pas.
    void listModels();
    // Pose une question ; la réponse arrive par morceaux (textAdded), puis finished() ou failed().
    void ask(const QString& question);
    QString selectCore(const QString& path);
    QString selectElfInstruction(const QJsonObject& instruction);
    void markElfSourceChanged();
    const QJsonObject& elfInstruction() const { return elfInstruction_; }
    bool offline() const { return !coreFile_.isEmpty() || !elfInstruction_.isEmpty(); }
    const QString& coreFile() const { return coreFile_; }
    QString stopSummary(const cm::StopEvent& stop) const;
    void stop();
    void clear(); // nouvelle conversation
    bool busy() const { return reply_ != nullptr || startingServer_ || !pendingCalls_.isEmpty() || awaiting_ != Awaiting::None; }
    // Outils qui agissent sur le programme (record_trace, run_to, step : le font avancer) : demandés par actionRequested,
    // exécutés après answerAction(true). Sans personne pour répondre (aucun panneau), refusés, sauf si
    // setActionsAllowed(true) (scripts, banc d'essai). Une restauration demande toujours une confirmation.
    void answerAction(bool allowed) { answerAction(allowed, pendingConfirmation()); }
    void answerAction(bool allowed, quint64 confirmation);
    quint64 pendingConfirmation() const { return awaiting_ == Awaiting::Confirmation ? confirmation_ : 0; }
    void setActionsAllowed(bool allowed) { actionsAllowed_ = allowed; }

    // Dossier de travail : fichiers que le modèle peut lire, et écrire avec accord (une demande par écriture, ou
    // setFolderWritesAllowed(true) pour ce dossier). L'autorisation tombe quand le dossier change ou se ferme.
    QString openFolder(const QString& path); // texte d'erreur, vide si ouvert
    void closeFolder();
    const WorkFolder& folder() const { return folder_; }
    void setFolderWritesAllowed(bool allowed) { folderWrites_ = allowed && folder_.isOpen(); }
    bool folderWritesAllowed() const { return folderWrites_; }
    QString undoFileChange(QString& error);
    // Différences de l'écriture en attente d'accord, ou de la dernière faite.
    bool fileRequested() const { return fileRequest_.waiting; }
    const QString& fileDiff() const { return fileRequest_.change.diff; }

    // Outils offerts au modèle (schémas au format « function calling ») et leur exécution : le résultat est
    // un texte, y compris pour une erreur (le modèle la lit et corrige sa demande).
    static QJsonArray toolSchemas();
    QString callTool(const QString& name, const QJsonObject& args) const;

signals:
    void inspectionChanged();
    void elfSourceChanged();
    void modelsListed(const QStringList& names);
    void textAdded(const QString& chunk);
    void thinking(const QString& text);
    void usageReported(double cost, qint64 tokens); // totaux de la conversation (coût en dollars, 0 si le service ne le dit pas) // fragment de la réflexion du modèle (avant sa réponse ou ses appels d'outils)
    // La réponse donnée jusqu'ici n'est qu'un premier jet : le modèle la vérifie avec les outils et la redonne
    // en entier (le panneau garde le premier jet affiché au-dessus).
    void revising();
    void toolCalled(const QString& name, const QString& arguments, const QString& result);
    // Le modèle veut agir sur le programme : 'description' dit quoi ; répondre par answerAction().
    void actionRequested(const QString& description);
    void folderChanged(); // dossier ouvert, fermé ou écrit
    void finished();
    void failed(const QString& error);
    void serverStarting(); // modèle installé par DollyDbg : son serveur démarre, la question part ensuite

private:
    void send();
    void onData();
    void onDone();
    QString context() const;
    void runPendingCalls();          // appels d'outils de la réponse, un à un ; puis envoi des résultats
    template<class Lookup>
    void startLookup(const QString& name, const QJsonObject& args, const Lookup& lookup);
    mutable ProgramStudyCache programStudy_;
    bool mazeQuestion_ = false;
    QString studyReplyInstruction_; // consigne de réponse pour la commande « étudie <cible> »
    QLocale::Language studySizeLanguage_ = QLocale::AnyLanguage;
    QTimer studyDispatch_; // diffère aussi les réponses en cache, comme les autres appels ai.ask
    QString coreFile_;
    QJsonObject elfInstruction_;
    QProcess* frameProcess_ = nullptr;
    // Expérience du Labo en cours (outils lab_*), menée hors du fil de l'interface.
    void startExperiment(const QString& name, const QJsonObject& args, const LabExperiment& experiment);
    void cancelExperiment(); // attend la fin du dernier essai
    QuickDecompiler& decompiler() const; // moteur lancé à la première demande
    mutable std::unique_ptr<QuickDecompiler> decompiler_;
    QFutureWatcher<std::function<QString()>>* experiment_ = nullptr;
    std::atomic<bool> experimentCancel_{false};
    void toolDone(const QString& name, const QJsonObject& args, const QString& result);
    static bool isAction(const QString& name); // record_trace, run_to, step : font avancer le programme
    QString packer() const;          // compresseur du module principal tant qu'il n'est pas décompressé en mémoire
    bool canUnpack() const;          // run_to_unpacked est possible maintenant
    bool unpackedInMemory() const;   // le module principal est une image sans fichier (« nom.mem »)
    void finishAfterAnalysis(const QString& result); // attend l'analyse de l'image décompressée
    void startAction();              // vérification, puis confirmation
    bool filesUsable() const;        // dossier de travail utilisable dans cette conversation
    QString folderContext() const;
    void startFileRequest(const QString& name, const QJsonObject& args); // open_folder, write_file, edit_file
    void executeFileRequest();
    void finishFileRequest(const QString& result);
    bool finishIfBreakpointExists(quint64 address, const QString& condition);
    void executeAction();
    void finishAction(const QString& result);
    void cancelPendingActions(const QString& message);
    enum class Awaiting { None, Confirmation, Run, Analysis };
    QString actionName_;
    quint64 actionStopSequence_ = 0;
    quint32 actionThread_ = 0;
    std::optional<quint64> actionPc_;
    QJsonObject restorePreview_; // octets présentés lors de la confirmation
    Awaiting awaiting_ = Awaiting::None;
    quint64 confirmation_ = 0;
    QJsonArray pendingCalls_;        // appels restant à exécuter pour la réponse en cours
    QJsonObject actionArgs_;         // arguments de l'action en attente
    QMetaObject::Connection traceConn_;
    QTimer* actionTimeout_;
    bool actionsAllowed_ = false;
    WorkFolder folder_;
    bool folderWrites_ = false;
    struct FileRequest {
        bool waiting = false; // la demande d'accord en cours porte sur lui
        QString name;
        QJsonObject args;
        WorkFolder::Change change;
    } fileRequest_;
    bool folderUsed_ = false;  // outils appelés pour la question en cours : ceux du dossier,
    bool programUsed_ = false; // ceux du programme
    bool breakpointConfigured_ = false;
    QJsonObject stepObservation_;
    bool instructionRestored_ = false;

    Workspace& ws_;
    QNetworkAccessManager* net_;
    QNetworkReply* reply_ = nullptr;
    bool startingServer_ = false; // question en attente du serveur de LocalModels
    QJsonArray messages_;   // conversation, sans le message système (refait à chaque envoi)
    qsizetype questionMessage_ = 0;
    QString currentQuestion_; // demande à laquelle se rapporte l'observation du pas
    QByteArray pending_;    // ligne JSON incomplète
    QString answer_;        // réponse en cours
    qsizetype shown_ = 0;   // caractères de la réponse déjà transmis (textAdded)
    QJsonArray toolCalls_;  // appels demandés par la réponse en cours
    QString streamError_;
    QString finishReason_;  // raison d'arrêt annoncée par le serveur (stop, length, tool_calls…)
    int emptyRetries_ = 0;  // réponses vides relancées pour la question en cours
    double sessionCost_ = 0;
    qint64 sessionTokens_ = 0;
    QFile* log_ = nullptr;  // journal de séance ouvert (setLogFile), sinon nul
    int logPart_ = 0;       // partie en cours dans le journal (réflexion, réponse) : un seul titre pour ses fragments
    void logWrite(int part, const QString& header, const QString& text);
    bool foreignError_ = false; // erreur qui ne vient pas d'Ollama (objet JSON, ou pas de JSON)
    int rounds_ = 0;        // allers-retours d'outils pour la question en cours
    bool finalOnly_ = false; // budget d'outils épuisé : réponse finale demandée, sans outils
    bool verified_ = false; // la vérification de la réponse a été demandée pour cette question
    int nudges_ = 0;        // relances pour une action annoncée sans appel d'outil (question en cours)
    QString draft_;         // premier jet, redonné si la vérification ne produit rien
    // Variantes de hachage relevées par disassemble dans cette conversation : hash_text les rappelle, et refuse
    // de calculer tant que le modèle n'a pas lu la fonction qui hache (il prenait une ligne au hasard).
    mutable QStringList hashNotes_;
};
