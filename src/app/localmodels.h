// Modèles gratuits installés et lancés par DollyDbg : un moteur (llama-server de llama.cpp, version fixée) et quelques
// modèles choisis, téléchargés à la demande de l'utilisateur, vérifiés par leur empreinte SHA-256, rangés dans son
// dossier de données. Le serveur démarre à la première question, n'écoute que sur cette machine (127.0.0.1, clé tirée au
// hasard) et s'arrête avec DollyDbg ou après un temps sans question, pour rendre la mémoire de la carte graphique.
#pragma once

#include <QElapsedTimer>
#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <memory>

class QFile;
class QLockFile;
class QNetworkAccessManager;
class QNetworkReply;
class QProcess;

class LocalModels : public QObject {
    Q_OBJECT
public:
    static LocalModels& instance();
    ~LocalModels() override;

    // Adresse enregistrée (réglage assistant/url) quand l'assistant utilise ces modèles.
    static QString address() { return QStringLiteral("dollydbg:local"); }
    static bool selected(); // c'est l'adresse actuelle de l'assistant

    struct File {
        QString name, url, sha256;
        qint64 size = 0;
    };
    struct Model {
        QString id, title, license, page;
        const char* description; // à traduire : description()
        QList<File> files;
        double needGb = 0;       // mémoire pour aller vite (carte graphique, ou carte + mémoire vive si 'splits')
        bool splits = false;     // mélange d'experts : reste rapide à cheval sur la carte et la mémoire vive
        int context = 32768;     // contexte minimal donné au serveur
        QStringList options;     // options de llama-server propres au modèle
        qint64 size() const;
    };
    static const QList<Model>& catalog();
    static const Model* find(const QString& id);
    static QString description(const Model& model);

    // Dossier des modèles et du moteur ; DOLLYDBG_MODELS_DIR l'impose.
    static QString directory();
    static void setDirectory(const QString& path); // vide : dossier par défaut
    static bool installed(const Model& model);
    static QStringList installedIds();
    // Octets à télécharger pour ce modèle : moteur compris s'il manque, sans ce qui est déjà là (reprise).
    static qint64 missingBytes(const Model& model);

    // Moteur : Vulkan (toutes les cartes), CUDA (NVIDIA, plus rapide mais gros), ou processeur seul (celui de Vulkan,
    // sans carte).
    enum class Engine { Vulkan, Cuda, Cpu };
    static Engine engine();
    static void setEngine(Engine engine);
    static bool engineInstalled(Engine engine = LocalModels::engine());
    static qint64 engineBytes(Engine engine);

    struct Hardware {
        double ramGb = 0, gpuGb = 0;
        QString gpu;
        bool nvidia = false;
    };
    static const Hardware& hardware(); // relevé une fois
    enum class Fit { Good, Shared, Slow, TooBig };
    static Fit fit(const Model& model, const Hardware& hardware, Engine engine);
    // Le meilleur modèle qui reste rapide sur cette machine (le catalogue va du meilleur au plus léger).
    static const Model* recommended(const Hardware& hardware, Engine engine);

    // Installation (moteur puis modèle), une à la fois ; reprend un téléchargement interrompu.
    void install(const QString& id);
    void cancelInstall();
    QString installing() const { return installing_; } // identifiant, vide si rien n'est en cours
    bool remove(const QString& id, QString* error);

    // Serveur. prepare() : serverReady() dès que ce modèle répond (tout de suite s'il tourne déjà), ou serverFailed().
    void prepare(const QString& id, int contextTokens);
    bool ready(const QString& id, int contextTokens) const;
    QString url() const;
    QString key() const { return key_; }
    void stopServer();
    void track(QNetworkReply* reply); // requête en cours : le serveur ne s'arrête pas pendant ce temps

signals:
    void progressed(const QString& what, qint64 done, qint64 total); // total nul : étape sans mesure
    void installFinished(const QString& id);
    void installFailed(const QString& error); // vide : annulé
    void changed();                           // modèles installés ou moteur
    void serverReady();
    void serverFailed(const QString& error);

private:
    explicit LocalModels(QObject* parent);
    struct Job {
        File file;
        QString target; // chemin final
        QString label;
    };
    void next();
    void download();
    void verify();
    void unpackEngine();
    void fail(const QString& error);
    void endInstall();
    void poll();
    void failServer(const QString& error);

    QNetworkAccessManager* net_;
    QString installing_;
    QList<Job> jobs_;
    std::unique_ptr<QLockFile> lock_;
    QNetworkReply* download_ = nullptr;
    std::unique_ptr<QFile> part_;
    int retries_ = 0;
    quint64 generation_ = 0; // change à chaque fin d'installation : une vérification restée en route est ignorée
    Engine pendingEngine_ = Engine::Vulkan;
    QProcess* unpack_ = nullptr;

    QProcess* server_ = nullptr;
    QTimer poll_, idle_;
    QString serverModel_, key_;
    int serverContext_ = 0, port_ = 0, active_ = 0;
    bool ready_ = false;
};
