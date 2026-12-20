// Moteur Lua de DollyDbg : un interpréteur par console, avec une API pour lire et écrire la mémoire,
// résoudre des adresses, piloter la table de triche et le débogueur, interroger l'analyse et lancer des
// minuteurs. Toute l'API s'exécute dans le fil de l'interface.
#pragma once

#include <QList>
#include <QObject>
#include <QPair>
#include <QString>

#include <functional>
#include <map>
#include <memory>
#include <vector>

struct lua_State;
class QTimer;
class Workspace;

class Assistant;
class QuickDecompiler;

class LuaEngine : public QObject {
public:
    explicit LuaEngine(Workspace& ws, QObject* parent = nullptr);
    ~LuaEngine() override;

    // Exécute un morceau de code. Une expression seule affiche sa valeur (« 1+1 », « readInteger(…) »).
    // Renvoie faux en cas d'erreur (le message passe par 'output').
    bool run(const QString& code, const QString& chunkName = QStringLiteral("console"));
    // Arrête les minuteurs et recrée l'interpréteur.
    void reset();
    // Texte produit par print(), les résultats et les erreurs (error : vrai pour un message d'erreur).
    std::function<void(const QString& text, bool error)> output;
    int timerCount() const { return int(timers_.size()); }

    // Complétion de « nom », « table.champ » ou « valeur:méthode » : noms qui prolongent le dernier élément,
    // pris dans les globales (et les mots-clés), les champs d'une table ou son __index, triés.
    struct Completion {
        QString name;
        bool function = false;
    };
    std::vector<Completion> completions(const QString& expression) const;
    // Dossier des scripts lancés au démarrage (créé au besoin).
    static QString autorunDirectory();

    // Utilisés par les fonctions de l'API.
    Workspace& workspace() { return ws_; }
    void emitOutput(const QString& text, bool error = false);
    // Mode sans interface (--headless) : print(), résultats et erreurs vont aussi sur la sortie standard
    // (les erreurs sur la sortie d'erreur).
    static void setConsoleEcho(bool on);
    // Fonctions ui.* fournies par la fenêtre principale (captures pour la doc, page affichée). Absentes : ui.*
    // signale qu'il n'y a pas d'interface.
    struct UiHooks {
        std::function<bool(const QString& path, const QString& tool, QString* error)> screenshot;
        std::function<bool(const QString& page)> setPage;
        std::function<void(int width, int height)> resize;
        // Champ de filtre d'un panneau (functions, strings, results).
        std::function<bool(const QString& tool, const QString& text)> filter;
        // Panneau Recherche de valeurs (scan.*). type et compare : noms Lua (int32, exact…), vides : ceux du panneau.
        struct ScanRequest {
            bool first = true;
            QString type, compare, value, value2;
            int hex = -1; // -1 : réglage du panneau
        };
        std::function<bool(const ScanRequest& request, QString* error)> scan;
        std::function<qint64()> scanCount; // -1 : aucune recherche en cours
        std::function<QList<QPair<quint64, QString>>(int max)> scanResults;
        std::function<void()> scanReset;
        // Panneau Assistant (ai.ask(…, {panel = true}), ai.confirm).
        std::function<Assistant*()> assistantPanel;
        std::function<bool(const QString& question)> askPanel;
        std::function<void()> stopPanel;
        std::function<bool(bool allowed)> confirmPanel; // vrai si une demande d'accord attendait
    };
    static UiHooks& uiHooks();
    int addTimer(int ms, int callbackRef);
    QuickDecompiler& decompiler(); // créé à la demande
    // Assistant (modèle local) des fonctions ai.* ; créé à la demande.
    Assistant& assistant();
    // Question de ai.ask en cours sur 'a' (celui du moteur ou celui du panneau) : la réponse ou l'erreur est rendue à
    // la fonction enregistrée ; timeoutMs > 0 : abandon au-delà.
    void beginAsk(Assistant* a, bool panel, int timeoutMs);
    bool asking() const { return aiGuard_ != nullptr; }
    bool stopTimer(int id);
    void requestQuit(int code);

private:
    void open();
    void close();
    Workspace& ws_;
    lua_State* L_ = nullptr;
    std::map<int, std::pair<QTimer*, int>> timers_; // id -> (minuteur, référence de la fonction)
    int nextTimer_ = 1;
    bool quitRequested_ = false;
    Assistant* assistant_ = nullptr;
    std::unique_ptr<QuickDecompiler> decompiler_;
    QString aiAnswer_;            // réponse en cours de ai.ask
    QObject* aiGuard_ = nullptr;  // contexte des connexions de la question en cours (détruit à la réponse)
    void deliverAnswer(const QString& error);
};
