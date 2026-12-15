// Moteur Lua de DollyDbg : un interpréteur par console, avec une API pour lire et écrire la mémoire,
// résoudre des adresses, piloter la table de triche et le débogueur, interroger l'analyse et lancer des
// minuteurs. Toute l'API s'exécute dans le fil de l'interface.
#pragma once

#include <QObject>
#include <QString>

#include <functional>
#include <map>
#include <vector>

struct lua_State;
class QTimer;
class Workspace;

class Assistant;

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
    };
    static UiHooks& uiHooks();
    int addTimer(int ms, int callbackRef);
    // Assistant (modèle local) des fonctions ai.* ; créé à la demande.
    Assistant& assistant();
    bool stopTimer(int id);

private:
    void open();
    void close();
    Workspace& ws_;
    lua_State* L_ = nullptr;
    std::map<int, std::pair<QTimer*, int>> timers_; // id -> (minuteur, référence de la fonction)
    int nextTimer_ = 1;
    Assistant* assistant_ = nullptr;
    QString aiAnswer_; // réponse en cours de ai.ask
};
