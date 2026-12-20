// Console Lua : éditeur en haut, barre d’exécution sous le code et sortie en bas. Entrée exécute une ligne seule, Maj+Entrée ajoute
// une ligne, Ctrl+Entrée exécute tout ; Haut / Bas parcourent l'historique ; Tab complète les noms.
// help() liste l'API. Au démarrage, les scripts du dossier autorun puis ceux de --script sont exécutés.
#pragma once

#include <QStringList>
#include <QWidget>

class LuaEngine;
class QLabel;
class QListWidget;
class QPlainTextEdit;
class Workspace;

class ConsoleTool : public QWidget {
    Q_OBJECT

public:
    explicit ConsoleTool(Workspace& ws, QWidget* parent = nullptr);
    bool confirmClose();

protected:
    bool eventFilter(QObject* obj, QEvent* e) override;

private:
    void execute();
    void append(const QString& text, const QColor& color);
    void openScript();
    bool saveScript(bool saveAs);
    void setScriptPath(const QString& path);
    void updateScriptName();
    void runFile();
    bool runPath(const QString& path);
    void runStartupScripts(const QStringList& files);
    bool complete();
    void refreshCompletion();
    void showCompletions(const QStringList& names);
    void insertCompletion(const QString& name);
    void updateStatus();

    Workspace& ws_;
    LuaEngine* engine_;
    QPlainTextEdit* output_;
    QPlainTextEdit* input_;
    QLabel* scriptName_;
    QString scriptPath_;
    QLabel* status_;
    QListWidget* popup_; // candidats ; ne prend pas le focus (la console garde le clavier)
    QStringList functionNames_; // candidats qui sont des fonctions (complétés avec « ( »)
    QString completionPrefix_;  // dernier élément tapé au moment de la complétion
    QStringList history_;
    int historyPos_ = 0;
};

QWidget* createConsoleTool(Workspace& ws);
