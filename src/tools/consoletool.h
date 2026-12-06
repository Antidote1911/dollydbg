// Console Lua : sortie au-dessus, éditeur en dessous. Entrée exécute une ligne seule, Maj+Entrée ajoute
// une ligne, Ctrl+Entrée exécute tout ; Haut / Bas parcourent l'historique. help() liste l'API.
#pragma once

#include <QStringList>
#include <QWidget>

class LuaEngine;
class QLabel;
class QPlainTextEdit;
class Workspace;

class ConsoleTool : public QWidget {
public:
    explicit ConsoleTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    bool eventFilter(QObject* obj, QEvent* e) override;

private:
    void execute();
    void append(const QString& text, const QColor& color);
    void runFile();
    void updateStatus();

    Workspace& ws_;
    LuaEngine* engine_;
    QPlainTextEdit* output_;
    QPlainTextEdit* input_;
    QLabel* status_;
    QStringList history_;
    int historyPos_ = 0;
};

QWidget* createConsoleTool(Workspace& ws);
