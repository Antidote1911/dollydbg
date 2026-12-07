// Panneau Assistant : questions posées à un modèle local (Ollama), qui interroge DollyDbg par des outils en
// lecture seule. Entrée envoie, Maj+Entrée ajoute une ligne.
#pragma once

#include <QWidget>

class Assistant;
class QColor;
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QTextCursor;
class QToolButton;
class Workspace;

class AssistantTool : public QWidget {
public:
    explicit AssistantTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    bool eventFilter(QObject* obj, QEvent* e) override;

private:
    void send(const QString& question);
    void append(const QString& text, const QColor& color, bool newBlock = true);
    void setBusy(bool busy);

    Workspace& ws_;
    Assistant* assistant_;
    QComboBox* models_;
    QPlainTextEdit* output_;
    QPlainTextEdit* input_;
    QLabel* status_;
    QToolButton* sendBtn_;
    QToolButton* stopBtn_;
    bool answering_ = false; // la réponse en cours a déjà son bloc de texte
    int answerStart_ = -1;   // position du début de la réponse en cours dans la conversation (-1 : aucune)
};

QWidget* createAssistantTool(Workspace& ws);

// Écrit à 'cursor' la réponse du modèle mise en forme : le Markdown courant (titres, listes, **gras**, `code`,
// blocs ```) devient des formats de caractères, sans ses marques. Le reste est écrit tel quel.
void insertMarkdown(QTextCursor& cursor, const QString& markdown);
