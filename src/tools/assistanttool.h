// Panneau Assistant : questions posées à un modèle local (Ollama), qui interroge DollyDbg par des outils en
// lecture seule. Entrée envoie, Maj+Entrée ajoute une ligne.
#pragma once

#include <QPointer>
#include <QSet>
#include <QTextBlock>
#include <QWidget>

class Assistant;
class QColor;
class QComboBox;
class QLabel;
class QCheckBox;
class QDialog;
class QPlainTextEdit;
class QTextBrowser;
class QTextCursor;
class QToolButton;
class Workspace;

class LocalModelsDialog;

class AssistantTool : public QWidget {
public:
    explicit AssistantTool(Workspace& ws, QWidget* parent = nullptr);
    ~AssistantTool() override;

protected:
    bool eventFilter(QObject* obj, QEvent* e) override;

private:
    void send(const QString& question, bool explainStop = false);
    void editServer();
    void showLocalModels(); // fenêtre des modèles gratuits installés par DollyDbg
    void useLocalModel(const QString& id);
    // Liste des modèles : récents en tête, puis par fournisseur (« anthropic/… ») sous un titre ; recherche par
    // fragment de nom dans le champ.
    void fillModels(const QStringList& names);
    QStringList listed_;  // dernière liste du serveur, reclassée par order_
    QComboBox* order_;    // par fournisseur, gratuits seuls, du moins cher au plus cher, l'inverse
    void chooseModel(int index);
    void activateLink(const QUrl& link);
    void linkInstructions(int from);
    // Toute la conversation en texte, résultats d'outils dépliés (bouton Copier).
    QString conversationText() const;
    static QString onlineNotice(); // avertissement : serveur en ligne, ce que lit l'assistant y est envoyé
    void append(const QString& text, const QColor& color, bool newBlock = true, const QString& link = {});
    void setBusy(bool busy);
    void chooseFolder();
    void refreshFolder(); // rangée du dossier de travail : visible s'il y en a un d'ouvert
    void undoFileChange();
    QDialog* fileDialog(const QString& description, const QString& diff); // accord pour une écriture, différences affichées

    Workspace& ws_;
    Assistant* assistant_;
    QMetaObject::Connection elfEdit_, elfClose_;
    QComboBox* models_;
    QTextBrowser* output_;
    QTextBrowser* detail_;
    struct ToolResult {
        QString text;
        bool disassembly;
        int session;
    };
    QList<ToolResult> results_;
    int visibleResult_ = -1;
    int thinkingResult_ = -1; // réflexion en cours : entrée de results_ qui grandit avec elle (-1 : aucune)
    void endThinking();
    // Réflexion en puce dépliable : « ▸ réflexion du modèle » (lien think:N) ; un clic insère son texte juste en dessous
    // (bloc marqué N + 1), un second clic le retire.
    QSet<int> openThoughts_;
    void toggleThought(int row);
    QString thoughtLabel(int row) const;
    void setLinkText(const QString& href, const QString& text);
    void markOpenResult(int row, bool open); // lien du résultat affiché dans le volet du bas : surligné
    QTextBlock thoughtBlock(int row) const;
    int session_ = 0;
    bool showSessionLabel_ = true;
    QSet<quint64> instructions_; // instructions observées pour la question en cours
    QPlainTextEdit* input_;
    QLabel* status_;
    QToolButton* coreBtn_;
    QWidget* folderRow_;
    QLabel* folderPath_;
    QToolButton* folderUndo_;
    QCheckBox* folderWrites_;
    QString shownFolder_;
    QToolButton* whyBtn_;
    QToolButton* sendBtn_;
    QToolButton* stopBtn_;
    QPointer<LocalModelsDialog> localModels_;
    bool offerShown_ = false; // proposition d'installer un modèle déjà affichée
    QPointer<QDialog> confirmation_; // demande d'accord ouverte (ai.confirm depuis un script)
    bool answering_ = false; // la réponse en cours a déjà son bloc de texte
    int answerStart_ = -1;   // position du début de la réponse en cours dans la conversation (-1 : aucune)
};

QWidget* createAssistantTool(Workspace& ws);

// Écrit à 'cursor' la réponse du modèle mise en forme : le Markdown courant (titres, listes, **gras**, `code`,
// blocs ```) devient des formats de caractères, sans ses marques. Le reste est écrit tel quel.
void insertMarkdown(QTextCursor& cursor, const QString& markdown);
