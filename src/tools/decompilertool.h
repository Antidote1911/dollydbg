// Décompilateur : la fonction montrée par le CPU, en C reconstruit par Ghidra. Les deux vues se suivent.
#pragma once

#include "decompiler.h"

#include <QElapsedTimer>
#include <QHash>
#include <QTimer>
#include <QWidget>

#include <functional>
#include <map>
#include <set>
#include <vector>

class QLabel;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QStackedWidget;
class Workspace;

class DecompilerTool : public QWidget {
    Q_OBJECT
public:
    explicit DecompilerTool(Workspace& ws, QWidget* parent = nullptr);
    // Nom montré pour un élément du code : étiquette de l'utilisateur, symbole de DollyDbg, sinon celui de Ghidra.
    QString displayed(const DecompiledToken& token) const;
    void rename(const DecompiledToken& token, const QString& name);
    const DecompiledToken* tokenAt(int position) const;

protected:
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    struct Module {
        QString path, name;
        uint64_t base = 0;
        bool main = false;
    };
    std::optional<Module> moduleAt(uint64_t address) const;
    void follow(uint64_t address); // le CPU montre cette adresse
    void update();                 // moteur, demande ou message selon l'état
    void message(const QString& text, const QString& button = {}, std::function<void()> action = {}, bool busy = false);
    void showFunction(const Module& module, const DecompiledFunction& function);
    void highlight(); // lignes de l'instruction choisie, de l'instruction courante et des points d'arrêt
    void cursorMoved();
    void contextMenu(const QPoint& pos);
    void renameDialog(const DecompiledToken& token);
    void open(const DecompiledToken& token); // va à la fonction ou à la variable
    QString tooltip(const DecompiledToken& token) const;
    std::vector<int> linesOf(uint64_t address) const;
    std::optional<uint64_t> addressAt(int position) const;

    Workspace& ws_;
    QLabel* title_;
    QLabel* note_;
    QStackedWidget* pages_;
    QPlainTextEdit* text_;
    QLabel* message_;
    QProgressBar* progress_;
    QPushButton* button_;
    std::function<void()> action_;

    std::map<QString, std::unique_ptr<Decompiler>> engines_; // par fichier, deux au plus
    QStringList recent_;                                     // le dernier utilisé en tête
    std::set<QString> approved_;                             // gros modules et bibliothèques : analyse demandée
    std::map<QString, std::map<uint64_t, DecompiledFunction>> done_;
    uint64_t address_ = 0;
    Module module_;               // fonction montrée
    DecompiledFunction function_; // sans ligne : rien de montré
    struct Placed {
        int begin, end;
        const DecompiledToken* token;
    };
    std::vector<Placed> placed_; // éléments du texte, dans l'ordre
    bool filling_ = false;
    QElapsedTimer clock_;
    QTimer tick_, later_;
};

QWidget* createDecompilerTool(Workspace& ws);
