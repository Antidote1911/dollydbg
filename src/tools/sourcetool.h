// Code source du programme, d'après ses informations de débogage (DWARF, PDB). Suit l'instruction courante et le CPU ; un clic
// sur une ligne montre son code, un clic dans la marge y pose ou en retire un point d'arrêt.
#pragma once

#include <QSet>
#include <QWidget>

#include <cstdint>
#include <map>
#include <optional>
#include <vector>

class QComboBox;
class QLabel;
class QPushButton;
class QStackedWidget;
class SourceText;
class Workspace;

class SourceTool : public QWidget {
    Q_OBJECT
public:
    explicit SourceTool(Workspace& ws, QWidget* parent = nullptr);

protected:
    void showEvent(QShowEvent* event) override;

private:
    void follow(uint64_t address, bool stop); // stop : nouvel arrêt, sinon déplacement dans le CPU
    void stopped();
    void refreshFiles(uint64_t address);
    bool open(const QString& file, uint64_t address); // 'address' : dans le module qui a ce fichier
    void showMessage(const QString& text, bool canLocate);
    void locate();
    void toggle(int line); // à partir de 1
    void highlight();
    void showMenu(const QPoint& pos);
    std::optional<int> lineOf(uint64_t address) const; // dans le fichier affiché
    const std::vector<uint64_t>* places(int line) const;
    // Début de la ligne dans chaque fonction qui la contient : le compilateur copie une fonction dans ses appelants, ou en fait
    // une variante (« .constprop »), et l'original peut ne jamais servir.
    std::vector<uint64_t> entries(const std::vector<uint64_t>& places) const;

    Workspace& ws_;
    QComboBox* files_;
    QLabel* note_;
    QStackedWidget* pages_;
    SourceText* text_;
    QLabel* message_;
    QPushButton* locate_;
    QString file_;        // chemin noté par le compilateur
    uint64_t module_ = 0; // base du module dont les fichiers sont proposés
    std::map<uint32_t, std::vector<uint64_t>> code_; // ligne → adresses
    std::optional<uint64_t> ip_;  // instruction courante, ou appel en cours quand elle n'a pas de source
    bool caller_ = false;         // ip_ est cet appel
    uint64_t cursor_ = 0;         // instruction sélectionnée dans le CPU
    bool dirty_ = true, filling_ = false;
};
