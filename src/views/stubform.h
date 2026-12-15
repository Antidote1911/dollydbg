// Champs communs aux générateurs d'exécutables autonomes (trainer et patcher) : textes, musique, logo,
// icône, couleur, plateforme et fichier de sortie.
#pragma once

#include <QColor>
#include <QWidget>

#include <string>

class QComboBox;
class QFormLayout;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;

namespace cm {
struct TrainerConfig;
}

class StubForm : public QWidget {
    Q_OBJECT
public:
    // 'caption' : titre des messages ; 'targetLabel' et 'target' : ligne propre au générateur ;
    // 'fallbackName' : nom du fichier de sortie quand le titre n'en donne pas ; 'folder' : son dossier.
    StubForm(const QString& caption, const QString& title, const QString& targetLabel, QWidget* target,
             const QString& fallbackName, const QString& folder, QWidget* parent = nullptr);

    void setTitle(const QString& title);
    void setTargetLabel(const QString& label);
    void setWindows(bool windows); // plateforme proposée
    // Textes, couleur, musique et images ; faux si un fichier est refusé (message déjà affiché).
    bool fill(cm::TrainerConfig& cfg);
    // Stub de la plateforme choisie ; vide s'il n'est pas construit (message déjà affiché).
    std::string stub();
    QString output() const;

    static QString stubDirectory();
    // Chemins affichés : dossier personnel remplacé par « ~ » (pas de nom d'utilisateur à l'écran ni sur les
    // captures) ; fullPath fait l'inverse, pour lire un champ.
    static QString shortPath(const QString& path);
    static QString fullPath(const QString& path);

private:
    void updateOutput();
    void updateAccentButton();
    QString caption_, fallbackName_;
    QFormLayout* form_;
    QWidget* target_;
    QLineEdit* title_;
    QPlainTextEdit* about_;
    QComboBox* platform_;
    QLineEdit* output_;
    QLineEdit* music_;
    QLineEdit* banner_;
    QLineEdit* icon_;
    QPushButton* accentBtn_;
    QColor accent_{0x35, 0xE0, 0xFF};
};
