#pragma once
// Noms accessibles des contrôles (lecteur d'écran) : à l'affichage de chaque fenêtre, un contrôle sans nom ni
// libellé associé reçoit celui que donne son entourage (libellé voisin, infobulle, texte indicatif, titre du groupe).

#include <QStringList>

class QApplication;
class QWidget;

namespace accessibility {

// Filtre d'événements de l'application : nomme les contrôles de chaque fenêtre quand elle s'affiche.
void install(QApplication& app);

// Information courante d’une vue dessinée à la main. Annoncée si elle a le focus.
void describeSelection(QWidget* widget, const QString& text);

// Nomme les contrôles visibles de 'window' restés sans nom ; renvoie le nombre de noms donnés.
int nameControls(QWidget* window);

// Nom que lirait un lecteur d'écran : nom accessible, texte du bouton, ou libellé associé (buddy). Vide : aucun.
QString effectiveName(const QWidget* control);

// Contrôles visibles de 'window' sans nom, décrits par leur classe et leur objectName (audit).
QStringList unnamedControls(QWidget* window);

} // namespace accessibility
