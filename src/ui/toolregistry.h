// Registre des outils : chaque outil (désassembleur, registres, recherche de valeurs…) se déclare ici et
// devient un panneau ancrable, présent dans le menu Affichage et utilisable sur toutes les pages.
#pragma once

#include <QList>
#include <QString>

#include <functional>

class QWidget;
class Workspace;

struct ToolInfo {
    QString id;    // identifiant stable (nom d'objet du panneau, dispositions enregistrées)
    QString title; // titre du panneau
    QString icon;  // nom d'icône du thème
    QString group; // rubrique du menu Affichage
    std::function<QWidget*(Workspace&)> create;
};

namespace tools {
const QList<ToolInfo>& all();
// Faux si l'identifiant existe déjà (l'outil est ignoré).
bool add(ToolInfo info);
// Identifiants refusés depuis le dernier appel à clearConflicts().
QStringList conflicts();
void clearConflicts();
// Outils fournis avec DollyDbg.
void registerBuiltins();
} // namespace tools
