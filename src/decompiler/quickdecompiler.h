// Moteur de décompilation interrogé en attendant la réponse : scripts, vérification des types saisis.
#pragma once

#include "decompilerclient.h"
#include "decompilerfacts.h"

class QuickDecompiler {
public:
    explicit QuickDecompiler(Workspace& ws);
    // Fonction qui contient l'adresse, celle-ci prise pour début si aucune n'y est connue. Adresses absolues.
    DecompiledFunction at(uint64_t address);

    // Sans décompiler : types du programme (« types » : un autre texte que celui enregistré), puis prototype ou type.
    // Réponse : error (decompilerMistake), line, defined ([nom, taille]…).
    QJsonObject check(uint64_t near, const QJsonObject& what);
    // Structure déduite de l'usage d'une variable de la fonction ; vide, avec l'erreur, si elle ne sert pas d'adresse.
    QString structure(uint64_t function, const QString& place, const QString& name, QString* error);

private:
    QJsonObject ask(uint64_t start, const QJsonObject& more);
    DecompilerFacts facts_;
    DecompilerClient engine_;
};

// Erreur codée du moteur (« unknown|Joueur ») en clair ; les autres telles quelles.
QString decompilerMistake(const QString& error);
