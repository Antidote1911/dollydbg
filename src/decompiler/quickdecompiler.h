// Moteur de décompilation pour les scripts, la vérification des types saisis et l'assistant.
#pragma once

#include "decompilerclient.h"
#include "decompilerfacts.h"

#include <functional>

class QuickDecompiler {
public:
    explicit QuickDecompiler(Workspace& ws);
    // Fonction qui contient l'adresse, celle-ci prise pour début si aucune n'y est connue. Adresses absolues.
    DecompiledFunction at(uint64_t address);
    // Même chose sans attendre ; 'done' n'est pas appelé si stop() ou une autre demande vient avant la réponse.
    void request(uint64_t address, std::function<void(const DecompiledFunction&)> done);
    void stop();

    // Sans décompiler : types du programme (« types » : un autre texte que celui enregistré), puis prototype ou type.
    // Réponse : error (decompilerMistake), line, defined ([nom, taille]…).
    QJsonObject check(uint64_t near, const QJsonObject& what);
    // Structure déduite de l'usage d'une variable de la fonction ; vide, avec l'erreur, si elle ne sert pas d'adresse.
    QString structure(uint64_t function, const QString& place, const QString& name, QString* error);

private:
    QJsonObject ask(uint64_t start, const QJsonObject& more);
    DecompilerFacts facts_;
    DecompilerClient engine_;
    std::function<void(const DecompiledFunction&)> done_;
};

// Erreur codée du moteur (« unknown|Joueur ») en clair ; les autres telles quelles.
QString decompilerMistake(const QString& error);
