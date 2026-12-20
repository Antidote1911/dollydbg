// Valeur d'une expression surveillée, telle que l'affiche le panneau « Expressions » :
//   rax, rbx+10      registre ou calcul : le nombre, et ce qu'il désigne
//   [rbx+10]         contenu de la mémoire
//   joueur, g_world  variable locale ou globale des informations de débogage, avec son type
//   joueur->vie, monde.joueurs[i]->nom, *p, &monde.niveau, ((Player*)rdi)->vie
//                    accès à la C, d'après les types du programme ; les indices sont en hexadécimal, comme le reste
// Un type choisi relit la valeur comme lui : [rbx+10] en float, rdi en texte (la chaîne à cette adresse).
#pragma once

#include "framevariables.h"

#include <QString>

#include <optional>
#include <span>
#include <vector>

class Workspace;

struct WatchValue {
    bool ok = false;
    QString text; // la valeur, ou la raison de l'échec
    QString type; // type déclaré dans le programme, vide s'il est inconnu
    std::optional<uint64_t> address; // où la valeur est rangée, ou ce qu'elle désigne
};

// Évalue plusieurs expressions dans le même état du programme : les variables locales ne sont lues qu'une fois.
class WatchEvaluator {
public:
    struct Term; // valeur intermédiaire d'un accès à la C
    explicit WatchEvaluator(Workspace& ws) : ws_(ws) {}
    // Affichage à partir d'un emplacement déjà résolu (survol dans le décompilateur).
    QString valueAt(uint64_t moduleAddress, uint64_t address, const QString& type, uint32_t size, const uint64_t* known = nullptr);
    WatchValue evaluate(const QString& expression, int type = -1); // type : cm::ValueType, -1 = automatique

private:
    friend class PathParser;
    const VariableValue* local(const QString& name);
    QString typedText(uint64_t address, QString type, uint32_t size, int depth, const uint64_t* known = nullptr, std::span<const uint8_t> bytes = {}); // known : la valeur, si elle n'est pas en mémoire
    QString charText(uint64_t address);
    Workspace& ws_;
    uint64_t types_ = 0; // adresse du module dont les informations de débogage décrivent les types
    uint64_t localTypes_ = 0;
    std::optional<std::vector<FrameVariableValues>> locals_;
};
