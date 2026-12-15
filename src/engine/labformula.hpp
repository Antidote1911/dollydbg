// DollyDbg - Labo : retrouve l'expression calculée par une fonction entière dont on ne voit que les résultats.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace cm {

struct LabFormula {
    std::string text;          // « (x ^ 0x5A) + y » ; vide : pas trouvée
    int bits = 64;             // largeur du calcul
    bool linear = false;       // sans formule courte : chaque bit du résultat est un XOR de bits de l'entrée (CRC…)
    std::vector<bool> used;    // arguments dont dépend le résultat
    double avalanche = 0;      // part des bits du résultat changés par un bit d'entrée (0,5 : hachage, chiffrement)
    size_t checks = 0;         // valeurs sur lesquelles le résultat est vérifié
};

// Résultat pour ces arguments ; nullopt : essai impossible (la recherche s'arrête).
using LabOracle = std::function<std::optional<uint64_t>(const std::vector<uint64_t>&)>;

// Vérifiée par échantillons : très probable, pas démontrée. nullopt : l'oracle a échoué.
std::optional<LabFormula> findFormula(int arguments, const LabOracle& oracle, const std::vector<uint64_t>& hints,
                                      const std::function<bool()>& cancel = {});

} // namespace cm
