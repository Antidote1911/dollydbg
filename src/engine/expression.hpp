// DollyDbg - évaluation d'expressions d'adresse compatibles Cheat Engine.
//
//   7FF61234ABCD            nombre hexadécimal (base par défaut, comme CE)
//   0x1234 / #100           hexadécimal explicite / décimal
//   game.exe+1F00           module + décalage
//   "ld-linux-x86-64.so.2"  nom de module entre guillemets
//   [[game.exe+10]+20]+8    déréférencement de pointeurs
//   DAT_140255dc4           nom automatique de Ghidra (DAT_, FUN_, LAB_…), recalé sur la base réelle du module
//   monSymbole+4            symbole défini (define / registersymbol / aobscan)
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace cm {

class Process;
using SymbolMap = std::unordered_map<std::string, uint64_t>; // clés en minuscules

// Résolution de secours des noms inconnus (fonctions par leur nom lisible, étiquettes) : fournie par
// l'application, appelée après les symboles définis et les modules. Vide par défaut.
using NameResolver = std::function<std::optional<uint64_t>(const std::string&)>;
void setNameResolver(NameResolver resolver);

std::optional<uint64_t> evaluateAddress(const Process* proc, std::string_view expr, std::string* error = nullptr,
                                        const SymbolMap* extra = nullptr);

// Calculatrice uniquement. Chaque opération porte sur un mot de 8, 16, 32 ou 64 bits.
// La base s'applique aux littéraux sans préfixe. Les adresses dans [ ] restent entières.
std::optional<uint64_t> evaluateCalculation(const Process* proc, std::string_view expr, unsigned bits, int base,
                                            std::string* error = nullptr, const SymbolMap* extra = nullptr);

// Champs « Aller à » : « +1F00 » vaut pour le module qui contient `near` (la position affichée), à défaut
// pour le module principal. Toute autre expression passe telle quelle à evaluateAddress().
std::optional<uint64_t> evaluateAddressNear(const Process& proc, std::string_view expr, uint64_t near,
                                            std::string* error = nullptr);

} // namespace cm
