// CheatMagic - mini-assembleur x86/x64 sans dépendance, pour modifier une instruction en place.
// Couvre les instructions courantes du patch de jeu (mov, add/sub/cmp…, inc/dec, test, lea,
// sauts et appels, décalages, movzx/movsx, cmovcc/setcc, push/pop, scalaires SSE…), en syntaxe
// Intel telle que l'affiche le désassembleur.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cm {

// Résout un symbole ou une expression (newmem, return, "jeu.exe"+1234) en adresse.
using AsmResolver = std::function<std::optional<uint64_t>(std::string_view)>;

// Assemble une ou plusieurs instructions (séparées par ';' ou des retours à la ligne) placées à
// 'address'. Les nombres sont en hexadécimal par défaut (#10 = décimal), comme dans les scripts.
// Les cibles de saut et d'appel sont des adresses absolues, comme dans le désassembleur ;
// [rip + X] garde le déplacement X tel quel. Avec un résolveur, les opérandes peuvent nommer des
// symboles : « jmp return », « mov eax, [monSymbole] » (relatif à rip en 64 bits). Un opérande
// symbolique prend toujours sa forme longue (rel32, imm32…), pour que la taille du code ne dépende
// pas de la valeur : un assemblage en deux passes donne des tailles stables.
std::optional<std::vector<uint8_t>> assemble(std::string_view text, uint64_t address, bool is64,
                                             std::string* error = nullptr, const AsmResolver& resolver = {});

// Analyse une suite d'octets hexadécimaux : "83 E8 00", "83e800", "0x83, 0xE8".
std::optional<std::vector<uint8_t>> parseHexBytes(std::string_view text);

} // namespace cm
