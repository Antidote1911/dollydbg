// CheatMagic - scripts de patch inspirés de l'Auto Assembler de Cheat Engine.
//
//   [ENABLE]
//   aobscanmodule(INJECT, game.exe, 29 83 ?? ?? 00 00)   // ou aobscan(nom, motif)
//   registersymbol(INJECT)
//   INJECT:
//     nop 6                // ou : db 90 90 90 90 90 90
//   game.exe+1234:
//     dd #999              // dw / dd / dq (hexa par défaut, # = décimal), dd (float)100.5
//   [DISABLE]
//   // vide => restauration automatique des octets d'origine (amélioration)
//   INJECT:
//     db 29 83 B8 00 00 00
//   unregistersymbol(INJECT)
//
// Autres commandes : define(nom, expr), aobscanregion(nom, début, fin, motif),
// readmem(adresse, taille), fullaccess(...) (ignorée).
//
// Injection de code : alloc(nom, taille[, près_de]) réserve de la mémoire exécutable dans le
// processus (à moins de 2 Gio de près_de, pour les sauts), dealloc(nom) la libère à la
// désactivation. label(nom) déclare une étiquette, définie par une ligne « nom: ». Toute autre
// ligne est une instruction assembleur (syntaxe Intel, nombres en hexadécimal) :
//
//   [ENABLE]
//   aobscanmodule(INJECT, game.exe, 29 83 ?? ?? 00 00)
//   alloc(newmem, 1000, INJECT)
//   label(return)
//   newmem:
//     mov dword ptr [rbx+B8], #100
//     jmp return
//   INJECT:
//     jmp newmem
//     nop
//   return:
//   registersymbol(INJECT)
//   [DISABLE]
//   INJECT:
//     db 29 83 B8 00 00 00
//   unregistersymbol(INJECT)
//   dealloc(newmem)
#pragma once

#include "expression.hpp"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace cm {

class Process;

struct ScriptAllocation {
    std::string name; // en minuscules
    uint64_t address = 0;
    uint64_t size = 0;
};

struct ScriptState {
    bool enabled = false;
    SymbolMap symbols;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> backup; // octets d'origine
    std::vector<ScriptAllocation> allocations;                     // mémoire réservée par alloc()
};

class PatchScript {
public:
    // Exécute la section [ENABLE] ou [DISABLE]. En cas d'erreur, rien n'est écrit.
    static bool run(Process& proc, const std::string& script, bool enable, ScriptState& state, std::string* error);
    // Vérifie la syntaxe et résout les adresses sans rien écrire.
    static bool check(Process& proc, const std::string& script, std::string* error);
    // Zones du code existant que la section [ENABLE] modifierait (adresse, taille), sans rien écrire
    // ni réserver : le code injecté dans la mémoire d'alloc() n'en fait pas partie.
    static std::vector<std::pair<uint64_t, size_t>> patchedRanges(Process& proc, const std::string& script,
                                                                   std::string* error);
    static std::string templateScript(const std::string& address = "game.exe+1234");
};

// Recherche d'un motif d'octets ; retourne toutes les occurrences (max 'limit').
std::vector<uint64_t> aobScan(const Process& proc, const std::string& pattern, uint64_t start = 0,
                              uint64_t end = ~0ull, size_t limit = 2, bool executableOnly = false);

} // namespace cm
