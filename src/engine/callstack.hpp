// DollyDbg - pile d'appels reconstruite sans informations de débogage.
//
// Chaque mot de la pile qui désigne du code exécutable juste après une instruction « call » est une
// adresse de retour candidate (méthode des débogueurs sans DWARF ni PDB, comme edb ou x64dbg). Un cadre
// est « confirmé » quand l'appel est direct et vise la fonction du cadre précédent ; les autres restent
// probables (appels indirects, restes d'anciens appels encore dans la pile).
//
// Programme 32 bits sous Wine (WoW64) arrêté dans du code 64 bits (ntdll.so, libc…) : la pile 64 bits est
// parcourue, puis le parcours reprend au contexte 32 bits que Wine a sauvegardé au passage en 64 bits (zone
// WOW64_CPURESERVED du TEB 64 bits, comme sous Windows) : eip, esp, puis la pile 32 bits.
#pragma once

#include <cstdint>
#include <optional>
#include <vector>

namespace cm {

class Process;
class SymbolTable;
struct CpuRegisters;

struct CallFrame {
    uint64_t address = 0;       // cadre 0 : rip ; sinon adresse de retour
    uint64_t stackSlot = 0;     // emplacement de l'adresse de retour dans la pile (0 pour le cadre 0)
    uint64_t callSite = 0;      // instruction « call » qui a créé le cadre suivant
    std::optional<uint64_t> callTarget; // destination de l'appel s'il est direct
    uint64_t functionStart = 0; // début de la fonction qui contient 'address' (symboles), 0 si inconnu
    bool confirmed = false;
    bool wow64Transition = false; // cadre repris du contexte 32 bits sauvegardé par WoW64 (eip à l'appel système)
};

// Vrai si les registres sont ceux de code 64 bits (segment de code, sinon module de rip).
bool registersAre64(const Process& proc, const CpuRegisters& regs);

// 'maxScan' : octets de pile examinés au-delà de rsp.
std::vector<CallFrame> callStack(const Process& proc, SymbolTable* symbols, const CpuRegisters& regs,
                                 size_t maxFrames = 128, size_t maxScan = 256 * 1024);

} // namespace cm
