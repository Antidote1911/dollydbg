// Arguments d'un appel au moment où il va se faire (ou d'une fonction à son entrée) : strcmp("abc", "Labo!7").
#pragma once

#include "disasm.hpp"

#include <QString>

namespace cm {
class ModuleAnalysis;
class Process;
class SourceLines;
class SymbolTable;
struct CpuRegisters;
struct XmmRegisters;
}

struct CallContext {
    const cm::Process& proc;
    cm::SymbolTable* symbols = nullptr;
    const cm::ModuleAnalysis* analysis = nullptr; // module de l'instruction
    cm::SourceLines* sources = nullptr;           // noms et types des arguments (DWARF, PDB)
    const cm::CpuRegisters& regs;
    const cm::XmmRegisters* xmm = nullptr;
};

// 'ins' : l'instruction courante. Vide si ce n'est ni un appel ni l'entrée d'une fonction dont les arguments sont
// connus. Nombre et types d'arguments : informations de débogage, fonctions courantes de la libc et de Windows, sinon
// d'après les registres préparés juste avant l'appel.
QString describeCall(const CallContext& context, const cm::Instruction& ins);

// Nom de la fonction placée à 'target', à travers la souche PLT (« strcmp ») ; 'target' reçoit l'adresse finale.
QString functionNameAt(const cm::Process& proc, cm::SymbolTable* symbols, const cm::ModuleAnalysis* analysis, uint64_t& target, bool is64);
