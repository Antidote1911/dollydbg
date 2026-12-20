// DollyDbg - arguments et variables locales des cadres de la pile d'appels, avec leur valeur au moment de
// l'arrêt (informations de débogage DWARF ou PDB). Partagé par le panneau « Variables locales » et l'assistant.
#pragma once

#include "callstack.hpp"
#include "sourcelines.hpp"

#include <QString>

#include <optional>
#include <vector>

namespace cm {
struct CpuRegisters;
struct XmmRegisters;
}

struct VariableValue {
    enum class State {
        Value,       // 'value' contient la valeur
        Unavailable, // emplacement inconnu à cet endroit (registre d'un cadre appelant, base du cadre inconnue)
        Opaque,      // structure, union… : 'address' seulement
        LargeArray,  // tableau d'éléments qui ne sont pas des valeurs simples : 'address' seulement
    };
    cm::SourceVariable var;
    State state = State::Unavailable;
    QString value;                  // nombres, true / false, NULL, 0x… "texte", {1, 2, …}
    std::optional<uint64_t> address; // emplacement en mémoire, s'il y en a un
    std::vector<uint8_t> bytes{};   // structure reconstruite, sans adresse dans le processus
    std::vector<uint8_t> known{};   // un octet par octet reconstitué, vide si tous sont connus
    std::optional<uint64_t> raw;     // sinon, ce que contient le registre (ou la valeur calculée)
};

struct FrameVariableValues {
    size_t frame = 0; // indice dans la pile d'appels
    QString function;
    std::vector<VariableValue> variables;
};

// Cadres qui ont des informations de débogage, au plus 'maxFrames' (les autres sont sautés).
std::vector<FrameVariableValues> readFrameVariables(cm::Process& proc, cm::SourceLines* sources, const std::vector<cm::CallFrame>& frames,
                                                    const cm::CpuRegisters& regs, const cm::XmmRegisters& xmm, int maxFrames);
