// DollyDbg - arguments, variables locales et types d'un fichier PDB (enregistrements CodeView).
#pragma once

#include "pdb.hpp"
#include "sourcelines.hpp"

#include <memory>
#include <optional>
#include <string>

namespace cm {

class PdbVariables {
public:
    // Rouvre le fichier d'un PDB déjà lu ; nul s'il n'est plus lisible.
    static std::unique_ptr<PdbVariables> open(const PdbData& pdb);
    ~PdbVariables();

    // Variables visibles à 'rva' du module chargé à 'base'. Registres en numéros DWARF x86-64 (rax 0, rdx 1, rcx 2…),
    // en 32 bits aussi. Une variable sans emplacement à cette adresse a Where::Unknown.
    std::optional<FrameVariables> at(const PdbData& pdb, uint32_t rva, uint64_t base, bool is64);
    // Structure, classe ou union : taille et membres.
    std::optional<SourceVariable> layout(const std::string& name);

    // Pour le décompilateur (debugtypes.hpp). Frame : ce qui situe les variables par rapport à la pile à l'entrée de la
    // fonction. stack, frame (64 bits) : pointeur de pile à l'entrée moins rsp, rbp dans le corps, d'après les tables de
    // déroulement ; virtualFrame (32 bits) : VFRAME moins la pile à l'entrée, non nul si la fonction réaligne la pile.
    struct Frame {
        std::optional<int64_t> stack, frame;
        int64_t virtualFrame = 0;
    };
    std::optional<DebugFunction> function(const PdbData& pdb, uint32_t rva, bool is64, const Frame& frame);
    std::optional<DebugVariable> global(uint32_t rva);
    std::optional<DebugType> type(const std::string& name);

private:
    struct Impl;
    struct Signature {
        struct Variable {
            std::string name;
            uint32_t type;
            bool parameter;
            uint32_t base; // registre CodeView ; 0 : base du cadre
            int32_t offset;
            int placed; // 1 : une seule place en mémoire ; 2 : plusieurs, ou un registre
        };
        std::string name;
        uint32_t prologue = 0, type = 0, localBase = 0, paramBase = 0;
        bool noReturn = false;
        std::vector<Variable> variables;
    };
    bool signature(const PdbData& pdb, uint32_t rva, Signature& out);
    explicit PdbVariables(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> d;
};

} // namespace cm
