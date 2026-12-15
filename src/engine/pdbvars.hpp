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

private:
    struct Impl;
    explicit PdbVariables(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> d;
};

} // namespace cm
