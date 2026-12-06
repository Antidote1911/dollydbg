// Dollydebug - lignes de code source des modules qui ont des informations de débogage :
//   ELF : DWARF .debug_line, dans le fichier ou dans un fichier séparé trouvé par son identifiant de build
//         (/usr/lib/debug/.build-id/xx/yyyy.debug). Linux, avec libdw (elfutils).
//   PE  : fichier PDB (voir pdb.hpp), sous Windows et pour les programmes lancés sous Wine.
#pragma once

#include "process.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace cm {

struct SourceLine {
    std::string file; // chemin tel qu'enregistré par le compilateur
    uint32_t line = 0;
    uint64_t address = 0; // début de la ligne (adresse dans le processus)
    bool statementStart = false; // première instruction de la ligne (is_stmt)
};

class SourceLines {
public:
    explicit SourceLines(const Process& proc);
    ~SourceLines();

    // Vrai si Dollydebug a été compilé avec la lecture DWARF (les PDB sont toujours lus).
    static bool available();
    // Ligne qui contient 'address' (chargement paresseux du module).
    std::optional<SourceLine> lineAt(uint64_t address);
    // Texte de la ligne dans le fichier source, s'il est lisible sur cette machine.
    std::optional<std::string> sourceText(const SourceLine& line);
    void clear();

    struct ModuleLines;

private:
    ModuleLines* moduleFor(uint64_t address);
    const Process& proc_;
    std::mutex mtx_;
    std::map<std::string, std::unique_ptr<ModuleLines>> modules_; // clé : chemin + base
    std::map<std::string, std::vector<std::string>> files_;      // fichiers source lus
};

} // namespace cm
