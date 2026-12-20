// DollyDbg - fichier dont libdw peut lire le DWARF : un ELF tel quel, ou un programme Windows compilé par MinGW. libdw ne
// connaît que les ELF ; les sections .debug_* du .exe, identiques, lui sont présentées dans un ELF construit en mémoire.
#pragma once

#ifdef DD_HAVE_LIBDW

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <elfutils/libdw.h>
#include <gelf.h>
#include <libelf.h>

namespace cm {

class DebugFile {
public:
    explicit DebugFile(const std::string& path);
    ~DebugFile();
    DebugFile(const DebugFile&) = delete;
    DebugFile& operator=(const DebugFile&) = delete;

    Elf* elf() const { return elf_; } // nul : fichier illisible, ou programme Windows sans DWARF
    Dwarf* dwarf();                   // nul : pas d'informations de débogage
    Dwarf_CFI* cfi();                 // tables de déroulement ; nul s'il n'y en a pas
    // Adresse, dans le fichier, du début du module : celles du DWARF en partent.
    std::optional<uint64_t> low() const { return low_; }
    // Fichier de débogage séparé désigné par l'identifiant de construction ; vide s'il n'y en a pas.
    std::string separateFile() const;

private:
    bool wrapPe(int fd, const std::string& path);
    int fd_ = -1;
    bool pe_ = false;
    std::vector<char> image_;
    Elf* elf_ = nullptr;
    Dwarf* dw_ = nullptr;
    bool dwTried_ = false;
    std::optional<uint64_t> low_;
};

} // namespace cm

#endif
