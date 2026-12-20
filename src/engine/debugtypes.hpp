// DollyDbg - ce que les informations de débogage (DWARF, PDB) disent des fonctions, des variables globales et des types,
// pour le décompilateur. Les types sont écrits comme en C (« Player* », « int[8] ») ; un type nommé se redemande par son
// nom. Les fonctions sont des « code », un type sans nom reçoit un nom tiré de sa place dans le fichier.
#pragma once

#include "bitfield.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace cm {

// Code d'une ligne de source autour d'une adresse : [begin, end) appartient à cette ligne.
struct LineSpan {
    std::string file;
    uint32_t line = 0;
    uint64_t begin = 0, end = 0;
    bool starts = false;    // une instruction du source commence en 'begin'
    bool severalLines = false; // 'begin' ouvre aussi une autre ligne (accolade d'une fonction sans prologue)
};

struct DebugType {
    enum class Kind { Struct, Union, Enum, Typedef };
    struct Field {
        std::string name, type;
        uint32_t offset = 0, size = 0; // taille 0 : inconnue
        BitField bits{};
    };
    Kind kind = Kind::Struct;
    std::string name;
    std::string target; // Typedef
    uint64_t size = 0;
    std::vector<Field> fields;
    std::vector<std::pair<std::string, int64_t>> values; // Enum
};

struct DebugVariable {
    std::string name, type;
    uint32_t size = 0;
    int64_t place = 0; // variable locale : décalage depuis le pointeur de pile à l'entrée ; globale : adresse
};

struct DebugFunction {
    std::string name;
    std::string returnType; // « void » s'il n'y en a pas
    std::string convention; // __stdcall… (Windows 32 bits) ; vide : celle du compilateur
    bool variadic = false, noReturn = false;
    std::vector<DebugVariable> parameters; // « this » compris, dans l'ordre du passage
    std::vector<DebugVariable> locals;     // celles qui gardent la même place dans la pile
};

// DWARF d'un fichier ELF, ou de son fichier de débogage séparé. Le parcours initial relève fonctions, globales et types ;
// le reste est lu à la demande. Adresses relatives au module.
class DwarfTypes {
public:
    static std::unique_ptr<DwarfTypes> open(const std::string& path); // nul : pas de DWARF
    ~DwarfTypes();
    std::optional<DebugFunction> function(uint64_t offset, bool is64); // son début
    std::optional<DebugVariable> global(uint64_t offset);              // celle qui contient l'adresse
    std::optional<DebugType> type(const std::string& name);

private:
    struct Impl;
    explicit DwarfTypes(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> d;
};

// Nom de type réutilisable dans une écriture à la C : « (i32, i32) » ou « &[u8] » (Rust) y seraient pris pour une
// fonction ou un tableau.
std::string plainTypeName(std::string name);

} // namespace cm
