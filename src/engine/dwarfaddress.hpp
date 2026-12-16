// DollyDbg - adresse d'une variable globale dans une expression DWARF : écrite telle quelle (GCC), ou rangée dans la
// table .debug_addr du fichier (Clang, DWARF 5). À inclure là où libdw est disponible.
#pragma once

#include <cstdint>
#include <optional>

#include <dwarf.h>
#include <elfutils/libdw.h>

namespace cm {

inline std::optional<uint64_t> dwarfAddress(Dwarf_Attribute* location, const Dwarf_Op& op)
{
    if (op.atom == DW_OP_addr) return op.number;
    if (op.atom != DW_OP_addrx && op.atom != DW_OP_GNU_addr_index) return std::nullopt;
    Dwarf_Attribute entry;
    Dwarf_Addr address = 0;
    if (dwarf_getlocation_attr(location, &op, &entry) != 0 || dwarf_formaddr(&entry, &address) != 0) return std::nullopt;
    return address;
}

} // namespace cm
