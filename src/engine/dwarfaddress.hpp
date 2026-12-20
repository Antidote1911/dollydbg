// DollyDbg - adresse d'une variable globale dans une expression DWARF : écrite telle quelle (GCC), ou rangée dans la
// table .debug_addr du fichier (Clang, DWARF 5). À inclure là où libdw est disponible.
#pragma once

#include "bitfield.hpp"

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

// DWARF 5 compte depuis le début de la structure. DWARF 2 à 4 compte les bits
// inutilisés du côté fort de l'unité de stockage (petit-boutiste ici).
inline bool dwarfBitField(Dwarf_Die* member, Dwarf_Die* type, uint32_t& offset, uint32_t size, BitField& bits)
{
    Dwarf_Attribute a;
    if (!dwarf_attr_integrate(member, DW_AT_bit_size, &a)) return true;
    Dwarf_Word width, at;
    if (dwarf_formudata(&a, &width) != 0) return false;
    if (dwarf_attr_integrate(member, DW_AT_data_bit_offset, &a)) {
        if (dwarf_formudata(&a, &at) != 0) return false;
    } else {
        Dwarf_Word bytes = size, high;
        if (dwarf_attr_integrate(member, DW_AT_byte_size, &a) && dwarf_formudata(&a, &bytes) != 0) return false;
        if (!dwarf_attr_integrate(member, DW_AT_bit_offset, &a) || dwarf_formudata(&a, &high) != 0 ||
            bytes > UINT32_MAX || high > bytes * 8 || width > bytes * 8 - high) return false;
        at = uint64_t(offset) * 8 + bytes * 8 - high - width;
    }
    Dwarf_Die core;
    Dwarf_Word encoding = 0;
    if (dwarf_peel_type(type, &core) == 0 && dwarf_attr_integrate(&core, DW_AT_encoding, &a)) dwarf_formudata(&a, &encoding);
    return bits.set(offset, at, width, size, encoding == DW_ATE_signed || encoding == DW_ATE_signed_char);
}

} // namespace cm
