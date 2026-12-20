// Champs de bits x86. L'adresse du champ est celle du premier octet occupé.
#pragma once

#include <cstdint>
#include <optional>

namespace cm {

struct BitField {
    uint8_t first = 0, width = 0;
    bool sign = false;

    bool set(uint32_t& offset, uint64_t bit, uint64_t length, uint32_t size, bool isSigned)
    {
        if (!length || length > 64 || length > uint64_t(size) * 8 || bit / 8 > UINT32_MAX) return false;
        offset = uint32_t(bit / 8);
        first = uint8_t(bit % 8);
        width = uint8_t(length);
        sign = isSigned;
        return true;
    }

    // Ne jamais lire le mot entier du type sous-jacent au-delà d'une structure compacte.
    template<class Read>
    std::optional<uint64_t> read(Read readBytes) const
    {
        if (!width || width > 64 || first > 7) return std::nullopt;
        uint8_t bytes[9]{};
        const unsigned n = (first + width + 7) / 8;
        if (!readBytes(bytes, n)) return std::nullopt;
        uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i)
            value |= uint64_t((bytes[(first + i) / 8] >> ((first + i) % 8)) & 1) << i;
        if (sign && width < 64 && (value >> (width - 1))) value |= UINT64_MAX << width;
        return value;
    }
};

} // namespace cm
