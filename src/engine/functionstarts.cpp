#include "functionstarts.hpp"

#include <algorithm>
#include <string_view>
#include <vector>

namespace cm {
namespace {

struct Source {
    int bits;
    std::string_view bytes, mask, name; // hexadécimal
};
constexpr Source kPatterns[] = {
#include "functionstarts.inc"
};

struct Pattern {
    std::vector<uint8_t> bytes, mask;
    std::string_view name;
};

std::vector<Pattern> patterns(int bits)
{
    auto binary = [](std::string_view hex) {
        std::vector<uint8_t> out;
        auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<uint8_t>(digit(hex[i]) << 4 | digit(hex[i + 1])));
        return out;
    };
    std::vector<Pattern> out;
    for (const Source& s : kPatterns)
        if (s.bits == bits) out.push_back({binary(s.bytes), binary(s.mask), s.name});
    return out;
}

} // namespace

FunctionStart functionStart(const uint8_t* code, size_t size, bool is64)
{
    static const std::vector<Pattern> all[2] = {patterns(32), patterns(64)};
    for (const Pattern& p : all[is64]) {
        if (p.bytes.size() > size) continue;
        bool same = true;
        for (size_t i = 0; same && i < p.bytes.size(); ++i) same = (code[i] & p.mask[i]) == p.bytes[i];
        if (same) return {true, std::string(p.name)};
    }
    return {};
}

} // namespace cm
