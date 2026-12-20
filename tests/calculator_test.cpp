// Calculatrice de programmeur : valeurs limites et coexistence avec les expressions d'adresse.
#include "expression.hpp"

#include <bit>
#include <cstdio>
#include <string>

int main()
{
    int failures = 0;
    const cm::SymbolMap names{{"rax", 0x1122334455667788}, {"my-app", 0x1000}, {"a/b", 0x5000}, {"f", 0x1234}};
    auto check = [&](const std::string& text, std::optional<uint64_t> expected, unsigned bits = 64, int base = 16) {
        std::string error;
        const auto actual = cm::evaluateCalculation(nullptr, text, bits, base, &error, &names);
        if (actual != expected || error.empty() != actual.has_value()) {
            std::fprintf(stderr, "%s (%u bits, base %d) = %s, attendu %s, %s\n", text.c_str(), bits, base,
                         actual ? std::to_string(*actual).c_str() : "?", expected ? std::to_string(*expected).c_str() : "?", error.c_str());
            ++failures;
        }
    };
    check("0xFF + 1", 0, 8);
    check("(0xFF + 1) >> 1", 0, 8);
    check("1 + 2 * 3 << 1", 14);
    check("2 | 3 ^ 1 & 1", 2);
    check("FF & ~3", 252);
    check("not 0", UINT64_MAX);
    check("NOT(0)", 65535, 16);
    check("-1", UINT64_MAX);
    check("#18446744073709551615", UINT64_MAX);
    check("10 + 0x10 + 0b10 + 0o10 + #10", 46, 16, 10);
    check("1000", 8, 8, 2);
    check("1000", 512, 16, 8);
    check("0B", 11);
    check("F", 15);
    check("\"F\"", 0x1234);
    check("0b11 xor 0xFF", 252);
    check("XOR(FF, AA)", 0x55);
    check("F0 and AA or 2", 0xA2);
    check("rol(81, 1)", 3, 8);
    check("ror(0x0001, 1)", 0x8000, 16);
    check("ROR(0x80000001 ^ 0x1, 7)", 0x1000000, 32);
    check("rol(ror(rax, #33), #33)", 0x1122334455667788);
    check("RAX >> #32", 0x11223344);
    check("RAX", 0x7788, 16);
    check("bswap(rax)", 0x8877665544332211);
    check("bswap(rax)", 0x88776655, 32);
    check("popcnt(~0)", 64);
    check("80 sar 2", 0xE0, 8);
    check("80 SHR 2", 0x20, 8);
    check("sar(8000000000000000,#64)", UINT64_MAX);
    check("1 shl #64", 0);
    check("1 << #63", uint64_t{1} << 63);
    check("FFFF >> #16", 0, 16);
    check("#18/3/2", 3);
    check("#13 % 3", 1);
    check("my-app+20", 0x1020);
    check("\"a/b\"+20", 0x5020);
    check("1/0", {});
    check("1 % (1-1)", {});
    check("rol(1)", {});
    check("ror(1,2", {});
    check("ror(1,)", {});
    check("1 <<", {});
    check("1", {}, 31);
    check("1", {}, 32, 3);
    check("0x10000000000000000", {});
    check("0b102", {});
    check("8", {}, 8, 8);
    check(std::string(200, '~') + "1", {});
    for (unsigned count = 0; count <= 129; ++count) {
        const auto n = std::to_string(count);
        check("0xAB ROL #" + n, std::rotl(uint8_t{0xAB}, count), 8);
        check("0xABCD ROR #" + n, std::rotr(uint16_t{0xABCD}, count), 16);
        check("rol(0xABCDEF01,#" + n + ")", std::rotl(uint32_t{0xABCDEF01}, count), 32);
        check("ror(rax,#" + n + ")", std::rotr(uint64_t{0x1122334455667788}, count));
    }
    if (cm::evaluateAddress(nullptr, "a/b+20", nullptr, &names) != 0x5020 ||
        cm::evaluateAddress(nullptr, "2+3*4-1") != 13 || cm::evaluateAddress(nullptr, "3 ^ 2")) ++failures;
    return failures ? 1 : 0;
}
