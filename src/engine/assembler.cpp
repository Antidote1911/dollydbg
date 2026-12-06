#include "assembler.hpp"

#include "i18n.hpp"
#include "types.hpp"

#include <cctype>
#include <cstring>
#include <stdexcept>

namespace cm {
namespace {

struct AsmError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void fail(const std::string& msg) { throw AsmError(msg); }

// ------------------------------------------------------------------ opérandes

struct Reg {
    int num = 0;         // 0 à 15
    int size = 0;        // 1, 2, 4, 8 octets ; 16 pour xmm
    bool high8 = false;  // ah, ch, dh, bh : incompatibles avec un préfixe REX
    bool rex8 = false;   // spl, bpl, sil, dil : préfixe REX obligatoire
    bool xmm() const { return size == 16; }
};

enum class Kind { Reg, Mem, Imm };

struct Operand {
    Kind kind = Kind::Imm;
    Reg reg;
    int size = 0; // mémoire : taille explicite (byte ptr…), 0 si absente
    int base = -1, index = -1, scale = 1;
    bool rip = false;
    uint8_t segment = 0;
    int64_t disp = 0;
    int64_t imm = 0;
    // Valeur issue d'un symbole : sa forme d'encodage ne dépend pas de la valeur (deux passes stables).
    bool symbolic = false;
    // [symbole] sans registre : adresse absolue, encodée relative à rip en 64 bits.
    bool absolute = false;
    bool isReg(int num, int size) const { return kind == Kind::Reg && reg.num == num && reg.size == size && !reg.high8; }
};

thread_local const AsmResolver* tResolver = nullptr;

int64_t resolveSymbol(std::string_view text)
{
    if (!tResolver || !*tResolver) fail(T("opérande invalide : ") + std::string(text));
    auto v = (*tResolver)(trim(text));
    if (!v) fail(T("symbole inconnu : ") + trim(text));
    return static_cast<int64_t>(*v);
}

std::optional<Reg> parseReg(std::string_view s)
{
    static const char* const r64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"};
    static const char* const r32[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    static const char* const r16[] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};
    static const char* const r8[] = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"};
    static const char* const r8h[] = {"ah", "ch", "dh", "bh"};
    for (int i = 0; i < 8; ++i) {
        if (s == r64[i]) return Reg{i, 8};
        if (s == r32[i]) return Reg{i, 4};
        if (s == r16[i]) return Reg{i, 2};
        if (s == r8[i]) return Reg{i, 1, false, i >= 4};
    }
    for (int i = 0; i < 4; ++i)
        if (s == r8h[i]) return Reg{4 + i, 1, true, false};
    auto number = [](std::string_view d) -> int {
        if (d.empty() || d.size() > 2) return -1;
        int n = 0;
        for (char c : d) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return -1;
            n = n * 10 + (c - '0');
        }
        return n;
    };
    if (s.rfind("xmm", 0) == 0) {
        int n = number(s.substr(3));
        if (n >= 0 && n < 16) return Reg{n, 16};
        return std::nullopt;
    }
    if (s.size() >= 2 && s[0] == 'r') {
        size_t k = 1;
        while (k < s.size() && std::isdigit(static_cast<unsigned char>(s[k]))) ++k;
        int n = number(s.substr(1, k - 1));
        if (n < 8 || n > 15) return std::nullopt;
        std::string_view suf = s.substr(k);
        if (suf.empty()) return Reg{n, 8};
        if (suf == "d") return Reg{n, 4};
        if (suf == "w") return Reg{n, 2};
        if (suf == "b" || suf == "l") return Reg{n, 1};
    }
    return std::nullopt;
}

// Nombre non signé, en hexadécimal par défaut comme dans les scripts : 1F, 0x1F, 1Fh ; #31 en décimal.
// Il doit commencer par un chiffre (ou #) : « ff » est un symbole, « 0ff » un nombre.
std::optional<uint64_t> parseNumber(std::string_view s)
{
    int base = 16;
    if (!s.empty() && s[0] == '#') {
        s.remove_prefix(1);
        base = 10;
    } else if (s.empty() || s[0] < '0' || s[0] > '9') {
        return std::nullopt;
    } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s.remove_prefix(2);
    } else if (s.size() > 1 && (s.back() == 'h' || s.back() == 'H')) {
        s.remove_suffix(1);
    }
    if (s.empty()) return std::nullopt;
    uint64_t v = 0;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (base == 16 && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return std::nullopt;
        if (v > (~0ull - static_cast<uint64_t>(d)) / static_cast<uint64_t>(base)) return std::nullopt;
        v = v * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
    }
    return v;
}

std::optional<int64_t> parseSigned(std::string_view s)
{
    bool neg = false;
    if (!s.empty() && (s[0] == '-' || s[0] == '+')) {
        neg = s[0] == '-';
        s.remove_prefix(1);
        while (!s.empty() && s[0] == ' ') s.remove_prefix(1);
    }
    auto v = parseNumber(s);
    if (!v) return std::nullopt;
    return neg ? -static_cast<int64_t>(*v) : static_cast<int64_t>(*v);
}

// Termes signés d'une expression « a + b - c », sans couper dans les guillemets ni les crochets.
std::vector<std::pair<bool, std::string>> splitTerms(std::string_view in)
{
    std::vector<std::pair<bool, std::string>> out;
    bool neg = false, quoted = false;
    int depth = 0;
    std::string cur;
    auto flush = [&] {
        out.emplace_back(neg, trim(cur));
        cur.clear();
    };
    for (size_t i = 0; i < in.size(); ++i) {
        char c = in[i];
        if (c == '"') quoted = !quoted;
        else if (!quoted && c == '[') ++depth;
        else if (!quoted && c == ']') --depth;
        if (!quoted && depth == 0 && (c == '+' || c == '-')) {
            if (!trim(cur).empty()) flush();
            else if (!out.empty() || c == '+' || neg) fail(T("adressage mémoire invalide"));
            neg = c == '-';
            continue;
        }
        cur += c;
    }
    if (trim(cur).empty()) fail(T("adressage mémoire invalide"));
    flush();
    return out;
}

void parseMemory(std::string_view in, Operand& o, bool is64)
{
    const int addrSize = is64 ? 8 : 4;
    auto addReg = [&](const Reg& r, int scale) {
        if (r.size != addrSize || r.high8 || r.rex8) fail(T("adressage mémoire invalide"));
        if (scale == 1 && o.base < 0) o.base = r.num;
        else if (o.index < 0) {
            o.index = r.num;
            o.scale = scale;
        } else fail(T("adressage mémoire invalide"));
    };
    std::string symbols; // termes non numériques, résolus ensemble : newmem+10, "jeu-x"+1234
    for (auto& [neg, term] : splitTerms(in)) {
        const std::string low = toLower(term);
        if (auto star = low.find('*'); star != std::string::npos) {
            std::string a = trim(std::string_view(low).substr(0, star)), b = trim(std::string_view(low).substr(star + 1));
            auto r = parseReg(a);
            auto n = parseNumber(b);
            if (!r) {
                r = parseReg(b);
                n = parseNumber(a);
            }
            if (!r || !n || neg || !(*n == 1 || *n == 2 || *n == 4 || *n == 8)) fail(T("adressage mémoire invalide"));
            addReg(*r, static_cast<int>(*n));
        } else if (low == "rip") {
            if (!is64 || neg || o.rip || o.base >= 0) fail(T("adressage mémoire invalide"));
            o.rip = true;
        } else if (auto r = parseReg(low)) {
            if (neg) fail(T("adressage mémoire invalide"));
            addReg(*r, 1);
        } else if (auto n = parseNumber(low)) {
            o.disp += neg ? -static_cast<int64_t>(*n) : static_cast<int64_t>(*n);
        } else {
            symbols += (neg ? "-" : symbols.empty() ? "" : "+") + term;
        }
    }
    if (!symbols.empty()) {
        if (o.rip) fail(T("adressage mémoire invalide"));
        o.disp += resolveSymbol(symbols);
        o.symbolic = true;
        o.absolute = o.base < 0 && o.index < 0;
    }
    if (o.rip && (o.base >= 0 || o.index >= 0)) fail(T("adressage mémoire invalide"));
    // rsp/esp ne peut pas servir d'index : [rax + rsp] devient [rsp + rax].
    if (o.index == 4 && o.scale == 1 && o.base >= 0 && o.base != 4) std::swap(o.base, o.index);
    if (o.index == 4) fail(T("adressage mémoire invalide"));
}

Operand parseOperand(std::string_view text, bool is64)
{
    std::string orig = trim(text);
    std::string s = toLower(orig);
    Operand o;
    static const struct {
        const char* word;
        int size;
    } sizes[] = {{"byte", 1}, {"word", 2}, {"dword", 4}, {"qword", 8}, {"xmmword", 16}};
    int explicitSize = 0;
    // s et orig ont la même longueur (minuscules ASCII) : on les coupe ensemble.
    auto cut = [&](size_t n) {
        while (n < s.size() && s[n] == ' ') ++n;
        s.erase(0, n);
        orig.erase(0, n);
    };
    for (auto& sz : sizes) {
        size_t n = std::strlen(sz.word);
        if (s.rfind(sz.word, 0) == 0 && s.size() > n && s[n] == ' ') {
            explicitSize = sz.size;
            cut(n);
            if (s.rfind("ptr", 0) == 0 && (s.size() == 3 || s[3] == ' ' || s[3] == '[')) cut(3);
            break;
        }
    }
    static const struct {
        const char* name;
        uint8_t prefix;
    } segs[] = {{"es:", 0x26}, {"cs:", 0x2E}, {"ss:", 0x36}, {"ds:", 0x3E}, {"fs:", 0x64}, {"gs:", 0x65}};
    for (auto& sg : segs)
        if (s.rfind(sg.name, 0) == 0) {
            o.segment = sg.prefix;
            cut(3);
            break;
        }
    if (!s.empty() && s.front() == '[') {
        if (s.back() != ']') fail(T("opérande invalide : ") + orig);
        o.kind = Kind::Mem;
        o.size = explicitSize;
        parseMemory(std::string_view(orig).substr(1, orig.size() - 2), o, is64);
        return o;
    }
    if (explicitSize || o.segment) fail(T("opérande invalide : ") + orig);
    if (auto r = parseReg(s)) {
        o.kind = Kind::Reg;
        o.reg = *r;
        return o;
    }
    o.kind = Kind::Imm;
    if (auto v = parseSigned(s)) {
        o.imm = *v;
        return o;
    }
    o.imm = resolveSymbol(orig); // symbole ou expression : newmem, "jeu"+1234, return
    o.symbolic = true;
    return o;
}

// ------------------------------------------------------------------ encodage

bool fits8(int64_t v) { return v >= -128 && v <= 127; }
bool fits32(int64_t v) { return v >= INT32_MIN && v <= INT32_MAX; }

// Vérifie que v tient sur 'size' octets (signé ou non) et le ramène en valeur signée.
int64_t normImm(int64_t v, int size)
{
    if (size >= 8) return v;
    const int bits = size * 8;
    const int64_t min = -(int64_t(1) << (bits - 1));
    const uint64_t maxu = (uint64_t(1) << bits) - 1;
    if (v < min || (v > 0 && static_cast<uint64_t>(v) > maxu)) fail(T("valeur immédiate trop grande"));
    uint64_t m = static_cast<uint64_t>(v) & maxu;
    if (m & (uint64_t(1) << (bits - 1))) m |= ~maxu;
    return static_cast<int64_t>(m);
}

void putLE(std::vector<uint8_t>& out, int64_t v, int n)
{
    for (int i = 0; i < n; ++i) out.push_back(static_cast<uint8_t>(static_cast<uint64_t>(v) >> (8 * i)));
}

struct Enc {
    bool is64 = true;
    uint8_t segment = 0, mandatory = 0;
    bool opsize16 = false;
    bool w = false, r = false, x = false, b = false, forceRex = false, noRex = false;
    std::vector<uint8_t> op;
    bool modrm = false;
    uint8_t mod = 0, reg = 0, rm = 0;
    bool sib = false;
    uint8_t ss = 0, idx = 0, bas = 0;
    int dispSize = 0;
    int64_t disp = 0;
    std::vector<uint8_t> imm;
    uint64_t address = 0;    // adresse de l'instruction
    bool ripAbs = false;     // disp = ripTarget - fin de l'instruction (calculé à la fin)
    uint64_t ripTarget = 0;

    void flags(const Reg& g)
    {
        if (g.rex8) forceRex = true;
        if (g.high8) noRex = true;
    }
    void setReg(const Reg& g)
    {
        modrm = true;
        reg = static_cast<uint8_t>(g.num & 7);
        r = g.num >= 8;
        flags(g);
    }
    void setExt(int ext)
    {
        modrm = true;
        reg = static_cast<uint8_t>(ext);
    }
    void setRM(const Operand& o)
    {
        modrm = true;
        if (o.kind == Kind::Reg) {
            mod = 3;
            rm = static_cast<uint8_t>(o.reg.num & 7);
            b = o.reg.num >= 8;
            flags(o.reg);
            return;
        }
        if (o.kind != Kind::Mem) fail(T("opérande invalide : ") + std::to_string(o.imm));
        segment = o.segment;
        disp = o.disp;
        if (o.absolute && is64) { // [symbole] : relatif à rip
            mod = 0;
            rm = 5;
            dispSize = 4;
            ripAbs = true;
            ripTarget = static_cast<uint64_t>(o.disp);
            return;
        }
        auto scaleBits = [](int s) -> uint8_t { return s == 8 ? 3 : s == 4 ? 2 : s == 2 ? 1 : 0; };
        if (o.rip) {
            mod = 0;
            rm = 5;
            dispSize = 4;
            if (!fits32(disp)) fail(T("déplacement trop grand"));
            return;
        }
        if (o.base < 0) {
            // [disp32] ou [index*scale + disp32] : SIB sans base.
            mod = 0;
            dispSize = 4;
            if (is64 ? !fits32(disp) : (disp < INT32_MIN || disp > int64_t(UINT32_MAX))) fail(T("déplacement trop grand"));
            if (o.index < 0 && !is64) {
                rm = 5;
                return;
            }
            rm = 4;
            sib = true;
            bas = 5;
            ss = o.index < 0 ? 0 : scaleBits(o.scale);
            idx = static_cast<uint8_t>(o.index < 0 ? 4 : (o.index & 7));
            x = o.index >= 8;
            return;
        }
        b = o.base >= 8;
        if (disp == 0 && (o.base & 7) != 5 && !o.symbolic) {
            mod = 0;
            dispSize = 0;
        } else if (fits8(disp) && !o.symbolic) {
            mod = 1;
            dispSize = 1;
        } else {
            if (!fits32(disp)) fail(T("déplacement trop grand"));
            mod = 2;
            dispSize = 4;
        }
        if (o.index >= 0 || (o.base & 7) == 4) {
            rm = 4;
            sib = true;
            ss = o.index >= 0 ? scaleBits(o.scale) : 0;
            idx = static_cast<uint8_t>(o.index >= 0 ? (o.index & 7) : 4);
            x = o.index >= 8;
            bas = static_cast<uint8_t>(o.base & 7);
        } else rm = static_cast<uint8_t>(o.base & 7);
    }
    // Taille d'opérande générale : 66 pour 16 bits, REX.W pour 64 bits.
    void size(int s)
    {
        if (s == 2) opsize16 = true;
        else if (s == 8) w = true;
        else if (s == 16) fail(T("registre xmm inattendu"));
    }
    std::vector<uint8_t> bytes() const
    {
        std::vector<uint8_t> out;
        if (segment) out.push_back(segment);
        if (opsize16) out.push_back(0x66);
        if (mandatory) out.push_back(mandatory);
        if (w || r || x || b || forceRex) {
            if (!is64) fail(T("registre ou opérande 64 bits indisponible en mode 32 bits"));
            if (noRex) fail(T("ah, bh, ch et dh sont incompatibles avec cet opérande"));
            out.push_back(static_cast<uint8_t>(0x40 | (w << 3) | (r << 2) | (x << 1) | int(b)));
        }
        out.insert(out.end(), op.begin(), op.end());
        size_t dispAt = 0;
        if (modrm) {
            out.push_back(static_cast<uint8_t>((mod << 6) | (reg << 3) | rm));
            if (sib) out.push_back(static_cast<uint8_t>((ss << 6) | (idx << 3) | bas));
            dispAt = out.size();
            putLE(out, disp, dispSize);
        }
        out.insert(out.end(), imm.begin(), imm.end());
        if (ripAbs) {
            const int64_t d = static_cast<int64_t>(ripTarget - (address + out.size()));
            if (!fits32(d)) fail(T("cible trop éloignée pour un adressage relatif à rip"));
            for (int i = 0; i < 4; ++i) out[dispAt + static_cast<size_t>(i)] = static_cast<uint8_t>(static_cast<uint64_t>(d) >> (8 * i));
        }
        return out;
    }
};

int sizeOf(const Operand& o)
{
    if (o.kind == Kind::Reg) {
        if (o.reg.xmm()) fail(T("registre xmm inattendu"));
        return o.reg.size;
    }
    return o.kind == Kind::Mem ? o.size : 0;
}

int resolveSize(const Operand& a, const Operand* b = nullptr)
{
    int s = sizeOf(a), t = b ? sizeOf(*b) : 0;
    if (s && t && s != t) fail(T("tailles d'opérandes différentes"));
    int r = s ? s : t;
    if (!r) fail(T("taille inconnue : précisez byte, word, dword ou qword ptr"));
    return r;
}

const struct {
    const char* name;
    uint8_t cc;
} kConditions[] = {{"o", 0},   {"no", 1},  {"b", 2},   {"c", 2},  {"nae", 2}, {"ae", 3},  {"nb", 3},  {"nc", 3},
                   {"e", 4},   {"z", 4},   {"ne", 5},  {"nz", 5}, {"be", 6},  {"na", 6},  {"a", 7},   {"nbe", 7},
                   {"s", 8},   {"ns", 9},  {"p", 10},  {"pe", 10}, {"np", 11}, {"po", 11}, {"l", 12},  {"nge", 12},
                   {"ge", 13}, {"nl", 13}, {"le", 14}, {"ng", 14}, {"g", 15},  {"nle", 15}};

int condition(std::string_view mnemonic, std::string_view prefix)
{
    if (mnemonic.rfind(prefix, 0) != 0) return -1;
    std::string_view suf = mnemonic.substr(prefix.size());
    for (auto& c : kConditions)
        if (suf == c.name) return c.cc;
    return -1;
}

const char* const kAlu[] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
const char* const kShift[] = {"rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"};
const struct {
    const char* name;
    int ext;
} kUnary[] = {{"not", 2}, {"neg", 3}, {"mul", 4}, {"div", 6}, {"idiv", 7}};

// Instructions SSE de la forme « op xmm, xmm/mem ».
const struct {
    const char* name;
    uint8_t prefix, opcode;
} kSse[] = {{"addss", 0xF3, 0x58},    {"addsd", 0xF2, 0x58},    {"addps", 0, 0x58},       {"addpd", 0x66, 0x58},
            {"subss", 0xF3, 0x5C},    {"subsd", 0xF2, 0x5C},    {"subps", 0, 0x5C},       {"subpd", 0x66, 0x5C},
            {"mulss", 0xF3, 0x59},    {"mulsd", 0xF2, 0x59},    {"mulps", 0, 0x59},       {"mulpd", 0x66, 0x59},
            {"divss", 0xF3, 0x5E},    {"divsd", 0xF2, 0x5E},    {"divps", 0, 0x5E},       {"divpd", 0x66, 0x5E},
            {"minss", 0xF3, 0x5D},    {"minsd", 0xF2, 0x5D},    {"maxss", 0xF3, 0x5F},    {"maxsd", 0xF2, 0x5F},
            {"sqrtss", 0xF3, 0x51},   {"sqrtsd", 0xF2, 0x51},   {"xorps", 0, 0x57},       {"xorpd", 0x66, 0x57},
            {"andps", 0, 0x54},       {"andpd", 0x66, 0x54},    {"orps", 0, 0x56},        {"orpd", 0x66, 0x56},
            {"ucomiss", 0, 0x2E},     {"ucomisd", 0x66, 0x2E},  {"comiss", 0, 0x2F},      {"comisd", 0x66, 0x2F},
            {"cvtss2sd", 0xF3, 0x5A}, {"cvtsd2ss", 0xF2, 0x5A}, {"cvtps2pd", 0, 0x5A},    {"cvtpd2ps", 0x66, 0x5A}};

// Déplacements SSE : chargement (xmm, xmm/mem) et rangement (mem, xmm).
const struct {
    const char* name;
    uint8_t prefix, load, store;
} kSseMov[] = {{"movss", 0xF3, 0x10, 0x11}, {"movsd", 0xF2, 0x10, 0x11},  {"movups", 0, 0x10, 0x11},
               {"movupd", 0x66, 0x10, 0x11}, {"movaps", 0, 0x28, 0x29},    {"movapd", 0x66, 0x28, 0x29},
               {"movdqu", 0xF3, 0x6F, 0x7F}, {"movdqa", 0x66, 0x6F, 0x7F}};

const Reg& xmmOf(const Operand& o)
{
    if (o.kind != Kind::Reg || !o.reg.xmm()) fail(T("registre xmm attendu"));
    return o.reg;
}

void needXmmOrMem(const Operand& o)
{
    if (o.kind == Kind::Mem) return;
    xmmOf(o);
}

std::vector<uint8_t> assembleOne(const std::string& mnemonic, const std::vector<Operand>& ops, uint64_t address,
                                 bool is64)
{
    const size_t n = ops.size();
    auto argc = [&](size_t want) {
        if (n != want) fail(T("nombre d'opérandes incorrect pour ") + mnemonic);
    };
    auto unsupported = [&]() -> std::vector<uint8_t> {
        fail(T("combinaison d'opérandes non prise en charge pour ") + mnemonic);
    };
    Enc e;
    e.is64 = is64;
    e.address = address;
    const int stackSize = is64 ? 8 : 4;

    // ---------------------------------------------------------- sans opérande
    static const struct {
        const char* name;
        std::vector<uint8_t> bytes;
        bool only64;
    } simple[] = {{"nop", {0x90}, false},  {"ret", {0xC3}, false},   {"int3", {0xCC}, false},
                  {"leave", {0xC9}, false}, {"cdq", {0x99}, false},   {"cwde", {0x98}, false},
                  {"cqo", {0x48, 0x99}, true}, {"cdqe", {0x48, 0x98}, true}, {"hlt", {0xF4}, false},
                  {"ud2", {0x0F, 0x0B}, false}, {"pushfq", {0x9C}, true}, {"popfq", {0x9D}, true},
                  {"pushfd", {0x9C}, false}, {"popfd", {0x9D}, false}, {"clc", {0xF8}, false},
                  {"stc", {0xF9}, false}};
    if (n == 0)
        for (auto& s : simple)
            if (mnemonic == s.name) {
                if (s.only64 && !is64) fail(T("registre ou opérande 64 bits indisponible en mode 32 bits"));
                return s.bytes;
            }

    // ---------------------------------------------------------- sauts et appels
    const bool isJmp = mnemonic == "jmp", isCall = mnemonic == "call";
    const int jcc = condition(mnemonic, "j");
    if (isJmp || isCall || jcc >= 0) {
        argc(1);
        const Operand& t = ops[0];
        if (t.kind == Kind::Imm) {
            const uint64_t target = static_cast<uint64_t>(t.imm);
            auto rel = [&](int len) -> int64_t {
                int64_t d = static_cast<int64_t>(target - (address + static_cast<uint64_t>(len)));
                if (!is64) d = static_cast<int32_t>(static_cast<uint32_t>(d));
                return d;
            };
            std::vector<uint8_t> out;
            if (!isCall && !t.symbolic && fits8(rel(2))) {
                out = {static_cast<uint8_t>(isJmp ? 0xEB : 0x70 + jcc)};
                putLE(out, rel(2), 1);
                return out;
            }
            const int len = isJmp || isCall ? 5 : 6;
            if (!fits32(rel(len))) fail(T("cible du saut trop éloignée"));
            if (isJmp) out = {0xE9};
            else if (isCall) out = {0xE8};
            else out = {0x0F, static_cast<uint8_t>(0x80 + jcc)};
            putLE(out, rel(len), 4);
            return out;
        }
        if (jcc >= 0) return unsupported();
        // jmp/call registre ou mémoire : taille de pile par défaut, sans REX.W.
        if (t.kind == Kind::Reg && t.reg.size != stackSize) fail(T("tailles d'opérandes différentes"));
        if (t.kind == Kind::Mem && t.size && t.size != stackSize) fail(T("tailles d'opérandes différentes"));
        e.op = {0xFF};
        e.setExt(isJmp ? 4 : 2);
        e.setRM(t);
        return e.bytes();
    }

    if (mnemonic == "ret") {
        argc(1);
        if (ops[0].kind != Kind::Imm) return unsupported();
        std::vector<uint8_t> out = {0xC2};
        putLE(out, normImm(ops[0].imm, 2), 2);
        return out;
    }

    // ---------------------------------------------------------- arithmétique et logique
    for (int k = 0; k < 8; ++k) {
        if (mnemonic != kAlu[k]) continue;
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        if (d.kind == Kind::Imm) return unsupported();
        if (s.kind == Kind::Imm) {
            const int sz = resolveSize(d);
            int64_t v = normImm(s.imm, sz);
            if (sz == 8 && !fits32(v)) fail(T("valeur immédiate trop grande"));
            e.size(sz);
            if (sz == 1) {
                if (d.isReg(0, 1)) e.op = {static_cast<uint8_t>(0x04 + 8 * k)};
                else {
                    e.op = {0x80};
                    e.setExt(k);
                    e.setRM(d);
                }
                putLE(e.imm, v, 1);
            } else if (fits8(v) && !s.symbolic) {
                e.op = {0x83};
                e.setExt(k);
                e.setRM(d);
                putLE(e.imm, v, 1);
            } else {
                if (d.isReg(0, sz)) e.op = {static_cast<uint8_t>(0x05 + 8 * k)};
                else {
                    e.op = {0x81};
                    e.setExt(k);
                    e.setRM(d);
                }
                putLE(e.imm, v, sz == 2 ? 2 : 4);
            }
            return e.bytes();
        }
        if (d.kind == Kind::Mem && s.kind == Kind::Mem) return unsupported();
        const int sz = resolveSize(d, &s);
        e.size(sz);
        const uint8_t base = static_cast<uint8_t>(8 * k);
        if (s.kind == Kind::Reg) { // r/m, reg
            e.op = {static_cast<uint8_t>(base + (sz == 1 ? 0 : 1))};
            e.setReg(s.reg);
            e.setRM(d);
        } else { // reg, mem
            e.op = {static_cast<uint8_t>(base + (sz == 1 ? 2 : 3))};
            e.setReg(d.reg);
            e.setRM(s);
        }
        return e.bytes();
    }

    if (mnemonic == "mov" || mnemonic == "movabs") {
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        if (d.kind == Kind::Imm || (d.kind == Kind::Mem && s.kind == Kind::Mem)) return unsupported();
        if (s.kind == Kind::Imm) {
            const int sz = resolveSize(d);
            int64_t v = normImm(s.imm, sz);
            if (d.kind == Kind::Reg) {
                if (sz == 8 && (mnemonic == "movabs" || s.symbolic || !fits32(v))) {
                    e.w = true;
                    e.b = d.reg.num >= 8;
                    e.op = {static_cast<uint8_t>(0xB8 + (d.reg.num & 7))};
                    putLE(e.imm, v, 8);
                    return e.bytes();
                }
                if (sz != 8) {
                    e.size(sz);
                    e.flags(d.reg);
                    e.b = d.reg.num >= 8;
                    e.op = {static_cast<uint8_t>((sz == 1 ? 0xB0 : 0xB8) + (d.reg.num & 7))};
                    putLE(e.imm, v, sz);
                    return e.bytes();
                }
            }
            if (sz == 8 && !fits32(v)) fail(T("valeur immédiate trop grande"));
            e.size(sz);
            e.op = {static_cast<uint8_t>(sz == 1 ? 0xC6 : 0xC7)};
            e.setExt(0);
            e.setRM(d);
            putLE(e.imm, v, sz == 1 ? 1 : sz == 2 ? 2 : 4);
            return e.bytes();
        }
        const int sz = resolveSize(d, &s);
        e.size(sz);
        if (s.kind == Kind::Reg) {
            e.op = {static_cast<uint8_t>(sz == 1 ? 0x88 : 0x89)};
            e.setReg(s.reg);
            e.setRM(d);
        } else {
            e.op = {static_cast<uint8_t>(sz == 1 ? 0x8A : 0x8B)};
            e.setReg(d.reg);
            e.setRM(s);
        }
        return e.bytes();
    }

    if (mnemonic == "test" || mnemonic == "xchg") {
        argc(2);
        const bool test = mnemonic == "test";
        Operand d = ops[0], s = ops[1];
        if (d.kind == Kind::Imm || (d.kind == Kind::Mem && s.kind == Kind::Mem)) return unsupported();
        if (test && s.kind == Kind::Imm) {
            const int sz = resolveSize(d);
            int64_t v = normImm(s.imm, sz);
            if (sz == 8 && !fits32(v)) fail(T("valeur immédiate trop grande"));
            e.size(sz);
            if (d.isReg(0, sz)) e.op = {static_cast<uint8_t>(sz == 1 ? 0xA8 : 0xA9)};
            else {
                e.op = {static_cast<uint8_t>(sz == 1 ? 0xF6 : 0xF7)};
                e.setExt(0);
                e.setRM(d);
            }
            putLE(e.imm, v, sz == 1 ? 1 : sz == 2 ? 2 : 4);
            return e.bytes();
        }
        if (s.kind == Kind::Imm) return unsupported();
        if (s.kind == Kind::Mem) std::swap(d, s); // opération commutative : r/m, reg
        const int sz = resolveSize(d, &s);
        e.size(sz);
        e.op = {static_cast<uint8_t>((test ? 0x84 : 0x86) + (sz == 1 ? 0 : 1))};
        e.setReg(s.reg);
        e.setRM(d);
        return e.bytes();
    }

    if (mnemonic == "inc" || mnemonic == "dec") {
        argc(1);
        const Operand& d = ops[0];
        if (d.kind == Kind::Imm) return unsupported();
        const int sz = resolveSize(d);
        e.size(sz);
        if (!is64 && d.kind == Kind::Reg && sz != 1) { // forme courte 40+r / 48+r du mode 32 bits
            e.op = {static_cast<uint8_t>((mnemonic == "inc" ? 0x40 : 0x48) + d.reg.num)};
            return e.bytes();
        }
        e.op = {static_cast<uint8_t>(sz == 1 ? 0xFE : 0xFF)};
        e.setExt(mnemonic == "inc" ? 0 : 1);
        e.setRM(d);
        return e.bytes();
    }

    for (auto& u : kUnary) {
        if (mnemonic != u.name) continue;
        argc(1);
        if (ops[0].kind == Kind::Imm) return unsupported();
        const int sz = resolveSize(ops[0]);
        e.size(sz);
        e.op = {static_cast<uint8_t>(sz == 1 ? 0xF6 : 0xF7)};
        e.setExt(u.ext);
        e.setRM(ops[0]);
        return e.bytes();
    }

    if (mnemonic == "imul") {
        if (n == 1) {
            if (ops[0].kind == Kind::Imm) return unsupported();
            const int sz = resolveSize(ops[0]);
            e.size(sz);
            e.op = {static_cast<uint8_t>(sz == 1 ? 0xF6 : 0xF7)};
            e.setExt(5);
            e.setRM(ops[0]);
            return e.bytes();
        }
        if (n < 2 || n > 3) argc(2);
        const Operand& d = ops[0];
        Operand s = ops[1];
        const Operand* imm = n == 3 ? &ops[2] : nullptr;
        if (n == 2 && s.kind == Kind::Imm) { // imul reg, imm = imul reg, reg, imm
            imm = &ops[1];
            s = d;
        }
        if (d.kind != Kind::Reg || s.kind == Kind::Imm || (imm && imm->kind != Kind::Imm)) return unsupported();
        const int sz = resolveSize(d, &s);
        if (sz == 1) return unsupported();
        e.size(sz);
        e.setReg(d.reg);
        e.setRM(s);
        if (!imm) {
            e.op = {0x0F, 0xAF};
            return e.bytes();
        }
        int64_t v = normImm(imm->imm, sz);
        if (fits8(v) && !imm->symbolic) {
            e.op = {0x6B};
            putLE(e.imm, v, 1);
        } else {
            if (!fits32(v)) fail(T("valeur immédiate trop grande"));
            e.op = {0x69};
            putLE(e.imm, v, sz == 2 ? 2 : 4);
        }
        return e.bytes();
    }

    for (int k = 0; k < 8; ++k) {
        if (mnemonic != kShift[k]) continue;
        const int ext = k == 6 ? 4 : k; // sal = shl
        if (n == 1) {                  // décalage d'un bit
            if (ops[0].kind == Kind::Imm) return unsupported();
            const int sz = resolveSize(ops[0]);
            e.size(sz);
            e.op = {static_cast<uint8_t>(sz == 1 ? 0xD0 : 0xD1)};
            e.setExt(ext);
            e.setRM(ops[0]);
            return e.bytes();
        }
        argc(2);
        const Operand &d = ops[0], &c = ops[1];
        if (d.kind == Kind::Imm) return unsupported();
        const int sz = resolveSize(d);
        e.size(sz);
        e.setExt(ext);
        e.setRM(d);
        if (c.isReg(1, 1)) e.op = {static_cast<uint8_t>(sz == 1 ? 0xD2 : 0xD3)};
        else if (c.kind == Kind::Imm && c.imm == 1) e.op = {static_cast<uint8_t>(sz == 1 ? 0xD0 : 0xD1)};
        else if (c.kind == Kind::Imm) {
            e.op = {static_cast<uint8_t>(sz == 1 ? 0xC0 : 0xC1)};
            putLE(e.imm, normImm(c.imm, 1), 1);
        } else return unsupported();
        return e.bytes();
    }

    if (mnemonic == "lea") {
        argc(2);
        if (ops[0].kind != Kind::Reg || ops[1].kind != Kind::Mem) return unsupported();
        const int sz = resolveSize(ops[0]);
        if (sz == 1) return unsupported();
        e.size(sz);
        e.op = {0x8D};
        e.setReg(ops[0].reg);
        e.setRM(ops[1]);
        return e.bytes();
    }

    if (mnemonic == "movzx" || mnemonic == "movsx") {
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        if (d.kind != Kind::Reg || s.kind == Kind::Imm) return unsupported();
        const int dsz = resolveSize(d), ssz = resolveSize(s);
        if (ssz >= dsz || ssz > 2) return unsupported();
        e.size(dsz);
        e.op = {0x0F, static_cast<uint8_t>((mnemonic == "movzx" ? 0xB6 : 0xBE) + (ssz == 2 ? 1 : 0))};
        e.setReg(d.reg);
        e.setRM(s);
        return e.bytes();
    }

    if (mnemonic == "movsxd") {
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        if (d.kind != Kind::Reg || s.kind == Kind::Imm || resolveSize(d) != 8) return unsupported();
        if (s.kind == Kind::Reg && s.reg.size != 4) return unsupported();
        if (s.kind == Kind::Mem && s.size && s.size != 4) return unsupported();
        e.w = true;
        e.op = {0x63};
        e.setReg(d.reg);
        e.setRM(s);
        return e.bytes();
    }

    if (int cc = condition(mnemonic, "set"); cc >= 0) {
        argc(1);
        const Operand& d = ops[0];
        if (d.kind == Kind::Imm || (d.kind == Kind::Reg && d.reg.size != 1) || (d.kind == Kind::Mem && d.size > 1))
            return unsupported();
        e.op = {0x0F, static_cast<uint8_t>(0x90 + cc)};
        e.setExt(0);
        e.setRM(d);
        return e.bytes();
    }

    if (int cc = condition(mnemonic, "cmov"); cc >= 0) {
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        if (d.kind != Kind::Reg || s.kind == Kind::Imm) return unsupported();
        const int sz = resolveSize(d, &s);
        if (sz == 1) return unsupported();
        e.size(sz);
        e.op = {0x0F, static_cast<uint8_t>(0x40 + cc)};
        e.setReg(d.reg);
        e.setRM(s);
        return e.bytes();
    }

    if (mnemonic == "push" || mnemonic == "pop") {
        argc(1);
        const bool push = mnemonic == "push";
        const Operand& o = ops[0];
        if (o.kind == Kind::Imm) {
            if (!push) return unsupported();
            int64_t v = normImm(o.imm, 4);
            if (fits8(v) && !o.symbolic) {
                e.op = {0x6A};
                putLE(e.imm, v, 1);
            } else {
                e.op = {0x68};
                putLE(e.imm, v, 4);
            }
            return e.bytes();
        }
        const int sz = o.kind == Kind::Reg ? o.reg.size : (o.size ? o.size : stackSize);
        if (o.kind == Kind::Reg && o.reg.xmm()) fail(T("registre xmm inattendu"));
        if (sz != stackSize && sz != 2) fail(T("tailles d'opérandes différentes"));
        e.opsize16 = sz == 2;
        if (o.kind == Kind::Reg) {
            e.b = o.reg.num >= 8;
            e.op = {static_cast<uint8_t>((push ? 0x50 : 0x58) + (o.reg.num & 7))};
            return e.bytes();
        }
        e.op = {static_cast<uint8_t>(push ? 0xFF : 0x8F)};
        e.setExt(push ? 6 : 0);
        e.setRM(o);
        return e.bytes();
    }

    if (mnemonic == "nop") { // NOP longs : nop dword ptr [rax + rax]
        argc(1);
        if (ops[0].kind == Kind::Imm) return unsupported();
        const int sz = ops[0].kind == Kind::Reg ? ops[0].reg.size : (ops[0].size ? ops[0].size : 4);
        if (sz != 2 && sz != 4) return unsupported();
        e.size(sz);
        e.op = {0x0F, 0x1F};
        e.setExt(0);
        e.setRM(ops[0]);
        return e.bytes();
    }

    // ---------------------------------------------------------- SSE
    for (auto& m : kSseMov) {
        if (mnemonic != m.name) continue;
        argc(2);
        e.mandatory = m.prefix;
        if (ops[0].kind == Kind::Mem) {
            e.op = {0x0F, m.store};
            e.setReg(xmmOf(ops[1]));
            e.setRM(ops[0]);
        } else {
            e.op = {0x0F, m.load};
            e.setReg(xmmOf(ops[0]));
            needXmmOrMem(ops[1]);
            e.setRM(ops[1]);
        }
        return e.bytes();
    }
    for (auto& m : kSse) {
        if (mnemonic != m.name) continue;
        argc(2);
        e.mandatory = m.prefix;
        e.op = {0x0F, m.opcode};
        e.setReg(xmmOf(ops[0]));
        needXmmOrMem(ops[1]);
        e.setRM(ops[1]);
        return e.bytes();
    }
    if (mnemonic == "cvtsi2ss" || mnemonic == "cvtsi2sd") {
        argc(2);
        const Operand& s = ops[1];
        if (s.kind == Kind::Imm) return unsupported();
        const int sz = s.kind == Kind::Reg ? sizeOf(s) : (s.size ? s.size : 4);
        if (sz != 4 && sz != 8) return unsupported();
        e.mandatory = mnemonic == "cvtsi2ss" ? 0xF3 : 0xF2;
        e.w = sz == 8;
        e.op = {0x0F, 0x2A};
        e.setReg(xmmOf(ops[0]));
        e.setRM(s);
        return e.bytes();
    }
    static const struct {
        const char* name;
        uint8_t prefix, opcode;
    } toInt[] = {{"cvttss2si", 0xF3, 0x2C}, {"cvttsd2si", 0xF2, 0x2C}, {"cvtss2si", 0xF3, 0x2D}, {"cvtsd2si", 0xF2, 0x2D}};
    for (auto& m : toInt) {
        if (mnemonic != m.name) continue;
        argc(2);
        const Operand& d = ops[0];
        if (d.kind != Kind::Reg || d.reg.xmm() || (d.reg.size != 4 && d.reg.size != 8)) return unsupported();
        needXmmOrMem(ops[1]);
        e.mandatory = m.prefix;
        e.w = d.reg.size == 8;
        e.op = {0x0F, m.opcode};
        e.setReg(d.reg);
        e.setRM(ops[1]);
        return e.bytes();
    }
    if (mnemonic == "movd" || mnemonic == "movq") {
        argc(2);
        const Operand &d = ops[0], &s = ops[1];
        const bool q = mnemonic == "movq";
        const bool dX = d.kind == Kind::Reg && d.reg.xmm(), sX = s.kind == Kind::Reg && s.reg.xmm();
        if (q && dX && (sX || s.kind == Kind::Mem)) { // movq xmm, xmm/m64
            e.mandatory = 0xF3;
            e.op = {0x0F, 0x7E};
            e.setReg(d.reg);
            e.setRM(s);
            return e.bytes();
        }
        if (q && d.kind == Kind::Mem && sX) { // movq m64, xmm
            e.mandatory = 0x66;
            e.op = {0x0F, 0xD6};
            e.setReg(s.reg);
            e.setRM(d);
            return e.bytes();
        }
        // movd/movq entre xmm et registre général (ou mémoire pour movd).
        const Operand* gp = dX ? &s : &d;
        const Operand* x = dX ? &d : &s;
        if (!(dX || sX) || gp->kind == Kind::Imm || (gp->kind == Kind::Reg && gp->reg.xmm())) return unsupported();
        if (gp->kind == Kind::Reg && gp->reg.size != (q ? 8 : 4)) return unsupported();
        e.mandatory = 0x66;
        e.w = q;
        e.op = {0x0F, static_cast<uint8_t>(dX ? 0x6E : 0x7E)};
        e.setReg(x->reg);
        e.setRM(*gp);
        return e.bytes();
    }

    fail(T("mnémonique inconnue : ") + mnemonic);
}

std::vector<std::string> splitOperands(std::string_view s)
{
    std::vector<std::string> out;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i < s.size() && s[i] == '[') ++depth;
        else if (i < s.size() && s[i] == ']') --depth;
        if (i == s.size() || (s[i] == ',' && depth == 0)) {
            out.push_back(trim(s.substr(start, i - start)));
            start = i + 1;
        }
    }
    return out;
}

} // namespace

std::optional<std::vector<uint8_t>> assemble(std::string_view text, uint64_t address, bool is64, std::string* error,
                                             const AsmResolver& resolver)
{
    std::vector<std::string> lines;
    size_t start = 0;
    for (size_t i = 0; i <= text.size(); ++i)
        if (i == text.size() || text[i] == ';' || text[i] == '\n') {
            std::string l = trim(text.substr(start, i - start));
            if (!l.empty()) lines.push_back(l);
            start = i + 1;
        }
    if (lines.empty()) {
        if (error) *error = T("instruction vide");
        return std::nullopt;
    }
    struct ResolverScope { // le résolveur est visible des fonctions d'analyse pendant l'appel
        const AsmResolver* saved;
        explicit ResolverScope(const AsmResolver* r) : saved(tResolver) { tResolver = r; }
        ~ResolverScope() { tResolver = saved; }
    } scope(&resolver);
    std::vector<uint8_t> out;
    for (size_t k = 0; k < lines.size(); ++k) {
        try {
            const std::string& line = lines[k];
            size_t sp = line.find_first_of(" \t");
            std::string mnemonic = toLower(line.substr(0, sp));
            std::vector<Operand> ops;
            if (sp != std::string::npos) {
                std::string rest = trim(std::string_view(line).substr(sp));
                if (!rest.empty())
                    for (auto& o : splitOperands(rest)) {
                        if (o.empty()) fail(T("opérande invalide : ") + rest);
                        ops.push_back(parseOperand(o, is64));
                    }
            }
            auto bytes = assembleOne(mnemonic, ops, address + out.size(), is64);
            out.insert(out.end(), bytes.begin(), bytes.end());
        } catch (const AsmError& ex) {
            if (error) *error = lines.size() > 1 ? lines[k] + " : " + ex.what() : std::string(ex.what());
            return std::nullopt;
        }
    }
    return out;
}

std::optional<std::vector<uint8_t>> parseHexBytes(std::string_view text)
{
    std::vector<uint8_t> out;
    std::string tok;
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    auto flush = [&]() -> bool {
        std::string_view t = tok;
        if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t.remove_prefix(2);
        if (t.empty()) return tok.empty();
        if (t.size() % 2 && t.size() != 1) return false;
        for (char c : t)
            if (hexVal(c) < 0) return false;
        if (t.size() == 1) out.push_back(static_cast<uint8_t>(hexVal(t[0])));
        else
            for (size_t i = 0; i < t.size(); i += 2)
                out.push_back(static_cast<uint8_t>(hexVal(t[i]) * 16 + hexVal(t[i + 1])));
        tok.clear();
        return true;
    };
    for (char c : text) {
        if (c == ' ' || c == ',' || c == '\t' || c == '\n') {
            if (!flush()) return std::nullopt;
        } else tok += c;
    }
    if (!flush() || out.empty()) return std::nullopt;
    return out;
}

} // namespace cm
