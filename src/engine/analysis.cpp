#include "analysis.hpp"

#include "i18n.hpp"
#include "functionstarts.hpp"
#include "noreturn.hpp"
#include "symbols.hpp"
#include "types.hpp"

#include <algorithm>
#include <cctype>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <set>
#include <unordered_map>

namespace cm {

const char* refKindName(RefKind kind)
{
    switch (kind) {
    case RefKind::Call: return T("appel");
    case RefKind::Jump: return T("saut");
    case RefKind::Branch: return T("saut conditionnel");
    case RefKind::Read: return T("lecture");
    case RefKind::Write: return T("écriture");
    case RefKind::Address: return T("adresse");
    case RefKind::Case: return T("cas de switch");
    }
    return "";
}

std::string AnalyzedFunction::displayName() const
{
    if (named()) return shortName;
    char buf[32];
    std::snprintf(buf, sizeof buf, "sub_%llX", static_cast<unsigned long long>(start));
    return buf;
}

std::vector<std::pair<uint64_t, uint64_t>> ModuleAnalysis::functionRanges() const
{
    std::vector<std::pair<uint64_t, uint64_t>> out;
    out.reserve(functions.size());
    for (const AnalyzedFunction& f : functions)
        if (f.size) out.emplace_back(f.start, f.start + f.size);
    return out;
}

std::vector<FunctionSymbol> ModuleAnalysis::deducedFunctions() const
{
    std::vector<FunctionSymbol> out;
    for (const AnalyzedFunction& f : functions)
        if (f.deduced) out.push_back({f.start, f.size, f.name, f.shortName});
    return out;
}

std::pair<const CppClass*, const CppClass::Table*> ModuleAnalysis::classTableAt(uint64_t address) const
{
    for (const CppClass& c : classes)
        for (const CppClass::Table& t : c.tables)
            if (t.address == address) return {&c, &t};
    return {nullptr, nullptr};
}

const CppClass* ModuleAnalysis::classNamed(const std::string& name) const
{
    const auto it = std::lower_bound(classes.begin(), classes.end(), name, [](const CppClass& c, const std::string& n) { return c.name < n; });
    return it != classes.end() && it->name == name ? &*it : nullptr;
}

const CppClass* ModuleAnalysis::classOfMethod(uint64_t start) const
{
    const auto it = methods.find(start);
    if (it == methods.end()) return nullptr;
    const CppClass& c = classes[it->second];
    for (const auto& ctor : c.constructors)
        if (ctor.address == start) return &c;
    for (const CppClass::Table& t : c.tables)
        if (t.offset == 0 && std::find(t.methods.begin(), t.methods.end(), start) != t.methods.end()) return &c;
    return nullptr;
}

std::vector<FunctionSymbol> ModuleAnalysis::classVariables() const
{
    std::vector<FunctionSymbol> out;
    for (const CppClass& c : classes) {
        if (module.base <= c.typeInfo && c.typeInfo < module.end()) out.push_back({c.typeInfo, 0, "typeinfo for " + c.name, c.shortName() + "::typeinfo"});
        for (const CppClass::Table& t : c.tables) {
            char place[32] = "";
            if (t.offset) std::snprintf(place, sizeof place, "_at_0x%llX", static_cast<unsigned long long>(t.offset));
            out.push_back({t.address, 0, c.name + "::vtable" + place, c.shortName() + "::vtable" + place});
        }
    }
    return out;
}

const AnalyzedFunction* ModuleAnalysis::functionAt(uint64_t address) const
{
    auto it = std::upper_bound(functions.begin(), functions.end(), address,
                               [](uint64_t a, const AnalyzedFunction& f) { return a < f.start; });
    if (it == functions.begin()) return nullptr;
    --it;
    // Les fonctions sans taille s'étendent jusqu'à la suivante (bornée à 1 Mio).
    if (it->size ? address < it->start + it->size : address - it->start < 0x100000) return &*it;
    return nullptr;
}

std::vector<CodeRef> ModuleAnalysis::refsTo(uint64_t address) const
{
    auto [lo, hi] = std::equal_range(refs.begin(), refs.end(), CodeRef{0, address, RefKind::Jump},
                                     [](const CodeRef& a, const CodeRef& b) { return a.to < b.to; });
    return {lo, hi};
}

size_t ModuleAnalysis::refCount(uint64_t address) const
{
    auto [lo, hi] = std::equal_range(refs.begin(), refs.end(), CodeRef{0, address, RefKind::Jump},
                                     [](const CodeRef& a, const CodeRef& b) { return a.to < b.to; });
    return static_cast<size_t>(hi - lo);
}

std::vector<FieldUse> ModuleAnalysis::fieldUses(int64_t disp) const
{
    FieldUse key;
    key.disp = disp;
    auto [lo, hi] = std::equal_range(fields.begin(), fields.end(), key,
                                     [](const FieldUse& a, const FieldUse& b) { return a.disp < b.disp; });
    return {lo, hi};
}

const JumpTable* ModuleAnalysis::jumpTableAt(uint64_t jump) const
{
    auto it = std::lower_bound(jumpTables.begin(), jumpTables.end(), jump,
                               [](const JumpTable& t, uint64_t a) { return t.jump < a; });
    return it != jumpTables.end() && it->jump == jump ? &*it : nullptr;
}

std::vector<std::pair<uint64_t, std::vector<int>>> ModuleAnalysis::casesAt(uint64_t target) const
{
    std::vector<std::pair<uint64_t, std::vector<int>>> out;
    auto [lo, hi] = cases_.equal_range(target);
    for (auto it = lo; it != hi; ++it) {
        auto& [jump, index] = it->second;
        auto found = std::find_if(out.begin(), out.end(), [&](auto& p) { return p.first == jump; });
        if (found == out.end()) out.push_back({jump, {index}});
        else found->second.push_back(index);
    }
    return out;
}

const FoundString* ModuleAnalysis::stringAt(uint64_t address) const
{
    auto it = std::lower_bound(strings.begin(), strings.end(), address,
                               [](const FoundString& s, uint64_t a) { return s.address < a; });
    return it != strings.end() && it->address == address ? &*it : nullptr;
}

const BasicBlock* FunctionGraph::blockAt(uint64_t address) const
{
    auto it = std::upper_bound(blocks.begin(), blocks.end(), address, [](uint64_t a, const BasicBlock& b) { return a < b.start; });
    if (it == blocks.begin()) return nullptr;
    --it;
    return address < it->end ? &*it : nullptr;
}

std::optional<FunctionGraph> buildFunctionGraph(const Process& proc, const ModuleAnalysis* analysis, uint64_t entry,
                                                std::string* error, size_t maxInstructions)
{
    FunctionGraph g;
    g.entry = entry;
    // Limites de la fonction : sa taille connue, sinon tout ce qui est atteignable dans 1 Mio.
    uint64_t lo = entry, hi = entry + 0x100000;
    if (analysis)
        if (const AnalyzedFunction* f = analysis->functionAt(entry); f && f->start == entry && f->size) hi = entry + f->size;
    auto inside = [&](uint64_t a) { return a >= lo && a < hi; };

    std::map<uint64_t, Instruction> code;
    std::set<uint64_t> leaders{entry};
    std::vector<uint64_t> work{entry};
    while (!work.empty()) {
        uint64_t a = work.back();
        work.pop_back();
        while (inside(a) && !code.count(a)) {
            if (code.size() >= maxInstructions) {
                g.truncated = true;
                break;
            }
            auto ins = disassembleOne(proc, a);
            if (!ins || ins->mnemonic == "db" || ins->bytes.empty()) break;
            const Instruction& i = code.emplace(a, std::move(*ins)).first->second;
            const uint64_t next = i.end();
            auto branch = [&](uint64_t t) {
                if (!inside(t)) return;
                leaders.insert(t);
                work.push_back(t);
            };
            if (i.isRet || i.mnemonic == "hlt" || i.mnemonic == "ud2" || i.mnemonic == "int3") break;
            if (i.isJump && !i.isCall) {
                if (i.conditional) {
                    if (i.target) branch(*i.target);
                    leaders.insert(next);
                    a = next;
                    continue;
                }
                if (i.target) branch(*i.target);
                else if (analysis)
                    if (const JumpTable* jt = analysis->jumpTableAt(i.address))
                        for (uint64_t t : jt->targets) branch(t);
                break;
            }
            a = next;
        }
    }
    if (code.empty()) {
        if (error) *error = T("Code illisible ou invalide à cette adresse.");
        return std::nullopt;
    }
    // Découpage : un bloc commence à chaque étiquette et après chaque saut.
    BasicBlock cur;
    auto flush = [&] {
        if (!cur.instructions.empty()) g.blocks.push_back(std::move(cur));
        cur = BasicBlock{};
    };
    uint64_t expected = 0;
    for (auto& [a, ins] : code) {
        if (cur.instructions.empty() || a != expected || leaders.count(a)) {
            if (!cur.instructions.empty() && a == expected) cur.successors.push_back({a, EdgeKind::Fallthrough});
            flush();
            cur.start = a;
        }
        cur.instructions.push_back(ins);
        cur.end = ins.end();
        expected = ins.end();
        const bool terminator = ins.isRet || (ins.isJump && !ins.isCall) || ins.mnemonic == "hlt" || ins.mnemonic == "ud2" || ins.mnemonic == "int3";
        if (!terminator) continue;
        if (ins.isJump && !ins.isCall) {
            if (ins.conditional) {
                if (ins.target && inside(*ins.target)) cur.successors.push_back({*ins.target, EdgeKind::Taken});
                cur.successors.push_back({ins.end(), EdgeKind::NotTaken});
            } else if (ins.target) {
                if (inside(*ins.target)) cur.successors.push_back({*ins.target, EdgeKind::Jump});
                else cur.exits = true; // saut terminal vers une autre fonction
            } else if (const JumpTable* jt = analysis ? analysis->jumpTableAt(ins.address) : nullptr) {
                std::set<uint64_t> seen;
                for (uint64_t t : jt->targets)
                    if (inside(t) && seen.insert(t).second) cur.successors.push_back({t, EdgeKind::Case});
            } else {
                cur.exits = true; // jmp indirect inconnu
            }
        } else {
            cur.exits = true;
        }
        flush();
        expected = 0;
    }
    if (!cur.instructions.empty()) {
        // Dernier bloc coupé par la limite : pas de successeur connu.
        if (!cur.instructions.back().isRet) cur.exits = true;
        flush();
    }
    // Les arêtes doivent viser un début de bloc (une destination au milieu d'une instruction est ignorée).
    for (auto& b : g.blocks)
        std::erase_if(b.successors, [&](const BlockEdge& e) {
            const BasicBlock* t = g.blockAt(e.to);
            return !t || t->start != e.to;
        });
    return g;
}

std::optional<std::string> plausibleFloat(uint64_t bits, int size)
{
    double v = 0;
    if (size == 4) {
        const uint32_t b = static_cast<uint32_t>(bits);
        if (b == 0 || b == 0x80000000u) return std::nullopt;
        const int exp = static_cast<int>((b >> 23) & 0xFF);
        // Exposant raisonnable (1e-6 à 1e9) et mantisse courte : 2.5, 0.016, 1000…
        if (exp < 107 || exp > 157 || (b & 0x3FF) != 0) return std::nullopt;
        float f;
        std::memcpy(&f, &b, 4);
        v = f;
    } else if (size == 8) {
        if (bits == 0 || bits == 0x8000000000000000ull) return std::nullopt;
        const int exp = static_cast<int>((bits >> 52) & 0x7FF);
        if (exp < 1003 || exp > 1053 || (bits & 0xFFFFFFFull) != 0) return std::nullopt;
        std::memcpy(&v, &bits, 8);
    } else {
        return std::nullopt;
    }
    if (!std::isfinite(v)) return std::nullopt;
    // to_chars : indépendant de la locale (snprintf écrirait « 0,5 » en français).
    char buf[48];
    auto res = size == 4 ? std::to_chars(buf, buf + sizeof buf, static_cast<float>(v), std::chars_format::general, 7)
                         : std::to_chars(buf, buf + sizeof buf, v, std::chars_format::general, 10);
    std::string s(buf, res.ptr);
    if (s.find_first_of(".e") == std::string::npos) s += ".0";
    return s;
}

namespace {

// Longueur d'un caractère UTF-8 imprimable à 'p' (0 s'il ne l'est pas).
size_t printableUtf8(const uint8_t* p, size_t avail)
{
    const uint8_t c = p[0];
    if (c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c < 0x7F)) return 1;
    size_t n = c >= 0xF0 && c < 0xF5 ? 4 : c >= 0xE0 ? 3 : c >= 0xC2 && c < 0xE0 ? 2 : 0;
    if (!n || n > avail) return 0;
    for (size_t k = 1; k < n; ++k)
        if ((p[k] & 0xC0) != 0x80) return 0;
    return n;
}

std::string utf16ToUtf8(const uint16_t* w, size_t n)
{
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) { // emoji
            c = 0x10000 + ((c - 0xD800) << 10) + (w[++i] - 0xDC00);
            out += static_cast<char>(0xF0 | (c >> 18));
            out += static_cast<char>(0x80 | ((c >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
            continue;
        }
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) {
            out += static_cast<char>(0xC0 | (c >> 6));
            out += static_cast<char>(0x80 | (c & 0x3F));
        } else {
            out += static_cast<char>(0xE0 | (c >> 12));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (c & 0x3F));
        }
    }
    return out;
}

// Opérandes « a, b » → premier / second.
std::pair<std::string, std::string> splitOperands(const std::string& ops)
{
    auto comma = ops.find(',');
    if (comma == std::string::npos) return {ops, {}};
    auto trim = [](std::string s) {
        while (!s.empty() && s.front() == ' ') s.erase(s.begin());
        while (!s.empty() && s.back() == ' ') s.pop_back();
        return s;
    };
    return {trim(ops.substr(0, comma)), trim(ops.substr(comma + 1))};
}

struct TableCandidate {
    uint64_t jump = 0, table = 0;
    uint64_t base = 0;       // entrées relatives : adresse à laquelle elles s'ajoutent (la table, ou l'image pour Visual C++)
    uint64_t indexTable = 0; // Visual C++ : octets « cas → entrée de la table » (0 : le cas est l'indice de la table)
    uint8_t entrySize = 4;
    bool relative = true;
    int bound = 0; // 0 : inconnu
    uint8_t indexReg = kNoReg;
};

// Remonte l'indice d'une table depuis son chargement (prev[k] exclu) : copies de registres, nombre de cas
// (« cmp indice, N » puis « ja » / « jae », ou « and indice, 2^n - 1 ») et table d'octets de Visual C++.
void traceIndex(TableCandidate& c, const std::deque<Instruction>& prev, size_t k, int index, int tableBase)
{
    int above = 0; // saut « ja » (1) ou « jae » (2) rencontré, dont on cherche le cmp
    while (k-- > 0) {
        const auto& i = prev[k];
        if (i.isRet || (i.isJump && !i.isCall && !i.conditional)) return; // autre chemin
        if (i.conditional) {
            above = i.mnemonic == "ja" || i.mnemonic == "jnbe" ? 1 : i.mnemonic == "jae" || i.mnemonic == "jnb" ? 2 : 0;
            continue;
        }
        const auto [a, b] = splitOperands(i.operands);
        const int dst = registerFamily(a);
        if (i.mnemonic == "cmp") {
            if (above && dst == index && i.imm && *i.imm >= 0 && *i.imm < 4096) {
                c.bound = static_cast<int>(*i.imm) + (above == 1 ? 1 : 0);
                return;
            }
            above = 0;
            continue;
        }
        if (dst < 0 || dst != index || i.mnemonic == "test" || i.mnemonic == "push") continue;
        const bool move = i.mnemonic == "mov" || i.mnemonic == "movzx" || i.mnemonic == "movsxd" || i.mnemonic == "movsx";
        if (move && !i.mem.present && registerFamily(b) >= 0) {
            index = registerFamily(b);
        } else if (i.mnemonic == "and" && i.imm && *i.imm > 0 && *i.imm < 4096 && ((*i.imm + 1) & *i.imm) == 0) {
            c.bound = static_cast<int>(*i.imm) + 1;
            return;
        } else if (i.mnemonic == "movzx" && i.mem.present && i.mem.size == 1 && i.mem.scale == 1 && !i.mem.segment && !c.indexTable) {
            // movzx eax, byte ptr [image + cas + X] (64 bits), movzx eax, byte ptr [cas + X] (32 bits). La table
            // d'octets suit celle des adresses ; un octet lu ailleurs est une donnée (bytecode), pas un cas.
            int source = -1;
            if (tableBase < 0) source = i.mem.index == kNoReg ? i.mem.base : i.mem.base == kNoReg ? i.mem.index : -1;
            else if (i.mem.base == tableBase) source = i.mem.index;
            else if (i.mem.index == tableBase) source = i.mem.base;
            const uint64_t at = (tableBase < 0 ? 0 : c.base) + static_cast<uint64_t>(i.mem.disp);
            if (source < 0 || source >= 16 || at <= c.table || at - c.table > 256 * c.entrySize + 3) return;
            c.indexTable = at;
            c.indexReg = source != dst && c.indexReg != kNoReg ? static_cast<uint8_t>(source) : kNoReg;
            index = source;
        } else {
            return; // indice calculé : nombre de cas inconnu
        }
    }
}

// Reconnaît le « jmp » indirect d'un switch à partir des instructions qui le précèdent. 'leaBase' : adresses chargées
// par « lea » plus haut dans la fonction ; 'image' : base d'un module PE (0 sinon).
std::optional<TableCandidate> matchJumpTable(const std::deque<Instruction>& prev, const Instruction& jmp, bool is64,
                                             const std::array<std::optional<uint64_t>, 16>& leaBase, uint64_t image, uint64_t imageEnd)
{
    TableCandidate c;
    c.jump = jmp.address;
    auto regOf = [](const std::string& s) { return registerFamily(s); };
    auto loadedAddress = [&](size_t k, int reg) -> std::optional<uint64_t> {
        while (k-- > 0)
            if (prev[k].mnemonic == "lea" && regOf(splitOperands(prev[k].operands).first) == reg && prev[k].ripTarget()) return prev[k].ripTarget();
        return reg >= 0 && reg < 16 ? leaBase[static_cast<size_t>(reg)] : std::nullopt;
    };
    if (!jmp.mem.present) {
        // GCC, Clang : jmp rax ← add rax, rcx ← movsxd rax, dword ptr [rcx + rdx*4] ← lea rcx, [rip + T]
        // Visual C++ : jmp rcx ← add rcx, rdx ← mov ecx, dword ptr [rdx + rax*4 + T] ← lea rdx, [rip + image]
        const int target = regOf(jmp.operands);
        if (target < 0) return std::nullopt;
        int baseReg = -1, indexReg = -1;
        int64_t disp = 0;
        size_t k = prev.size();
        for (; k-- > 0;) {
            const auto& i = prev[k];
            auto [a, b] = splitOperands(i.operands);
            if (i.mnemonic == "add" && regOf(a) == target && regOf(b) >= 0) {
                baseReg = regOf(b);
                break;
            }
        }
        if (baseReg < 0) return std::nullopt;
        for (; k-- > 0;) {
            const auto& i = prev[k];
            auto [a, b] = splitOperands(i.operands);
            if ((i.mnemonic == "movsxd" || i.mnemonic == "mov") && regOf(a) == target && i.mem.present &&
                i.mem.base == baseReg && i.mem.index != kNoReg && i.mem.scale == 4) {
                indexReg = i.mem.index;
                disp = i.mem.disp;
                break;
            }
        }
        if (indexReg < 0) return std::nullopt;
        const auto base = loadedAddress(k, baseReg);
        auto inImage = [&](uint64_t x) { return x > image && x < imageEnd; };
        if (base && (!disp || !image || inImage(*base + static_cast<uint64_t>(disp)))) c.base = *base;
        else if (image && disp > 0 && inImage(image + static_cast<uint64_t>(disp))) c.base = image; // lea trop loin
        else return std::nullopt;
        c.table = c.base + static_cast<uint64_t>(disp);
        c.indexReg = indexReg != target ? static_cast<uint8_t>(indexReg) : kNoReg; // écrasé par le chargement
        traceIndex(c, prev, k, indexReg, baseReg);
    } else {
        // jmp qword ptr [rdx*8 + T]  ou  jmp qword ptr [rcx + rdx*8] ← lea rcx, [rip + T]
        const auto& m = jmp.mem;
        const uint8_t ptr = is64 ? 8 : 4;
        if (m.index == kNoReg || m.scale != ptr || m.segment) return std::nullopt;
        c.relative = false;
        c.entrySize = ptr;
        c.indexReg = m.index;
        if (m.base != kNoReg) {
            const auto base = loadedAddress(prev.size(), m.base);
            if (!base) return std::nullopt;
            c.base = *base;
        }
        c.table = c.base + static_cast<uint64_t>(m.disp);
        traceIndex(c, prev, prev.size(), m.index, m.base == kNoReg ? -1 : m.base);
    }
    if (c.indexTable && !c.bound) return std::nullopt; // numéros des cas impossibles à établir
    return c;
}

} // namespace

namespace {

struct ImmConstant {
    uint64_t value;
    const char* name;
    bool movOnly = false; // petite valeur : seulement comme opérande d'un mov
};

const ImmConstant kImmConstants[] = {
    {0x811C9DC5, "FNV-1a : base (32 bits)"},
    {0x01000193, "FNV-1a : nombre premier (32 bits)"},
    {0xCBF29CE484222325, "FNV-1a : base (64 bits)"},
    {0x100000001B3, "FNV-1a : nombre premier (64 bits)"},
    {0x1505, "djb2 : valeur initiale 5381", true},
    {0xEDB88320, "CRC32 : polynôme (réfléchi)"},
    {0x04C11DB7, "CRC32 : polynôme"},
    {0x82F63B78, "CRC32C : polynôme (réfléchi)"},
    {0x9E3779B9, "TEA / nombre d'or : delta"},
    {0x61C88647, "TEA / nombre d'or : delta (opposé)"},
    {0x9E3779B1, "hachage multiplicatif de Knuth / xxHash32"},
    {0x85EBCA77, "xxHash32 : nombre premier"},
    {0xC2B2AE3D, "xxHash32 : nombre premier"},
    {0x67452301, "MD5 / SHA-1 : état initial A"},
    {0xEFCDAB89, "MD5 / SHA-1 : état initial B"},
    {0x98BADCFE, "MD5 / SHA-1 : état initial C"},
    {0x10325476, "MD5 / SHA-1 : état initial D"},
    {0xC3D2E1F0, "SHA-1 : état initial E"},
    {0xD76AA478, "MD5 : première constante de tour"},
    {0x5A827999, "SHA-1 : constante de tour"},
    {0x6A09E667, "SHA-256 : état initial"},
    {0x428A2F98, "SHA-256 : première constante de tour"},
    {0xCC9E2D51, "MurmurHash3 : c1"},
    {0x1B873593, "MurmurHash3 : c2"},
    {0x85EBCA6B, "MurmurHash3 : mélange final"},
    {0xC2B2AE35, "MurmurHash3 : mélange final"},
    {0x5BD1E995, "MurmurHash2 : multiplicateur"},
    {0x41C64E6D, "générateur congruentiel (rand de la libc) : multiplicateur"},
    {0x343FD, "générateur congruentiel (rand de MSVC) : multiplicateur"},
    {0x269EC3, "générateur congruentiel (rand de MSVC) : incrément"},
    {0x19660D, "générateur congruentiel (Numerical Recipes) : multiplicateur"},
    {0x3C6EF35F, "générateur congruentiel (Numerical Recipes) : incrément"},
    {0x6C078965, "Mersenne Twister : initialisation"},
    {0x9908B0DF, "Mersenne Twister : matrice"},
    {0x61707865, "ChaCha / Salsa20 : « expa »"},
    {0x3320646E, "ChaCha / Salsa20 : « nd 3 »"},
    {0x243F6A88, "Blowfish : première sous-clé (pi)"},
    {0x736F6D6570736575, "SipHash : « somepseu »"},
    {0x5F3759DF, "inverse de racine carrée rapide"},
};

struct DataConstant {
    const char* name;
    size_t size;
    uint8_t bytes[16];
};

const DataConstant kDataConstants[] = {
    {"CRC32 : table", 16, {0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2C, 0x61, 0x0E, 0xEE, 0xBA, 0x51, 0x09, 0x99}},
    {"CRC32C : table", 16, {0x00, 0x00, 0x00, 0x00, 0x03, 0x83, 0x6B, 0xF2, 0xF7, 0x70, 0x3B, 0xE1, 0xF4, 0xF3, 0x50, 0x13}},
    {"AES : S-box", 16, {0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76}},
    {"AES : S-box inverse", 16, {0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB}},
    {"SHA-256 : constantes de tour", 16, {0x98, 0x2F, 0x8A, 0x42, 0x91, 0x44, 0x37, 0x71, 0xCF, 0xFB, 0xC0, 0xB5, 0xA5, 0xDB, 0xB5, 0xE9}},
    {"MD5 : constantes de tour", 16, {0x78, 0xA4, 0x6A, 0xD7, 0x56, 0xB7, 0xC7, 0xE8, 0xDB, 0x70, 0x20, 0x24, 0xEE, 0xCE, 0xBD, 0xC1}},
    {"Base64 : alphabet", 16, {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P'}},
};

// Données présentes dans le fichier du module (non exécutables) : segments PT_LOAD jusqu'à p_filesz pour un ELF,
// sections initialisées pour un PE (hors sections abandonnables : relocations, DWARF). Ni .bss, ni le début de
// page où le noyau projette aussi le segment voisin (la page des données reprend la fin de .rodata : chaque
// chaîne y apparaîtrait deux fois). 'marks' reçoit les débuts des structures du format (.eh_frame_hdr, .dynamic,
// notes…), qui bornent les tableaux de données. Vide si l'en-tête est illisible.
std::vector<std::pair<uint64_t, uint64_t>> fileDataSpans(const Process& proc, const ModuleInfo& module, std::set<uint64_t>& marks)
{
    std::vector<std::pair<uint64_t, uint64_t>> spans;
    uint8_t h[64] = {};
    if (proc.read(module.base, h, sizeof h) != sizeof h) return spans;
    auto le = [](const uint8_t* p, int n) {
        uint64_t v = 0;
        for (int i = n; i-- > 0;) v = (v << 8) | p[i];
        return v;
    };
    auto add = [&](uint64_t lo, uint64_t hi) {
        lo = std::max(lo, module.base);
        hi = std::min(hi, module.end());
        if (lo < hi) spans.emplace_back(lo, hi);
    };
    if (std::memcmp(h, "\x7f" "ELF", 4) == 0 && h[5] == 1) {
        const bool b64 = h[4] == 2;
        const uint64_t phoff = le(h + (b64 ? 32 : 28), b64 ? 8 : 4);
        const unsigned phent = static_cast<unsigned>(le(h + (b64 ? 54 : 42), 2)), phnum = static_cast<unsigned>(le(h + (b64 ? 56 : 44), 2));
        if (phent != (b64 ? 56u : 32u) || !phnum || phnum > 128) return spans;
        std::vector<uint8_t> ph(size_t(phent) * phnum);
        if (!proc.readExact(module.base + phoff, ph.data(), ph.size())) return spans;
        struct Seg { uint64_t type, flags, vaddr, filesz; };
        std::vector<Seg> segs;
        uint64_t low = UINT64_MAX;
        for (unsigned i = 0; i < phnum; ++i) {
            const uint8_t* p = ph.data() + size_t(i) * phent;
            Seg sg = b64 ? Seg{le(p, 4), le(p + 4, 4), le(p + 16, 8), le(p + 32, 8)} : Seg{le(p, 4), le(p + 24, 4), le(p + 8, 4), le(p + 16, 4)};
            if (sg.type == 1) low = std::min(low, sg.vaddr);
            segs.push_back(sg);
        }
        if (low == UINT64_MAX) return spans;
        const uint64_t bias = module.base - (low & ~0xFFFull);
        for (const Seg& sg : segs) {
            if (sg.type == 1 && !(sg.flags & 1)) add(bias + sg.vaddr, bias + sg.vaddr + sg.filesz);
            if (sg.type == 1) marks.insert(bias + sg.vaddr + sg.filesz);
            // PT_DYNAMIC, PT_NOTE, PT_GNU_EH_FRAME, PT_GNU_SFRAME
            if (sg.type == 2 || sg.type == 4 || sg.type == 0x6474e550 || sg.type == 0x6474e554) marks.insert(bias + sg.vaddr);
        }
    } else if (h[0] == 'M' && h[1] == 'Z') {
        uint32_t lfanew = 0;
        std::memcpy(&lfanew, h + 0x3C, 4);
        uint8_t nt[24];
        if (lfanew > 0x1000 || !proc.readExact(module.base + lfanew, nt, sizeof nt) || std::memcmp(nt, "PE\0\0", 4) != 0) return spans;
        const uint64_t count = std::min<uint64_t>(le(nt + 6, 2), 96), optSize = le(nt + 20, 2);
        std::vector<uint8_t> sec(static_cast<size_t>(count) * 40);
        if (!proc.readExact(module.base + lfanew + 24 + optSize, sec.data(), sec.size())) return spans;
        for (uint64_t i = 0; i < count; ++i) {
            const uint8_t* p = sec.data() + i * 40;
            const uint64_t vsize = le(p + 8, 4), va = le(p + 12, 4), raw = le(p + 16, 4), flags = le(p + 36, 4);
            if (flags & 0x22000000) continue; // exécutable, ou abandonnable (.reloc, .debug_* de MinGW)
            add(module.base + va, module.base + va + std::min(vsize ? vsize : raw, raw));
            marks.insert(module.base + va + std::max(vsize, raw));
        }
    }
    std::sort(spans.begin(), spans.end());
    return spans;
}

} // namespace

const char* knownImmediate(uint64_t value, const std::string& mnemonic)
{
    // Une constante de 32 bits peut arriver étendue en signe (imul rax, rax, -0x7EE3623B).
    const uint64_t low = value & 0xFFFFFFFFull;
    const bool narrow = (value >> 32) == 0 || (value >> 32) == 0xFFFFFFFFull;
    for (const ImmConstant& c : kImmConstants) {
        if (c.movOnly && mnemonic != "mov") continue;
        if (value == c.value || (narrow && c.value <= 0xFFFFFFFFull && low == c.value && c.value > 0xFFFF)) return c.name;
    }
    return nullptr;
}

const KnownConstant* ModuleAnalysis::constantAt(uint64_t address) const
{
    auto it = std::lower_bound(constants.begin(), constants.end(), address,
                               [](const KnownConstant& c, uint64_t a) { return c.address < a; });
    return it != constants.end() && it->address == address ? &*it : nullptr;
}

const DataTable* ModuleAnalysis::dataTableUsedBy(uint64_t user) const
{
    for (const DataTable& t : dataTables)
        if (std::binary_search(t.users.begin(), t.users.end(), user)) return &t;
    return nullptr;
}

const DataTable* ModuleAnalysis::dataTableAt(uint64_t address) const
{
    auto it = std::lower_bound(dataTables.begin(), dataTables.end(), address, [](const DataTable& t, uint64_t a) { return t.address < a; });
    return it != dataTables.end() && it->address == address ? &*it : nullptr;
}

std::string symbolicName(SymbolTable* symbols, const ModuleAnalysis* analysis, uint64_t address)
{
    auto withOffset = [](const std::string& name, uint64_t offset) {
        if (!offset) return name;
        char buf[24];
        std::snprintf(buf, sizeof buf, "+%llX", static_cast<unsigned long long>(offset));
        return name + buf;
    };
    if (symbols) {
        if (auto s = symbols->lookup(address)) return withOffset(s->shortName, s->offset);
        if (auto v = symbols->variableAt(address)) return withOffset(v->shortName, v->offset);
    }
    if (analysis)
        if (const AnalyzedFunction* f = analysis->functionAt(address)) return withOffset(f->displayName(), address - f->start);
    return {};
}

std::string dataTableTemplate(const DataTable& t, const std::string& name)
{
    const char* type = t.elementSize == 1 ? "u8" : t.elementSize == 2 ? "u16" : t.elementSize == 4 ? "u32" : "u64";
    std::string id;
    for (char c : name) id += std::isalnum(static_cast<unsigned char>(c)) || c == '_' ? c : '_';
    if (id.empty() || std::isdigit(static_cast<unsigned char>(id[0]))) id = "table" + id;
    return std::string(type) + " " + id + "[" + std::to_string(t.count) + "] @ 0;\n";
}

// Adresse de la GOT d'un programme ELF 32 bits (DT_PLTGOT), 0 sinon : son code indépendant de la position compte depuis elle.
static uint64_t elfGlobalOffsetTable(const Process& proc, uint64_t base)
{
    uint8_t eh[52] = {}, ph[32];
    uint32_t phoff = 0;
    uint16_t phnum = 0;
    if (!proc.readExact(base, eh, sizeof eh) || std::memcmp(eh, "\x7f" "ELF\1", 5) != 0) return 0;
    std::memcpy(&phoff, eh + 28, 4);
    std::memcpy(&phnum, eh + 44, 2);
    const uint64_t bias = eh[16] == 3 ? base : 0; // ET_DYN
    for (uint64_t i = 0; i < std::min<uint16_t>(phnum, 64); ++i) {
        uint32_t type = 0, address = 0, size = 0;
        if (!proc.readExact(base + phoff + i * sizeof ph, ph, sizeof ph)) break;
        std::memcpy(&type, ph, 4);
        std::memcpy(&address, ph + 8, 4);
        std::memcpy(&size, ph + 20, 4);
        if (type != 2) continue; // PT_DYNAMIC
        for (uint64_t at = bias + address, end = at + std::min(size, 4096u); at < end; at += 8) {
            uint32_t entry[2] = {};
            if (!proc.readExact(at, entry, sizeof entry) || !entry[0]) break;
            if (entry[0] == 3) return entry[1] >= base ? entry[1] : bias + entry[1]; // déjà corrigée par le chargeur, ou non
        }
    }
    return 0;
}

std::shared_ptr<ModuleAnalysis> analyzeModule(const Process& proc, SymbolTable* symbols, const ModuleInfo& module,
                                              const SweepOptions& options)
{
    auto a = std::make_shared<ModuleAnalysis>();
    a->module = module;
    const bool is64 = proc.codeIs64(module.base); // programme 32 bits sous Wine : modules 32 et 64 bits

    // Zones exécutables et zones de données du module.
    std::vector<std::pair<uint64_t, uint64_t>> code, data;
    for (auto& r : proc.regions()) {
        if (!r.readable || r.end() <= module.base || r.base >= module.end()) continue;
        auto span = std::make_pair(std::max(r.base, module.base), std::min(r.end(), module.end()));
        (r.executable ? code : data).push_back(span);
    }
    auto inCode = [&](uint64_t x) {
        return std::any_of(code.begin(), code.end(), [x](auto& s) { return x >= s.first && x < s.second; });
    };
    auto inData = [&](uint64_t x) {
        return std::any_of(data.begin(), data.end(), [x](auto& s) { return x >= s.first && x < s.second; });
    };
    // Chaînes : seulement dans les données du fichier (pas .bss ni le tas : leur contenu change pendant l'exécution).
    std::set<uint64_t> structureMarks;
    std::vector<std::pair<uint64_t, uint64_t>> fileData = fileDataSpans(proc, module, structureMarks);
    if (fileData.empty()) fileData = data;
    auto inFileData = [&](uint64_t x) {
        return std::any_of(fileData.begin(), fileData.end(), [x](auto& s) { return x >= s.first && x < s.second; });
    };

    std::vector<TableCandidate> tables;
    uint8_t mz[2] = {};
    const uint64_t image = proc.read(module.base, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z' ? module.base : 0; // PE
    std::map<uint64_t, DataTable> dataTables; // adresse → table indexée
    // Registres chargés par « lea reg, [rip + X] » et pas réécrits depuis (ordre du balayage) : X.
    std::array<std::optional<uint64_t>, 16> leaBase;
    // Parcours par pointeur : lectures « [reg + k] » d'un registre chargé par lea, et « add reg, n » (avant ou
    // après, l'ordre du balayage n'est pas celui de la boucle). Table à la plus petite adresse lue.
    struct Walk {
        uint64_t lo = ~0ull;
        uint8_t size = 8;
        bool walked = false;
        std::vector<uint64_t> users;
        std::vector<uint64_t> related; // adresses chargées par lea pour ce parcours (bornes à ne pas compter)
    };
    std::array<Walk, 16> walks;
    std::map<uint64_t, std::set<uint64_t>> tableRelated;
    auto finishWalk = [&](size_t r) {
        Walk& w = walks[r];
        if (w.walked && !w.users.empty() && inData(w.lo)) {
            DataTable& t = dataTables[w.lo];
            if (t.users.empty() || w.size < t.elementSize) t.elementSize = w.size;
            t.address = w.lo;
            t.users.insert(t.users.end(), w.users.begin(), w.users.end());
            tableRelated[w.lo].insert(w.related.begin(), w.related.end());
        }
        w = Walk{};
    };
    std::set<uint64_t> guessed; // fonctions dont la taille est déduite du début de la suivante
    std::set<uint64_t> callTargets;
    std::set<uint64_t> codePointers; // adresses de code prises par « lea » (rappels, main, lambdas)
    uint64_t mainAddress = 0;        // premier argument de __libc_start_main
    struct StringHint {
        uint64_t address = 0;
        uint64_t lea = 0;
        uint32_t length = 0;
        int lookahead = 0;
        uint8_t reg = kNoReg;
    };
    std::vector<StringHint> hints, pendingHints;
    std::deque<Instruction> prev;
    bool cancelled = false;
    // Débuts de fonction probables : adresse alignée sur 16 octets, après un ret ou un saut inconditionnel
    // suivi de remplissage (nop, int3). Servent à découper les fonctions dont la taille n'est pas connue.
    std::vector<uint64_t> alignedStarts;
    bool afterEnd = false, padded = false, afterCall = false;
    // Instructions où rien ne mène depuis la précédente, qui finit un chemin : une autre fonction, ou la suite de la
    // même après un saut. Parmi elles, celles qui ont les octets d'un début de fonction.
    std::vector<uint64_t> orphans;
    std::set<uint64_t> prologues;
    std::map<uint64_t, std::string> wholeFunctions; // reconnues en entier : leur nom
    std::set<uint64_t> openings;                    // commencent par réserver de la pile ou sauver un registre
    std::set<uint64_t> pointers;                    // adresses de code rangées dans les données, ou constantes du code 32 bits
    std::vector<uint64_t> unknownJumps;             // sauts indirects : peut-être un switch
    std::vector<std::pair<uint64_t, uint64_t>> fillers; // suites de remplissage
    const uint64_t globalTable = is64 ? 0 : elfGlobalOffsetTable(proc, module.base);
    // Fins des instructions qui terminent un chemin (ret, jmp direct, appel terminal par la GOT, ud2, hlt) : la
    // fin réelle d'une fonction de taille inconnue est la première que n'enjambe aucun de ses sauts.
    std::vector<uint64_t> pathEnds;
    bool inZeros = false;
    // Tables de sauts rangées dans le code, après leur fonction (Visual C++) : leurs octets ne sont pas des
    // instructions. Décodés, ils décaleraient la suite, selon l'adresse de chargement.
    std::map<uint64_t, uint64_t> codeData;
    auto skipTable = [&](const TableCandidate& c) {
        if (c.table <= c.jump || !inCode(c.table) || c.bound > 4096) return;
        const uint64_t listEnd = c.indexTable ? c.indexTable : c.bound ? c.table + uint64_t(c.bound) * c.entrySize : 0;
        if (listEnd && (listEnd <= c.table || listEnd - c.table > 4096 * 8)) return;
        uint64_t at = c.table;
        for (; listEnd ? at < listEnd : at < c.table + 512 * 8; at += c.entrySize) {
            uint64_t target = 0;
            if (!proc.readExact(at, &target, c.entrySize)) break;
            if (c.relative) target = c.base + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(target)));
            if (!inCode(target) || (!listEnd && at > c.table && codeData.count(at))) break;
        }
        // Une seule entrée qui ne mène pas au code : ce n'est pas une table, ou sa taille est fausse.
        if (listEnd ? at != listEnd : at < c.table + 2 * c.entrySize) return;
        uint64_t& end = codeData[c.table];
        end = std::max(end, c.indexTable ? c.indexTable + static_cast<uint64_t>(std::max(c.bound, 0)) : at);
    };
    // Instruction où rien ne mène depuis la précédente.
    auto afterPathEnd = [&](const Instruction& i, bool filled) {
        uint8_t bytes[kFunctionStartBytes];
        const FunctionStart start = functionStart(bytes, proc.read(i.address, bytes, sizeof bytes), is64);
        orphans.push_back(i.address);
        if (start.known) prologues.insert(i.address);
        if (!start.name.empty()) wholeFunctions[i.address] = start.name;
        const bool stack = registerFamily(splitOperands(i.operands).first) == 7; // rsp
        if ((i.mnemonic == "push" && !i.imm && !i.mem.present) || (stack && i.mnemonic == "sub" && i.imm) ||
            (stack && i.mnemonic == "lea" && i.mem.base == 7 && i.mem.disp < 0))
            openings.insert(i.address);
        if (start.known || (filled && (i.address & 0xF) == 0) || i.mnemonic == "endbr64" || i.mnemonic == "endbr32") alignedStarts.push_back(i.address);
    };
    SweepOptions sweep = options;
    sweep.data = &codeData;
    const std::vector<FunctionSymbol> named = symbols ? symbols->moduleFunctions(module.base) : std::vector<FunctionSymbol>{};
    // Case désignée par un appel ou un saut indirect : « call [rip + X] », « jmp [0x40F0C8] ».
    auto importSlot = [&](const Instruction& i) -> std::optional<uint64_t> {
        return i.target ? std::nullopt : i.fixedAddress(is64);
    };
    // Appel d'une fonction qui ne revient pas (exit, __stack_chk_fail) : par son symbole, son relais de PLT ou sa case.
    std::unordered_map<uint64_t, bool> forGood; // fonction ou case → ne revient pas
    for (const FunctionSymbol& f : named)
        if (neverReturns(f.name) || neverReturns(f.shortName)) forGood[f.start] = true;
    std::vector<uint64_t> lostCalls; // ces appels
    auto leavesForGood = [&](const Instruction& i) {
        std::optional<uint64_t> slot = importSlot(i);
        // « call [ebx - 0x2c] », ebx désignant la GOT (en dessous d'elle : pas une méthode virtuelle).
        if (globalTable && !slot && !i.target && i.mem.present && i.mem.base != kNoReg && i.mem.index == kNoReg && i.mem.disp < 0)
            slot = globalTable + static_cast<uint64_t>(i.mem.disp);
        if (!symbols || (!i.target && !slot)) return false;
        const auto [it, added] = forGood.try_emplace(i.target ? *i.target : *slot, false);
        if (added && slot)
            if (const auto import = symbols->importAt(*slot)) it->second = neverReturns(*import);
        return it->second;
    };

    sweepCode(proc, module.name, sweep, [&](const Instruction& i) {
        if (options.cancel && *options.cancel) {
            cancelled = true;
            return false;
        }
        if (i.address < module.base || i.address >= module.end()) return true;
        ++a->instructions;
        // Longueur d'une chaîne Rust : « lea rdi, [rip+chaîne] » puis « mov esi, longueur ».
        for (auto& h : pendingHints) {
            if (h.lookahead-- <= 0) continue;
            auto [dst, src] = splitOperands(i.operands);
            // rax exclu : « mov eax, N » avant un appel variadique (printf) compte les registres flottants.
            if (i.mnemonic == "mov" && !i.mem.present && i.imm && *i.imm > 0 && *i.imm <= 4096 && registerFamily(dst) > 0 &&
                registerFamily(dst) != h.reg) {
                h.length = static_cast<uint32_t>(*i.imm);
                h.lookahead = 0;
            }
        }
        while (!pendingHints.empty() && pendingHints.front().lookahead <= 0) {
            hints.push_back(pendingHints.front());
            pendingHints.erase(pendingHints.begin());
        }
        {
            auto idle = [&] { // « lea esi, [esi] », « mov esi, esi » : remplissage de GCC en 32 bits
                if (is64) return false;
                if (i.mnemonic == "mov") return i.bytes.size() == 2 && i.bytes[0] == 0x89 && i.bytes[1] == 0xF6;
                return i.mnemonic == "lea" && i.mem.present && !i.mem.disp && i.mem.index == kNoReg && registerFamily(splitOperands(i.operands).first) == i.mem.base;
            };
            const bool padding = i.mnemonic == "nop" || i.mnemonic == "int3" || (i.mnemonic == "xchg" && i.operands == "ax, ax") || idle();
            if (padding && !fillers.empty() && fillers.back().second == i.address) fillers.back().second = i.end();
            else if (padding) fillers.emplace_back(i.address, i.end());
            const bool lost = i.isCall && leavesForGood(i);
            if (lost) lostCalls.push_back(i.address);
            if (padding) {
                // Un appel suivi de remplissage ne revient pas ; GCC met aussi un nop seul après un appel, sans optimisation.
                padded = afterEnd || (afterCall && (i.mnemonic == "int3" || fillers.back().second - fillers.back().first > 1));
            } else {
                // endbr64 juste après la fin d'une fonction : début de la suivante, même sans alignement (_fini).
                // Des zéros (fin de la zone exécutable) n'en commencent pas une.
                const bool blank = i.bytes.size() == 2 && !i.bytes[0] && !i.bytes[1];
                if ((afterEnd || padded) && !blank) afterPathEnd(i, padded);
                afterEnd = i.isRet || (i.isJump && !i.isCall && !i.conditional) || i.mnemonic == "ud2" || i.mnemonic == "hlt" || lost;
                padded = false;
            }
            afterCall = i.isCall || (padding && afterCall);
            // Début d'une suite de zéros (fin de la zone exécutable) : le code s'est arrêté avant.
            const bool zeros = i.bytes.size() == 2 && !i.bytes[0] && !i.bytes[1];
            if (zeros && !inZeros) pathEnds.push_back(i.address);
            inZeros = zeros;
            // Saut indirect par registre ou table (switch) : la fonction continue après lui.
            if (i.isJump && !i.isCall && !i.target && !importSlot(i)) unknownJumps.push_back(i.address);
            if (i.isRet || lost || i.mnemonic == "ud2" || i.mnemonic == "hlt" ||
                (i.isJump && !i.isCall && !i.conditional && (i.target || importSlot(i))))
                pathEnds.push_back(i.end());
        }
        if (i.imm && !i.target)
            if (const char* name = knownImmediate(static_cast<uint64_t>(*i.imm), i.mnemonic))
                a->constants.push_back({i.address, name, false});
        if (i.target) {
            RefKind k = i.isCall ? RefKind::Call : i.conditional ? RefKind::Branch : RefKind::Jump;
            a->refs.push_back({i.address, *i.target, k});
            // « call » de l'instruction suivante : lecture de l'adresse courante (code 32 bits), pas une fonction.
            if (i.isCall && inCode(*i.target) && *i.target != i.end()) callTargets.insert(*i.target);
        }
        if (!is64) {
            // Adresse donnée en entier (« push offset texte »), ou comptée depuis la GOT par le code indépendant de sa
            // position : « lea eax, [ebx - X] », ebx la désignant (ce qui la suit ressemble trop à un champ de structure).
            std::optional<uint64_t> taken;
            if (i.imm && !i.target && i.immSize == 4) taken = static_cast<uint32_t>(*i.imm);
            else if (globalTable && i.mnemonic == "lea" && i.mem.base != kNoReg && i.mem.index == kNoReg && i.mem.disp < 0)
                taken = static_cast<uint32_t>(globalTable + static_cast<uint64_t>(i.mem.disp));
            if (taken && inCode(*taken)) pointers.insert(*taken);
            if (taken && (inCode(*taken) || inData(*taken))) a->refs.push_back({i.address, *taken, RefKind::Address});
            if (taken && inFileData(*taken)) hints.push_back({*taken, i.address, 0, 0, 0});
        }
        if (auto t = i.ripTarget()) {
            const RefKind k = i.mnemonic == "lea" ? RefKind::Address : i.mem.write ? RefKind::Write : RefKind::Read;
            a->refs.push_back({i.address, *t, k});
            if (k == RefKind::Address && inCode(*t)) codePointers.insert(*t);
            // « lea rdi, [rip+main] » … « call [rip+__libc_start_main] » : la fonction main.
            if (i.isCall && symbols && !mainAddress)
                if (auto name = symbols->importAt(*t); name && *name == "__libc_start_main")
                    for (auto it = prev.rbegin(); it != prev.rend() && !mainAddress; ++it)
                        if (it->mnemonic == "lea" && it->ripTarget() && registerFamily(splitOperands(it->operands).first) == registerFamily("rdi"))
                            mainAddress = *it->ripTarget();
            if (k == RefKind::Address && inData(*t)) {
                auto [dst, src] = splitOperands(i.operands);
                pendingHints.push_back({*t, i.address, 0, 3, static_cast<uint8_t>(std::max(0, registerFamily(dst)))});
            }
        } else if (const auto fixed = i.fixedAddress(is64); fixed && inData(*fixed)) {
            a->refs.push_back({i.address, *fixed, i.mem.write ? RefKind::Write : RefKind::Read});
        }
        if (i.mem.present && !i.mem.segment && i.mem.base != kNoReg && i.mem.base != kRegRip && i.mem.base != 7 /* rsp */ &&
            i.mem.disp != 0 && i.mem.disp > -0x10000 && i.mem.disp < 0x100000 && i.mnemonic != "nop") {
            a->fields.push_back({i.address, i.mem.disp, i.mem.base, i.mem.size, i.mem.write});
        }
        if (i.isJump && !i.target && !i.isCall)
            if (auto c = matchJumpTable(prev, i, is64, leaBase, image, module.end())) {
                tables.push_back(*c);
                skipTable(*c);
            }
        // Accès indexé à un tableau de données : base fixe (adresse absolue, ou registre chargé par
        // « lea reg, [rip + T] » plus haut ; à -O0, l'adresse est parfois dans le registre d'indice, « [rax + rdx] »).
        if (i.mem.present && i.mem.index != kNoReg && !i.mem.segment && !i.isJump && !i.isCall && i.mem.base != kRegRip &&
            i.mem.base != 7 /* rsp */ && i.mnemonic != "nop") {
            std::optional<uint64_t> base;
            if (i.mem.base == kNoReg) base = static_cast<uint64_t>(i.mem.disp);
            else if (i.mem.base < 16 && leaBase[i.mem.base]) base = *leaBase[i.mem.base] + static_cast<uint64_t>(i.mem.disp);
            else if (i.mem.scale == 1 && i.mem.index < 16 && leaBase[i.mem.index]) base = *leaBase[i.mem.index] + static_cast<uint64_t>(i.mem.disp);
            if (base && inData(*base)) {
                DataTable& t = dataTables[*base];
                const uint8_t size = i.mem.scale > 1 ? i.mem.scale : i.mem.size ? std::min<uint8_t>(i.mem.size, 8) : 1;
                if (t.users.empty() || size < t.elementSize) t.elementSize = size;
                t.address = *base;
                t.users.push_back(i.address);
            }
        }
        // Lecture ou écriture « [reg + k] » sans indice, reg chargé par lea : candidat au parcours par pointeur.
        if (i.mem.present && i.mem.index == kNoReg && !i.mem.segment && i.mem.base < 16 && i.mem.base != 7 && leaBase[i.mem.base] &&
            i.mnemonic != "lea" && i.mnemonic != "nop") {
            Walk& w = walks[i.mem.base];
            w.lo = std::min(w.lo, *leaBase[i.mem.base] + static_cast<uint64_t>(i.mem.disp));
            w.size = std::min<uint8_t>(w.size, i.mem.size ? std::min<uint8_t>(i.mem.size, 8) : 1);
            w.users.push_back(i.address);
        }
        {
            const int dst = registerFamily(splitOperands(i.operands).first);
            const auto d = static_cast<size_t>(dst);
            // Avance du pointeur : « add reg, n », « sub reg, n », « inc reg », « lea reg, [reg + n] ».
            const bool step = dst >= 0 && dst < 16 && leaBase[d] &&
                              (((i.mnemonic == "add" || i.mnemonic == "sub") && i.imm) || i.mnemonic == "inc" || i.mnemonic == "dec" ||
                               (i.mnemonic == "lea" && i.mem.base == dst && i.mem.index == kNoReg));
            if (i.isRet) {
                for (size_t r = 0; r < 16; ++r) finishWalk(r);
                leaBase.fill(std::nullopt);
            } else if (i.isCall) {
                for (size_t r : {0, 2, 3, 4, 5, 8, 9, 10, 11}) { // registres volatils
                    finishWalk(r);
                    leaBase[r].reset();
                }
            } else if (step) {
                walks[d].walked = true;
            } else if (i.mnemonic == "lea" && i.ripTarget() && dst >= 0 && dst < 16) {
                finishWalk(d);
                leaBase[d] = *i.ripTarget();
                walks[d].related.push_back(*i.ripTarget());
            } else if (dst >= 0 && dst < 16 && i.mnemonic != "cmp" && i.mnemonic != "test" && i.mnemonic != "push" && i.mnemonic != "bt") {
                finishWalk(d);
                leaBase[d].reset();
            }
        }
        prev.push_back(i);
        if (prev.size() > 12) prev.pop_front();
        return true;
    });
    if (cancelled) return nullptr;
    for (size_t r = 0; r < 16; ++r) finishWalk(r);
    for (auto& h : pendingHints) hints.push_back(h);

    // Méthodes virtuelles : rien ne les appelle directement, ce sont les classes qui les font connaître.
    a->classes = readCppClasses(proc, module.base, module.end(), is64, fileData);
    for (const CppClass& c : a->classes)
        for (const CppClass::Table& t : c.tables)
            for (const uint64_t m : t.methods)
                if (inCode(m)) codePointers.insert(m);

    // Fonctions : symboles du module, puis destinations d'appels qui n'en ont pas.
    for (auto& s : named)
        if (s.start >= module.base && s.start < module.end() && inCode(s.start)) a->functions.push_back({s.start, s.size, s.name, s.shortName, 0});
    std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
    // .pdata (PE 64 bits) et .eh_frame (ELF) donnent le début et la fin de chaque fonction, même si aucun appel direct
    // n'y mène (point d'entrée, méthodes virtuelles, appels terminaux). .pdata ignore les feuilles.
    if (symbols) {
        std::vector<AnalyzedFunction> unwound;
        for (const auto& [start, end] : symbols->unwindFunctions(module.base)) {
            if (start < module.base || end > module.end() || !inCode(start)) continue;
            auto f = std::lower_bound(a->functions.begin(), a->functions.end(), start, [](auto& x, uint64_t s) { return x.start < s; });
            if (f != a->functions.end() && f->start == start) {
                if (!f->size) f->size = end - start;
            } else if (f == a->functions.begin() || start >= std::prev(f)->start + std::prev(f)->size) { // pas au milieu d'un symbole
                unwound.push_back({start, end - start, {}, {}, 0});
            }
        }
        a->functions.insert(a->functions.end(), unwound.begin(), unwound.end());
        std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
    }
    // Bloc « __finally » de Visual C++ en 32 bits : il se sert du cadre de sa fonction (ebp) sans l'avoir préparé.
    auto borrowsFrame = [&](uint64_t x) {
        if (is64 || !image) return false;
        for (int n = 0; n < 4; ++n) {
            const auto i = disassembleOne(proc, x);
            if (!i || i->isRet || i->isJump) return false;
            if (i->mem.present && i->mem.base == 6) return true;
            if (i->mnemonic == "push" ? i->operands == "ebp" : registerFamily(splitOperands(i->operands).first) == 6) return false;
            x = i->end();
        }
        return false;
    };
    std::unordered_map<uint64_t, size_t> calls; // fonction → nombre d'appels
    for (const CodeRef& r : a->refs)
        if (r.kind == RefKind::Call) ++calls[r.to];
    // Fonctions du programme qui ne font qu'en appeler une qui ne revient pas (__stack_chk_fail_local, un « die ») :
    // elles ne reviennent pas non plus.
    std::set<uint64_t> lasting;
    for (const CodeRef& r : a->refs)
        if (const auto f = r.kind == RefKind::Jump ? forGood.find(r.to) : forGood.end(); f != forGood.end() && f->second) lostCalls.push_back(r.from);
    while (!lostCalls.empty()) {
        std::set<uint64_t> fresh;
        for (const uint64_t from : lostCalls)
            for (auto t = callTargets.lower_bound(from - std::min<uint64_t>(from, 48)); t != callTargets.end() && *t <= from; ++t) {
                if (lasting.count(*t)) continue;
                uint64_t at = *t;
                for (int n = 0; n < 12 && at <= from; ++n) { // d'un trait jusqu'à cet appel
                    if (at == from) fresh.insert(*t);
                    const auto i = disassembleOne(proc, at);
                    if (!i || i->isRet || i->isJump || (i->isCall && i->target != i->end() && calls[i->target.value_or(0)] < 2)) break;
                    at = i->end();
                }
            }
        lasting.insert(fresh.begin(), fresh.end());
        lostCalls.clear();
        for (const CodeRef& r : a->refs) {
            if ((r.kind == RefKind::Call || r.kind == RefKind::Jump) && fresh.count(r.to)) lostCalls.push_back(r.from);
            if (r.kind != RefKind::Call || !fresh.count(r.to)) continue;
            uint64_t next = r.from + 5; // call direct
            pathEnds.push_back(next);
            const auto filler = std::lower_bound(fillers.begin(), fillers.end(), std::make_pair(next, uint64_t(0)));
            const bool filled = filler != fillers.end() && filler->first == next;
            if (filled) next = filler->second;
            if (const auto i = disassembleOne(proc, next); i && !filled) afterPathEnd(*i, false);
        }
    }
    std::sort(orphans.begin(), orphans.end());
    std::vector<uint64_t> finallyBlocks;
    {
        std::vector<AnalyzedFunction> extra;
        for (uint64_t t : callTargets) {
            if (calls[t] <= 2 && !wholeFunctions.count(t) && borrowsFrame(t)) {
                finallyBlocks.push_back(t);
                continue;
            }
            auto f = a->functionAt(t);
            if (f && (f->start == t || f->size)) continue; // déjà connue, ou à l'intérieur d'une fonction de taille connue
            extra.push_back({t, 0, {}, {}, 0});
        }
        // Fonctions désignées par leur adresse (« lea »), si elles ressemblent à un début de fonction (alignées sur 16
        // octets, ou précédées d'un ret, d'un int3 ou d'un nop).
        for (uint64_t t : codePointers) {
            if (callTargets.count(t)) continue;
            auto f = a->functionAt(t);
            if (f && (f->start == t || f->size)) continue;
            uint8_t before = 0, first[2] = {};
            const bool boundary = (t & 0xF) == 0 || std::binary_search(orphans.begin(), orphans.end(), t) || (proc.read(t - 1, &before, 1) == 1 && (before == 0xC3 || before == 0xCC || before == 0x90));
            // Des zéros (fin de la zone exécutable, après le dernier ret) ne commencent pas une fonction.
            const bool zeros = proc.read(t, first, 2) == 2 && !first[0] && !first[1];
            if ((boundary && !zeros) || t == mainAddress) extra.push_back({t, 0, {}, {}, 0});
        }
        // Relais (« jmp fonction » : édition de liens incrémentale, appel terminal seul) : leur cible est une fonction.
        std::vector<uint64_t> relays;
        for (const auto& f : a->functions) relays.push_back(f.start);
        for (const auto& f : extra) relays.push_back(f.start);
        std::set<uint64_t> reached(relays.begin(), relays.end());
        for (size_t k = 0; k < relays.size(); ++k) {
            uint8_t b[5] = {};
            if (!proc.readExact(relays[k], b, sizeof b) || b[0] != 0xE9) continue;
            int32_t d = 0;
            std::memcpy(&d, b + 1, 4);
            uint64_t to = relays[k] + 5 + static_cast<uint64_t>(static_cast<int64_t>(d));
            if (!is64) to &= 0xFFFFFFFF;
            if (!inCode(to) || !reached.insert(to).second) continue;
            if (auto f = a->functionAt(to); f && f->size) continue;
            extra.push_back({to, 0, {}, {}, 0});
            relays.push_back(to);
        }
        if (mainAddress)
            for (auto* list : {&a->functions, &extra})
                for (auto& f : *list)
                    if (f.start == mainAddress && !f.named()) {
                        f.name = f.shortName = "main";
                        f.deduced = true;
                    }
        // Point d'entrée, souvent sans symbole (programme sans table des symboles, image décompressée en mémoire) :
        // « _start » pour un ELF (e_entry, relatif à la base pour une image déplaçable), « EntryPoint » pour un PE.
        uint64_t entry = 0;
        const char* entryName = "_start";
        uint8_t eh[64] = {};
        if (proc.read(module.base, eh, sizeof eh) == sizeof eh) {
            if (std::memcmp(eh, "\x7f" "ELF", 4) == 0) {
                std::memcpy(&entry, eh + 24, eh[4] == 2 ? 8 : 4);
                if (entry && eh[16] == 3 /* ET_DYN */) entry += module.base;
            } else if (eh[0] == 'M' && eh[1] == 'Z') {
                uint32_t nt = 0, rva = 0;
                char signature[4] = {};
                std::memcpy(&nt, eh + 0x3C, 4);
                if (proc.read(module.base + nt, signature, 4) == 4 && std::memcmp(signature, "PE\0\0", 4) == 0 &&
                    proc.read(module.base + nt + 24 + 16, &rva, 4) == 4 && rva)
                    entry = module.base + rva;
                entryName = "EntryPoint";
            }
        }
        if (entry && inCode(entry)) {
            bool known = false;
            for (auto* list : {&a->functions, &extra})
                for (auto& f : *list)
                    if (f.start == entry) {
                        known = true;
                        if (f.named()) continue;
                        f.name = f.shortName = entryName;
                        f.deduced = true;
                    }
            if (!known) extra.push_back({entry, 0, entryName, entryName, 0, true, {}});
        }
        a->functions.insert(a->functions.end(), extra.begin(), extra.end());
        std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
        a->functions.erase(std::unique(a->functions.begin(), a->functions.end(),
                                       [](auto& x, auto& y) { return x.start == y.start; }),
                           a->functions.end());
        // Taille des fonctions sans taille : jusqu'à la suivante.
        for (size_t k = 0; k < a->functions.size(); ++k) {
            auto& f = a->functions[k];
            if (f.size) continue;
            guessed.insert(f.start);
            uint64_t next = k + 1 < a->functions.size() ? a->functions[k + 1].start : module.end();
            for (auto& s : code)
                if (f.start >= s.first && f.start < s.second) next = std::min(next, s.second);
            f.size = next - f.start;
        }
    }

    // Tables de sauts : lecture des entrées tant qu'elles mènent dans la fonction du jmp.
    std::set<uint64_t> tableStarts; // une table de longueur inconnue s'arrête à la suivante
    for (auto& c : tables) tableStarts.insert(c.table);
    for (auto& c : tables) {
        const AnalyzedFunction* fn = a->functionAt(c.jump);
        const int limit = c.bound ? c.bound : 512;
        if (limit <= 0 || limit > 4096) continue;
        std::vector<uint8_t> raw(static_cast<size_t>(limit) * c.entrySize);
        size_t got = 0;
        if (c.indexTable) {
            // Deux tables : celle des octets est développée, une entrée par cas.
            std::vector<uint8_t> slots(static_cast<size_t>(limit)), entries(c.indexTable - c.table);
            if (!proc.readExact(c.indexTable, slots.data(), slots.size()) || !proc.readExact(c.table, entries.data(), entries.size())) continue;
            const size_t count = entries.size() / c.entrySize;
            if (std::any_of(slots.begin(), slots.end(), [&](uint8_t x) { return x >= count; })) continue;
            for (size_t n = 0; n < slots.size(); ++n) std::memcpy(&raw[n * c.entrySize], &entries[size_t(slots[n]) * c.entrySize], c.entrySize);
            got = raw.size();
        } else {
            got = proc.read(c.table, raw.data(), raw.size());
        }
        JumpTable t;
        t.jump = c.jump;
        t.table = c.table;
        t.base = c.relative ? c.base : 0;
        t.indexTable = c.indexTable;
        t.entrySize = c.entrySize;
        t.bounded = c.bound > 0;
        t.indexReg = c.indexReg;
        for (size_t n = 0; (n + 1) * c.entrySize <= got; ++n) {
            if (!t.bounded && n && tableStarts.count(c.table + n * c.entrySize)) break;
            uint64_t target;
            if (c.relative) {
                int32_t rel;
                std::memcpy(&rel, &raw[n * 4], 4);
                target = c.base + static_cast<uint64_t>(static_cast<int64_t>(rel));
            } else if (c.entrySize == 8) {
                std::memcpy(&target, &raw[n * 8], 8);
            } else {
                uint32_t v;
                std::memcpy(&v, &raw[n * 4], 4);
                target = v;
            }
            const bool ok = inCode(target) && (!fn || fn->contains(target));
            if (!ok) {
                if (t.bounded) target = 0; // table bornée : entrée illisible gardée comme trou
                else break;
            }
            t.targets.push_back(target);
        }
        while (!t.targets.empty() && !t.targets.back()) t.targets.pop_back();
        if (t.targets.size() < 2) continue;
        for (size_t n = 0; n < t.targets.size(); ++n) {
            if (!t.targets[n]) continue;
            a->refs.push_back({t.jump, t.targets[n], RefKind::Case});
            a->cases_.emplace(t.targets[n], std::make_pair(t.jump, static_cast<int>(n)));
        }
        a->jumpTables.push_back(std::move(t));
    }
    std::sort(a->jumpTables.begin(), a->jumpTables.end(), [](auto& x, auto& y) { return x.jump < y.jump; });
    a->jumpTables.erase(std::unique(a->jumpTables.begin(), a->jumpTables.end(), [](auto& x, auto& y) { return x.jump == y.jump; }),
                        a->jumpTables.end());

    // Fonctions jamais appelées directement (rappels, lambdas, code de démarrage d'un programme sans symboles) :
    // une fonction de taille déduite est coupée à chaque début probable qu'aucun de ses sauts n'enjambe.
    {
        std::set<uint64_t> cases;
        std::vector<std::pair<uint64_t, uint64_t>> tails; // sauts sans condition (origine, destination)
        std::set<uint64_t> branched;                      // destinations de sauts conditionnels
        for (const CodeRef& r : a->refs) {
            if (r.kind == RefKind::Case) cases.insert(r.to);
            if (r.kind == RefKind::Branch) branched.insert(r.to);
            if (r.kind == RefKind::Jump) tails.emplace_back(r.from, r.to);
        }
        // Adresses de code rangées dans les données (tables virtuelles, rappels) ou chargées par le code 32 bits :
        // seulement après la fin d'un chemin, et pas les cas d'un switch.
        for (auto& [from, to] : data)
            for (uint64_t at = (from + 7) & ~7ull; at < to; at += 0x1000) {
                uint8_t page[0x1000];
                const size_t size = proc.read(at, page, std::min<uint64_t>(sizeof page, to - at)), word = is64 ? 8 : 4;
                for (size_t k = 0; k + word <= size; k += word) {
                    uint64_t value = 0;
                    std::memcpy(&value, page + k, word);
                    if (inCode(value)) pointers.insert(value);
                }
            }
        auto orphan = [&](uint64_t x) { return std::binary_search(orphans.begin(), orphans.end(), x) && !branched.count(x) && !cases.count(x); };
        std::set<uint64_t> likely; // débuts probables
        for (const uint64_t x : alignedStarts)
            if (!branched.count(x) && !cases.count(x)) likely.insert(x);
        std::set<uint64_t> sure; // ceux que leurs octets ou une adresse confirment : y sauter est un appel terminal
        for (const uint64_t x : prologues)
            if (likely.count(x)) sure.insert(x);
        for (const uint64_t x : pointers)
            if (orphan(x) && !borrowsFrame(x)) sure.insert(x);
        likely.insert(sure.begin(), sure.end());
        // Hors de toute fonction connue : elle s'étend au plus jusqu'à la suivante.
        std::vector<AnalyzedFunction> outside;
        for (const uint64_t x : sure) {
            if (a->functionAt(x)) continue;
            const auto next = std::upper_bound(a->functions.begin(), a->functions.end(), x, [](uint64_t v, auto& f) { return v < f.start; });
            uint64_t end = next != a->functions.end() ? next->start : module.end();
            for (auto& s : code)
                if (x >= s.first && x < s.second) end = std::min(end, s.second);
            if (!outside.empty() && outside.back().start + outside.back().size > x) outside.back().size = x - outside.back().start;
            outside.push_back({x, end - x, {}, {}, 0});
            guessed.insert(x);
        }
        a->functions.insert(a->functions.end(), outside.begin(), outside.end());
        std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
        // Rien n'y mène, même un saut, et elle prépare sa pile : une fonction, sauf si un switch n'a pas été compris.
        std::sort(unknownJumps.begin(), unknownJumps.end());
        std::erase_if(unknownJumps, [&](uint64_t j) { return a->jumpTableAt(j) != nullptr; });
        for (const uint64_t x : openings) {
            const AnalyzedFunction* f = a->functionAt(x);
            if (!f || !orphan(x) || std::any_of(tails.begin(), tails.end(), [x](auto& t) { return t.second == x; })) continue;
            const auto unknown = std::lower_bound(unknownJumps.begin(), unknownJumps.end(), f->start);
            if (unknown == unknownJumps.end() || *unknown >= x) sure.insert(x), likely.insert(x);
        }
        for (int pass = 0; pass < 4; ++pass) {
            // Saut d'une fonction vers l'intérieur d'une autre, là où rien d'autre ne mène : encore un début.
            for (const auto& [from, to] : tails) {
                if (!orphan(to)) continue;
                const AnalyzedFunction *here = a->functionAt(from), *there = a->functionAt(to);
                if (there && there != here && there->start != to && !borrowsFrame(to)) sure.insert(to), likely.insert(to);
            }
            std::set<uint64_t> found;
            std::vector<std::pair<uint64_t, uint64_t>> byOrigin, byTarget; // sauts internes : (origine, destination), (destination, origine)
            for (const CodeRef& r : a->refs) {
                if (r.kind != RefKind::Jump && r.kind != RefKind::Branch && r.kind != RefKind::Case) continue;
                if (r.kind == RefKind::Jump && orphan(r.to)) { // par-dessus un début certain : un appel terminal
                    const auto between = sure.upper_bound(std::min(r.from, r.to));
                    if (between != sure.end() && *between <= std::max(r.from, r.to)) {
                        if (openings.count(r.to)) found.insert(r.to);
                        continue;
                    }
                }
                byOrigin.emplace_back(r.from, r.to);
                byTarget.emplace_back(r.to, r.from);
            }
            sure.insert(found.begin(), found.end());
            likely.insert(found.begin(), found.end());
            std::sort(byOrigin.begin(), byOrigin.end());
            std::sort(byTarget.begin(), byTarget.end());
            std::vector<AnalyzedFunction> split;
            for (auto& f : a->functions) {
                if (!guessed.count(f.start)) continue;
                const uint64_t end = f.start + f.size;
                auto out = std::lower_bound(byOrigin.begin(), byOrigin.end(), std::make_pair(f.start, uint64_t(0)));
                auto in = std::upper_bound(byTarget.begin(), byTarget.end(), std::make_pair(f.start, UINT64_MAX));
                uint64_t start = f.start, reach = 0, behind = 0; // plus loin où mène un saut du morceau ; d'où l'on y revient
                for (auto it = likely.upper_bound(f.start); it != likely.end() && *it < end; ++it) {
                    const uint64_t x = *it;
                    for (; out != byOrigin.end() && out->first < x; ++out)
                        if (out->second < end) reach = std::max(reach, out->second);
                    // Un saut vers le début du morceau courant est un appel terminal (« jmp fonction »), pas une boucle.
                    for (; in != byTarget.end() && in->first < x; ++in)
                        if (in->first > start && in->second < end) behind = std::max(behind, in->second);
                    if (reach >= x || behind >= x) continue;
                    if (start == f.start) f.size = x - f.start;
                    else split.back().size = x - start;
                    split.push_back({x, end - x, {}, {}, 0});
                    start = x;
                    reach = behind = 0;
                }
            }
            if (split.empty()) break;
            a->functions.insert(a->functions.end(), split.begin(), split.end());
            std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
            for (auto& f : split) guessed.insert(f.start);
        }
        for (auto& f : a->functions)
            if (const auto w = wholeFunctions.find(f.start); w != wholeFunctions.end() && !f.named()) {
                f.name = f.shortName = w->second;
                f.deduced = true;
            }
    }

    // Taille déduite : la fonction s'arrête au premier ret (ou saut sans retour) qu'aucun de ses sauts vers l'avant
    // n'enjambe. Ce qui suit (remplissage, code jamais appelé, données ou zéros jusqu'à la fin du segment) n'est
    // pas à elle : la dernière fonction du code ne s'étend plus jusqu'au bout de la zone exécutable.
    {
        std::sort(pathEnds.begin(), pathEnds.end());
        std::vector<std::pair<uint64_t, uint64_t>> forward; // sauts vers l'avant (origine, destination), par origine
        for (const CodeRef& r : a->refs)
            if ((r.kind == RefKind::Jump || r.kind == RefKind::Branch || r.kind == RefKind::Case) && r.to > r.from) forward.emplace_back(r.from, r.to);
        std::sort(forward.begin(), forward.end());
        for (auto& f : a->functions) {
            if (!guessed.count(f.start) || !f.size) continue;
            const uint64_t limit = f.start + f.size;
            uint64_t reach = f.start; // plus loin que vise un saut de la fonction
            auto jump = std::lower_bound(forward.begin(), forward.end(), std::make_pair(f.start, uint64_t(0)));
            for (auto e = std::upper_bound(pathEnds.begin(), pathEnds.end(), f.start); e != pathEnds.end() && *e <= limit; ++e) {
                for (; jump != forward.end() && jump->first < *e; ++jump)
                    if (jump->second < limit) reach = std::max(reach, jump->second);
                if (reach < *e) {
                    f.size = *e - f.start;
                    break;
                }
            }
            // Finie par un appel qui ne revient pas : le remplissage qui la sépare de la suivante n'est pas à elle.
            const auto filler = std::lower_bound(fillers.begin(), fillers.end(), std::make_pair(f.start + f.size, uint64_t(0)));
            if (filler != fillers.begin() && std::prev(filler)->second == f.start + f.size && std::prev(filler)->first > f.start) f.size = std::prev(filler)->first - f.start;
        }
    }

    // Souche PLT (« jmp [rip+X] », parfois après endbr64) vers une case de la GOT ou de l'IAT nommée : fonction@plt.
    if (symbols)
        for (auto& f : a->functions) {
            if (f.named() || !f.size || f.size > 16) continue;
            auto stub = disassembleOne(proc, f.start);
            if (stub && (stub->mnemonic == "endbr64" || stub->mnemonic == "bnd")) stub = disassembleOne(proc, stub->end());
            if (!stub || !stub->isJump) continue;
            if (const auto slot = importSlot(*stub))
                if (const auto name = symbols->importAt(*slot)) f.name = f.shortName = *name + "@plt";
        }

    // Blocs « __finally » rangés après leur fonction, qui les appelle.
    {
        std::vector<AnalyzedFunction> blocks;
        for (const uint64_t t : finallyBlocks)
            if (const auto e = std::upper_bound(pathEnds.begin(), pathEnds.end(), t); !a->functionAt(t) && e != pathEnds.end()) blocks.push_back({t, *e - t, {}, {}, 0});
        a->functions.insert(a->functions.end(), blocks.begin(), blocks.end());
        std::sort(a->functions.begin(), a->functions.end(), [](auto& x, auto& y) { return x.start < y.start; });
    }

    std::sort(a->refs.begin(), a->refs.end(), [](const CodeRef& x, const CodeRef& y) {
        return x.to != y.to ? x.to < y.to : x.from < y.from;
    });
    a->refs.erase(std::unique(a->refs.begin(), a->refs.end(), [](auto& x, auto& y) {
                      return x.to == y.to && x.from == y.from && x.kind == y.kind;
                  }),
                  a->refs.end());
    for (auto& f : a->functions) {
        for (auto& r : a->refsTo(f.start))
            if (r.kind == RefKind::Call) ++f.callers;
    }
    // Tableaux de données : les tables de sauts en sont retirées ; taille jusqu'à la donnée désignée suivante
    // (référence du code ou autre table), la fin de la zone de données, 4 Kio au plus.
    {
        std::set<uint64_t> jumpTableAddresses;
        for (const JumpTable& j : a->jumpTables) {
            jumpTableAddresses.insert(j.table);
            if (j.indexTable) jumpTableAddresses.insert(j.indexTable);
        }
        std::set<uint64_t> marks;
        for (const CodeRef& r : a->refs)
            if (r.kind == RefKind::Read || r.kind == RefKind::Write || r.kind == RefKind::Address) marks.insert(r.to);
        for (const auto& [address, t] : dataTables) marks.insert(address);
        marks.insert(structureMarks.begin(), structureMarks.end());
        for (auto& [address, t] : dataTables) {
            if (jumpTableAddresses.count(address)) continue;
            uint64_t end = address + 4096;
            const auto rel = tableRelated.find(address);
            for (auto next = marks.upper_bound(address); next != marks.end(); ++next)
                if (rel == tableRelated.end() || !rel->second.count(*next)) { // pas une adresse du même parcours
                    end = std::min(end, *next);
                    break;
                }
            for (auto [lo, hi] : data)
                if (address >= lo && address < hi) end = std::min(end, hi);
            // Variable du programme (symbole de données avec sa taille) : sa taille fait foi.
            if (symbols)
                if (auto v = symbols->variableAt(address); v && v->offset == 0 && v->size) end = address + v->size;
            t.count = static_cast<uint32_t>(std::max<uint64_t>(1, (end - address) / t.elementSize));
            std::sort(t.users.begin(), t.users.end());
            t.users.erase(std::unique(t.users.begin(), t.users.end()), t.users.end());
            a->dataTables.push_back(std::move(t));
        }
    }
    std::sort(a->fields.begin(), a->fields.end(), [](const FieldUse& x, const FieldUse& y) {
        return x.disp != y.disp ? x.disp < y.disp : x.at < y.at;
    });

    // Adresse rangée dans les données (pointeur relogé : table virtuelle, .got, .data.rel.ro) : ses octets ne
    // forment pas une chaîne, même s'ils en ont l'air (« жەU »), et ils changent d'un lancement à l'autre.
    std::vector<std::pair<uint64_t, uint64_t>> mapped;
    if (!is64) mapped.emplace_back(module.base, module.end()); // en 32 bits, quatre lettres font presque toujours une adresse
    else
        for (const auto& r : proc.regions())
            if (r.readable) mapped.emplace_back(r.base, r.end());
    std::sort(mapped.begin(), mapped.end());
    const unsigned word = is64 ? 8 : 4;
    auto holdsPointer = [&](const uint8_t* buf, size_t size, uint64_t lo, size_t from, size_t to) {
        for (size_t w = from - (lo + from) % word; w < to && w + word <= size; w += word) {
            uint64_t v = 0;
            std::memcpy(&v, &buf[w], word);
            if (v < 0x10000) continue;
            auto r = std::upper_bound(mapped.begin(), mapped.end(), std::make_pair(v, UINT64_MAX));
            if (r != mapped.begin() && v < std::prev(r)->second) return true;
        }
        return false;
    };
    // Chaînes désignées par le code.
    std::map<uint64_t, FoundString> strings;
    for (auto& h : hints) {
        if (strings.count(h.address) || !inFileData(h.address)) continue;
        uint8_t buf[512];
        const size_t got = proc.read(h.address, buf, sizeof buf);
        size_t n = 0;
        while (n < got) {
            size_t c = buf[n] ? printableUtf8(buf + n, got - n) : 0;
            if (!c) break;
            n += c;
        }
        // Longueur passée au code (Rust) si elle est cohérente ; sinon chaîne C terminée par un zéro.
        // Un très petit nombre n'est pas une longueur si une chaîne C entière commence là : __printf_chk(2, "…").
        uint8_t previous = 1;
        if (h.length < 4 && n >= 4 && n < got && buf[n] == 0 && proc.readExact(h.address - 1, &previous, 1) && previous == 0) h.length = 0;
        size_t len = 0, stored = 0;
        if (h.length && h.length <= n) len = stored = h.length;
        else if (n >= 4 && n < got && buf[n] == 0) len = n, stored = n + 1;
        if (!len || holdsPointer(buf, got, h.address, 0, len)) continue;
        strings[h.address] = {h.address, std::string(reinterpret_cast<char*>(buf), len), false, static_cast<uint32_t>(stored)};
    }
    // Chaînes terminées par un zéro dans les données du module (C, C++, UTF-16 de Windows).
    for (auto [lo, hi] : fileData) {
        std::vector<uint8_t> buf(static_cast<size_t>(std::min<uint64_t>(hi - lo, 64ull << 20)));
        const size_t got = proc.read(lo, buf.data(), buf.size());
        size_t k = 0;
        while (k < got) {
            size_t n = 0;
            while (k + n < got && buf[k + n]) {
                size_t c = printableUtf8(&buf[k + n], got - k - n);
                if (!c) break;
                n += c;
            }
            if (n >= 5 && k + n < got && buf[k + n] == 0) {
                const uint64_t at = lo + k;
                // Littéraux Rust collés sans séparateur : on s'arrête à la prochaine chaîne désignée par
                // le code ; un bloc encore très long n'est pas une chaîne C.
                if (auto next = strings.upper_bound(at); next != strings.end() && next->first < at + n) {
                    const size_t cut = static_cast<size_t>(next->first - at);
                    if (cut >= 5 && cut <= 1024 && !strings.count(at))
                        strings[at] = {at, std::string(reinterpret_cast<char*>(&buf[k]), cut), false, static_cast<uint32_t>(cut)};
                    k += cut;
                    continue;
                }
                if (n > 1024) {
                    k += n + 1;
                    continue;
                }
                // Une chaîne Rust désignée par le code peut commencer au milieu : on garde la plus précise.
                auto it = strings.upper_bound(at);
                bool covered = false;
                if (it != strings.begin()) {
                    auto p = std::prev(it);
                    covered = at < p->first + p->second.length;
                }
                if (!covered && !holdsPointer(buf.data(), got, lo, k, k + n + 1)) strings[at] = {at, std::string(reinterpret_cast<char*>(&buf[k]), n), false, static_cast<uint32_t>(n + 1)};
                k += n + 1;
                continue;
            }
            // UTF-16 : au moins 5 caractères puis 00 00. Lettres accentuées, ponctuation, symboles (✅ ❌) et emoji
            // acceptés, mais la moitié au moins des caractères est de l'ASCII imprimable : pas de faux texte dans les données.
            auto unit = [&](size_t q) { return static_cast<uint16_t>(buf[k + 2 * q] | buf[k + 2 * q + 1] << 8); };
            auto ascii = [](uint16_t u) { return u >= 0x20 && u < 0x7F; };
            auto letter = [](uint16_t u) {
                return (u >= 0xA0 && u < 0x250) || (u >= 0x370 && u < 0x500) || (u >= 0x2000 && u < 0x2C00) || u == 0xFE0F;
            };
            if ((k & 1) == 0 && k + 1 < got && (ascii(unit(0)) || letter(unit(0)) || (unit(0) >= 0xD800 && unit(0) < 0xDC00))) {
                size_t m = 0, plain = 0;
                while (k + 2 * m + 1 < got) {
                    const uint16_t u = unit(m);
                    if (ascii(u) || letter(u)) {
                        plain += ascii(u);
                        ++m;
                    } else if (u >= 0xD800 && u < 0xDC00 && k + 2 * m + 3 < got && unit(m + 1) >= 0xDC00 && unit(m + 1) < 0xE000) {
                        m += 2;
                    } else {
                        break;
                    }
                }
                if (m >= 5 && 2 * plain >= m && k + 2 * m + 1 < got && unit(m) == 0) {
                    std::vector<uint16_t> w(m);
                    for (size_t q = 0; q < m; ++q) w[q] = unit(q);
                    const uint64_t at = lo + k;
                    if (!strings.count(at)) strings[at] = {at, utf16ToUtf8(w.data(), m), true, static_cast<uint32_t>(2 * m + 2)};
                    k += 2 * m + 2;
                    continue;
                }
            }
            k += std::max<size_t>(n, 1);
        }
    }
    a->strings.reserve(strings.size());
    for (auto& [at, s] : strings) a->strings.push_back(std::move(s));

    // Tables d'algorithmes connus, dans les données comme dans le code (anciens éditeurs de liens).
    for (auto* spans : {&data, &code})
        for (auto& [from, to] : *spans) {
            std::vector<uint8_t> buf(1 << 16);
            for (uint64_t at = from; at < to; at += buf.size() - 16) { // recouvrement : une table à cheval est vue
                const size_t got = proc.read(at, buf.data(), std::min<uint64_t>(buf.size(), to - at));
                if (got < 16) break;
                for (const DataConstant& c : kDataConstants) {
                    const uint8_t* end = buf.data() + got;
                    for (const uint8_t* p = buf.data(); (p = std::search(p, end, c.bytes, c.bytes + c.size)) != end; ++p) {
                        const uint64_t hit = at + static_cast<uint64_t>(p - buf.data());
                        // Deux segments ELF qui se partagent une page de fichier la projettent chacun : la même
                        // table apparaît alors une page plus loin, au même décalage. Seule la première compte.
                        bool twin = false;
                        for (const KnownConstant& k : a->constants) {
                            if (!k.data || k.name != c.name || k.address == hit || ((k.address ^ hit) & 0xFFF)) continue;
                            uint8_t x[64], y[64];
                            twin = twin || (proc.read(k.address, x, sizeof x) == sizeof x && proc.read(hit, y, sizeof y) == sizeof y &&
                                            std::memcmp(x, y, sizeof x) == 0);
                        }
                        if (!twin) a->constants.push_back({hit, c.name, true});
                    }
                }
                if (got < buf.size()) break;
            }
        }
    std::sort(a->constants.begin(), a->constants.end(), [](const KnownConstant& x, const KnownConstant& y) {
        return x.address != y.address ? x.address < y.address : x.name < y.name;
    });
    a->constants.erase(std::unique(a->constants.begin(), a->constants.end(),
                                   [](const KnownConstant& x, const KnownConstant& y) { return x.address == y.address; }),
                       a->constants.end());
    return a;
}

} // namespace cm
