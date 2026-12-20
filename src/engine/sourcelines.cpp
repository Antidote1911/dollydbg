#include "sourcelines.hpp"

#include "pdb.hpp"
#include "pdbvars.hpp"

#include <algorithm>
#include <tuple>
#include <cstring>
#include <fstream>
#include <functional>

#ifdef DD_HAVE_LIBDW
#include <dwarf.h>
#include <elfutils/libdw.h>
#include "debugfile.hpp"
#include "dwarfaddress.hpp"
#include <elfutils/libdwelf.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <unistd.h>
#endif

namespace cm {

struct SourceLines::ModuleLines {
    // Adresses relatives au module (déjà corrigées de l'adresse de chargement), triées.
    struct Row {
        uint64_t offset;
        uint32_t file;
        uint32_t line;
        bool stmt;
    };
    std::vector<Row> rows;
    std::vector<std::string> files;
    uint64_t base = 0;
    uint64_t size = 0;
    std::shared_ptr<const PdbData> pdb;   // PE
    std::unique_ptr<PdbVariables> pdbVars; // ouvert à la première demande
    bool pdbTried = false;
    std::unique_ptr<DwarfTypes> dwarf; // ELF ; index lu à la première demande
    bool dwarfTried = false;
    std::string path;
    DwarfTypes* dwarfTypes()
    {
        if (!dwarfTried && !pdb) dwarf = DwarfTypes::open(path);
        dwarfTried = true;
        return dwarf.get();
    }
    PdbVariables* variables()
    {
        if (!pdbTried && pdb) pdbVars = PdbVariables::open(*pdb);
        pdbTried = true;
        return pdbVars.get();
    }
};

namespace {

bool isPe(const Process& proc, uint64_t address)
{
    auto mod = proc.moduleAt(address);
    uint8_t magic[2] = {};
    return mod && proc.read(mod->base, magic, 2) == 2 && magic[0] == 'M' && magic[1] == 'Z';
}

// Prologue 32 bits « push ebp ; mov ebp, esp ; push… ; and esp, -N » : place du cadre aligné par rapport à la pile à
// l'entrée, celle-ci supposée alignée ; 0 si la pile n'est pas réalignée.
int64_t realignedFrame(const Process& proc, uint64_t start)
{
    uint8_t b[24] = {};
    proc.read(start, b, sizeof b);
    size_t i = 0;
    if (b[0] != 0x55 || !((b[1] == 0x89 && b[2] == 0xE5) || (b[1] == 0x8B && b[2] == 0xEC))) return 0;
    int64_t used = 4;
    for (i = 3; i < 8 && b[i] >= 0x50 && b[i] <= 0x57; ++i) used += 4;
    if (b[i] != 0x83 || b[i + 1] != 0xE4) return 0;
    const int64_t align = -static_cast<int64_t>(static_cast<int8_t>(b[i + 2]));
    return align > 0 ? -((used + align - 1) / align * align) : 0;
}

// Registres de l'appelant d'après les tables de déroulement d'un PE 64 bits (.pdata, .xdata), lues en mémoire.
// Numéros DWARF en entrée et en sortie.
std::optional<SourceLines::RegisterSet> unwindPe(const Process& proc, uint64_t pc, const std::function<std::optional<uint64_t>(int)>& reg)
{
    const auto mod = proc.moduleAt(pc);
    const uint64_t base = mod->base;
    auto u = [&](uint64_t a, size_t n) -> uint64_t {
        uint64_t v = 0;
        return proc.readExact(a, &v, n) ? v : 0;
    };
    const uint64_t opt = base + u(base + 0x3C, 4) + 24;
    if (u(opt, 2) != 0x20B) return std::nullopt;
    const uint64_t table = base + u(opt + 112 + 3 * 8, 4);
    const uint64_t count = std::min<uint64_t>(u(opt + 112 + 3 * 8 + 4, 4) / 12, 1u << 22);
    struct Entry {
        uint32_t begin, end, info;
    };
    static const int dwarf[16] = {0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15}; // ordre Windows → DWARF
    std::array<std::optional<uint64_t>, 16> r{}; // ordre Windows : rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8…
    for (size_t i = 0; i < 16; ++i) r[i] = reg(dwarf[i]);
    if (!r[4]) return std::nullopt;
    uint64_t sp = *r[4], rip = 0;
    auto load = [&](uint64_t a) -> std::optional<uint64_t> {
        uint64_t v = 0;
        return proc.readExact(a, &v, 8) ? std::optional<uint64_t>(v) : std::nullopt;
    };
    const uint32_t rva = static_cast<uint32_t>(pc - base);
    Entry e{};
    bool found = false;
    for (uint64_t lo = 0, hi = count; lo < hi && !found;) {
        const uint64_t mid = (lo + hi) / 2;
        if (!proc.readExact(table + mid * 12, &e, 12)) return std::nullopt;
        if (rva < e.begin) hi = mid;
        else if (rva >= e.end) lo = mid + 1;
        else found = true;
    }
    // Épilogue : « add rsp, n » ou « lea rsp, [rbp + n] », des pop, puis ret ou saut hors de la fonction. La pile est
    // déjà en partie défaite : on exécute ce qui reste.
    auto epilogue = [&]() -> bool {
        uint8_t b[48] = {};
        if (proc.read(pc, b, sizeof b) < 16) return false;
        auto regs = r;
        uint64_t s = sp;
        size_t i = 0;
        auto imm = [&](size_t at, bool wide) -> int64_t {
            int32_t v = static_cast<int8_t>(b[at]);
            if (wide) std::memcpy(&v, b + at, 4);
            return v;
        };
        if (b[0] == 0x48 && (b[1] == 0x83 || b[1] == 0x81) && b[2] == 0xC4) {
            s += static_cast<uint64_t>(imm(3, b[1] == 0x81));
            i = b[1] == 0x81 ? 7 : 4;
        } else if (b[0] == 0x48 && b[1] == 0x8D && (b[2] == 0x65 || b[2] == 0xA5) && r[5]) {
            s = *r[5] + static_cast<uint64_t>(imm(3, b[2] == 0xA5));
            i = b[2] == 0xA5 ? 7 : 4;
        }
        while (i + 8 < sizeof b) {
            const bool high = b[i] == 0x41;
            const uint8_t op = b[i + high];
            if (op < 0x58 || op > 0x5F) break;
            regs[size_t(op - 0x58) + (high ? 8 : 0)] = load(s);
            s += 8;
            i += high ? 2 : 1;
        }
        bool leaves = b[i] == 0xC3 || b[i] == 0xC2 || (b[i] == 0xF3 && b[i + 1] == 0xC3);
        if (b[i] == 0xE9 || b[i] == 0xEB) {
            const uint64_t to = rva + i + (b[i] == 0xE9 ? 5 : 2) + static_cast<uint64_t>(imm(i + 1, b[i] == 0xE9));
            leaves = to < e.begin || to >= e.end;
        }
        if (!leaves) return false;
        r = regs;
        sp = s;
        return true;
    };
    bool done = !found || epilogue(); // absente des tables : fonction feuille, rien à défaire
    bool first = true;
    for (int chain = 0; !done && chain < 32; ++chain) {
        uint8_t head[4] = {};
        uint16_t codes[256] = {};
        if (!proc.readExact(base + e.info, head, 4) || !proc.readExact(base + e.info + 4, codes, head[2] * size_t(2))) return std::nullopt;
        const uint32_t inside = first ? rva - e.begin : UINT32_MAX; // prologue : opérations déjà exécutées seulement
        const size_t frameReg = head[3] & 15;
        const uint64_t frameOffset = uint64_t(head[3] >> 4) * 16;
        auto active = [&](size_t i) { return (codes[i] & 0xFF) <= inside; };
        auto slots = [&](size_t i) -> size_t {
            const int op = (codes[i] >> 8) & 15, info = codes[i] >> 12;
            switch (op) {
            case 1: return info ? 3 : 2;
            case 4: case 6: case 8: return 2;
            case 5: case 9: return 3;
            default: return 1;
            }
        };
        // Registres rangés par mov : relatifs au registre de cadre s'il est déjà établi.
        uint64_t saveBase = sp;
        if (frameReg)
            for (size_t i = 0; i < head[2]; i += slots(i))
                if (((codes[i] >> 8) & 15) == 3 && active(i) && r[frameReg]) saveBase = *r[frameReg] - frameOffset;
        if (frameReg && !first && r[frameReg]) saveBase = *r[frameReg] - frameOffset;
        for (size_t i = 0; i < head[2]; i += slots(i)) {
            if (i + slots(i) > head[2]) return std::nullopt;
            if (!active(i)) continue;
            const size_t info = codes[i] >> 12;
            const uint64_t next = i + 1 < 256 ? codes[i + 1] : 0;
            const uint64_t far = i + 2 < 256 ? next | (uint64_t(codes[i + 2]) << 16) : 0;
            switch ((codes[i] >> 8) & 15) {
            case 0: r[info] = load(sp); sp += 8; break;
            case 1: sp += info ? far : next * 8; break;
            case 2: sp += info * 8 + 8; break;
            case 3:
                if (!r[frameReg]) return std::nullopt;
                sp = *r[frameReg] - frameOffset;
                break;
            case 4: r[info] = load(saveBase + next * 8); break;
            case 5: r[info] = load(saveBase + far); break;
            case 6: case 8: case 9: break; // épilogue (version 2), registres xmm
            default: return std::nullopt; // cadre d'interruption
            }
        }
        if (!(head[0] >> 3 & 4)) break;
        if (!proc.readExact(base + e.info + 4 + ((head[2] + 1) & ~1) * 2, &e, 12)) return std::nullopt; // suite
        first = false;
    }
    const auto ret = load(sp);
    if (!ret) return std::nullopt;
    rip = *ret;
    SourceLines::RegisterSet out{};
    for (const size_t i : {3, 5, 6, 7, 12, 13, 14, 15}) out[size_t(dwarf[i])] = r[i]; // préservés par l'ABI Windows
    out[7] = sp + 8;
    out[16] = rip;
    return out;
}

// Pile à l'entrée de la fonction moins rsp, et moins rbp s'il sert de cadre, une fois le prologue passé (tables de
// déroulement d'un PE 64 bits). Sans entrée dans les tables, la fonction ne touche pas à la pile.
std::pair<std::optional<int64_t>, std::optional<int64_t>> frameOffsets(const Process& proc, uint64_t base, uint32_t rva)
{
    auto u = [&](uint64_t a, size_t n) -> uint64_t {
        uint64_t v = 0;
        return proc.readExact(a, &v, n) ? v : 0;
    };
    const uint64_t opt = base + u(base + 0x3C, 4) + 24;
    if (u(opt, 2) != 0x20B) return {};
    const uint64_t table = base + u(opt + 112 + 3 * 8, 4);
    uint64_t lo = 0, hi = std::min<uint64_t>(u(opt + 112 + 3 * 8 + 4, 4) / 12, 1u << 22), info = 0;
    while (lo < hi && !info) {
        const uint64_t mid = (lo + hi) / 2, begin = u(table + mid * 12, 4);
        if (rva < begin) hi = mid;
        else if (rva > begin) lo = mid + 1;
        else info = base + u(table + mid * 12 + 8, 4);
    }
    if (!info) return {0, std::nullopt};
    uint8_t head[4] = {};
    uint16_t codes[256] = {};
    if (!proc.readExact(info, head, 4) || (head[2] && !proc.readExact(info + 4, codes, head[2] * 2u))) return {};
    int64_t stack = 0;
    std::optional<int64_t> before; // pile prise après que rbp a été fixé
    for (size_t i = 0; i < head[2]; ++i) { // de la dernière opération du prologue à la première
        const unsigned op = codes[i] >> 8 & 15, arg = codes[i] >> 12;
        auto wide = [&](size_t at) { return at < 256 ? int64_t(codes[at]) : 0; };
        if (op == 0) stack += 8;
        else if (op == 1 && arg == 0) stack += wide(++i) * 8;
        else if (op == 1) stack += wide(i + 1) | wide(i + 2) << 16, i += 2;
        else if (op == 2) stack += arg * 8 + 8;
        else if (op == 3) before = stack;
        else if (op == 4 || op == 6 || op == 8) ++i;
        else if (op == 5 || op == 9) i += 2;
        else return {};
    }
    if (!before || (head[3] & 15) != 5) return {stack, std::nullopt};
    return {stack, stack - *before - int64_t(head[3] >> 4) * 16};
}

// Appelant d'une fonction 32 bits : à son entrée, ou si son cadre est classique (push ebp ; mov ebp, esp).
std::optional<SourceLines::RegisterSet> unwindEbp(const Process& proc, uint64_t pc, uint64_t start, const std::function<std::optional<uint64_t>(int)>& reg)
{
    uint8_t head[3] = {}, now = 0;
    const auto sp = reg(7), bp = reg(6);
    if (!sp || !proc.readExact(start, head, 3) || !proc.readExact(pc, &now, 1)) return std::nullopt;
    const bool classic = head[0] == 0x55 && ((head[1] == 0x89 && head[2] == 0xE5) || (head[1] == 0x8B && head[2] == 0xEC));
    SourceLines::RegisterSet out{};
    uint64_t slot = 0; // emplacement de l'adresse de retour
    auto word = [&](uint64_t a) -> std::optional<uint64_t> {
        uint32_t v = 0;
        return proc.readExact(a, &v, 4) ? std::optional<uint64_t>(v) : std::nullopt;
    };
    if (pc == start || (classic && (now == 0xC3 || now == 0xC2))) {
        slot = *sp;
        out[6] = bp;
    } else if (!classic) {
        return std::nullopt;
    } else if (pc == start + 1) {
        slot = *sp + 4;
        out[6] = word(*sp);
    } else if (bp) {
        slot = *bp + 4;
        out[6] = word(*bp);
    }
    out[16] = slot ? word(slot) : std::nullopt;
    if (!out[16]) return std::nullopt;
    out[7] = slot + 4;
    if (pc == start)
        for (const size_t i : {3, 4, 5}) out[i] = reg(int(i)); // ebx, esi, edi : pas encore touchés
    return out;
}

#ifdef DD_HAVE_LIBDW
// Clang peut omettre .debug_aranges. Les versions anciennes de libdw ne cherchent alors
// pas dans les plages des unités de compilation, même si les portées DWARF sont complètes.
bool compilationUnitAt(Dwarf* dw, Dwarf_Addr pc, Dwarf_Die& cu)
{
    if (dwarf_addrdie(dw, pc, &cu)) return true;
    Dwarf_Off off = 0, next = 0;
    size_t header = 0;
    while (dwarf_nextcu(dw, off, &next, &header, nullptr, nullptr, nullptr) == 0 && next > off) {
        if (dwarf_offdie(dw, off + header, &cu) && dwarf_haspc(&cu, pc) == 1) return true;
        off = next;
    }
    return false;
}

// Lit la table des lignes d'un fichier ELF ou d'un programme MinGW (ou de son fichier de débogage séparé).
bool loadLines(const std::string& path, SourceLines::ModuleLines& out, int depth = 0)
{
    DebugFile file(path);
    const auto low = file.low();
    bool ok = false;
    Dwarf* dw = file.dwarf();
    if (dw && low) {
        std::map<std::string, uint32_t> fileIds;
        Dwarf_Off off = 0, next = 0;
        size_t hsize = 0;
        while (dwarf_nextcu(dw, off, &next, &hsize, nullptr, nullptr, nullptr) == 0) {
            Dwarf_Die cu;
            if (dwarf_offdie(dw, off + hsize, &cu)) {
                Dwarf_Lines* lines = nullptr;
                size_t count = 0;
                if (dwarf_getsrclines(&cu, &lines, &count) == 0)
                    for (size_t i = 0; i < count; ++i) {
                        Dwarf_Line* l = dwarf_onesrcline(lines, i);
                        Dwarf_Addr a = 0;
                        int ln = 0;
                        bool stmt = false, end = false;
                        if (!l || dwarf_lineaddr(l, &a) != 0 || dwarf_lineno(l, &ln) != 0) continue;
                        dwarf_lineendsequence(l, &end);
                        dwarf_linebeginstatement(l, &stmt);
                        const char* f = dwarf_linesrc(l, nullptr, nullptr);
                        if (!f || a < *low) continue;
                        auto [it, added] = fileIds.emplace(f, uint32_t(out.files.size()));
                        if (added) out.files.push_back(f);
                        // Fin de séquence : ligne 0 (aucune ligne au-delà jusqu'à la séquence suivante).
                        out.rows.push_back({a - *low, it->second, end ? 0u : uint32_t(ln), stmt && !end});
                    }
            }
            off = next;
        }
        ok = !out.rows.empty();
    }
    // Pas de lignes : fichier de débogage séparé, par identifiant de build.
    if (!ok && depth == 0)
        if (const std::string separate = file.separateFile(); !separate.empty()) ok = loadLines(separate, out, 1);
    return ok;
}

// Type écrit comme en C, en suivant DW_AT_type.
std::string typeName(Dwarf_Die* die, int depth = 0)
{
    Dwarf_Attribute a;
    Dwarf_Die inner;
    const bool hasInner = dwarf_attr_integrate(die, DW_AT_type, &a) && dwarf_formref_die(&a, &inner);
    auto innerName = [&] { return hasInner && depth < 8 ? typeName(&inner, depth + 1) : std::string("void"); };
    const char* name = dwarf_diename(die);
    switch (dwarf_tag(die)) {
    case DW_TAG_pointer_type: return innerName() + "*";
    case DW_TAG_reference_type: return innerName() + "&";
    case DW_TAG_const_type: return "const " + innerName();
    case DW_TAG_volatile_type: return "volatile " + innerName();
    case DW_TAG_array_type: {
        std::string dims;
        Dwarf_Die child;
        if (dwarf_child(die, &child) == 0)
            do {
                if (dwarf_tag(&child) != DW_TAG_subrange_type) continue;
                Dwarf_Word n = 0;
                Dwarf_Attribute c;
                if (dwarf_attr_integrate(&child, DW_AT_count, &c)) dwarf_formudata(&c, &n);
                else if (dwarf_attr_integrate(&child, DW_AT_upper_bound, &c) && dwarf_formudata(&c, &n) == 0) ++n;
                dims += n ? "[" + std::to_string(n) + "]" : std::string("[]");
            } while (dwarf_siblingof(&child, &child) == 0);
        return innerName() + dims;
    }
    case DW_TAG_structure_type: return std::string("struct ") + (name ? name : "{…}");
    case DW_TAG_class_type: return std::string("class ") + (name ? name : "{…}");
    case DW_TAG_union_type: return std::string("union ") + (name ? name : "{…}");
    case DW_TAG_enumeration_type: return std::string("enum ") + (name ? name : "");
    default: return name ? name : "?";
    }
}

// Type sans typedef / const / volatile.
Dwarf_Die* coreType(Dwarf_Die* die, Dwarf_Die* out)
{
    *out = *die;
    for (int i = 0; i < 8; ++i) {
        const int tag = dwarf_tag(out);
        if (tag != DW_TAG_typedef && tag != DW_TAG_const_type && tag != DW_TAG_volatile_type) return out;
        Dwarf_Attribute a;
        if (!dwarf_attr_integrate(out, DW_AT_type, &a) || !dwarf_formref_die(&a, out)) return nullptr;
    }
    return nullptr;
}

// Garder les bits de la constante. Le type de la variable détermine le signe à l'affichage.
std::optional<uint64_t> integerConstant(Dwarf_Die* die)
{
    Dwarf_Attribute attr;
    if (!dwarf_attr_integrate(die, DW_AT_const_value, &attr)) return std::nullopt;
    Dwarf_Word u;
    Dwarf_Sword s;
    if (dwarf_whatform(&attr) != DW_FORM_sdata && dwarf_formudata(&attr, &u) == 0) return u;
    if (dwarf_formsdata(&attr, &s) == 0) return static_cast<uint64_t>(s);
    return std::nullopt;
}

// Genre, taille (d'un élément) et nombre d'éléments d'une valeur de ce type ; membres d'une structure.
thread_local int fieldsDepth = 0; // membres relevés sur un seul niveau
void describeType(Dwarf_Die* type, SourceVariable& v)
{
    Dwarf_Die core;
    if (!coreType(type, &core)) return;
    Dwarf_Attribute a;
    Dwarf_Word enc = 0;
    switch (dwarf_tag(&core)) {
    case DW_TAG_base_type: {
        const int size = dwarf_bytesize(&core);
        v.size = size > 0 ? uint32_t(size) : 0;
        if (dwarf_attr_integrate(&core, DW_AT_encoding, &a)) dwarf_formudata(&a, &enc);
        v.kind = enc == DW_ATE_float ? SourceVariable::Kind::Float
               : enc == DW_ATE_boolean ? SourceVariable::Kind::Bool
               : enc == DW_ATE_signed || enc == DW_ATE_signed_char ? SourceVariable::Kind::Signed
               : enc == DW_ATE_unsigned || enc == DW_ATE_unsigned_char ? SourceVariable::Kind::Unsigned
               : SourceVariable::Kind::Other;
        break;
    }
    case DW_TAG_enumeration_type: {
        const int size = dwarf_bytesize(&core);
        Dwarf_Die underlying, base;
        if (dwarf_attr_integrate(&core, DW_AT_type, &a) && dwarf_formref_die(&a, &underlying) && coreType(&underlying, &base)) {
            if (size <= 0 && dwarf_bytesize(&base) > 0) v.size = uint32_t(dwarf_bytesize(&base));
            if (dwarf_attr_integrate(&base, DW_AT_encoding, &a)) dwarf_formudata(&a, &enc);
        }
        if (dwarf_attr_integrate(&core, DW_AT_encoding, &a)) dwarf_formudata(&a, &enc);
        if (size > 0) v.size = uint32_t(size);
        if (!v.size) v.size = 4;
        v.kind = enc == DW_ATE_unsigned || enc == DW_ATE_unsigned_char ? SourceVariable::Kind::Unsigned : SourceVariable::Kind::Signed;
        Dwarf_Die item;
        if (dwarf_child(&core, &item) == 0)
            do {
                if (dwarf_tag(&item) != DW_TAG_enumerator) continue;
                const char* name = dwarf_diename(&item);
                if (auto value = integerConstant(&item); value && name) v.enumerators.emplace_back(*value, name);
            } while (v.enumerators.size() < 256 && dwarf_siblingof(&item, &item) == 0);
        break;
    }
    case DW_TAG_pointer_type:
    case DW_TAG_reference_type:
    case DW_TAG_rvalue_reference_type: {
        const int size = dwarf_bytesize(&core);
        Dwarf_Die cu;
        uint8_t word = 8;
        dwarf_diecu(&core, &cu, &word, nullptr); // 4 dans un programme 32 bits
        v.size = size > 0 ? uint32_t(size) : word;
        v.kind = SourceVariable::Kind::Pointer;
        Dwarf_Die pointee, pc;
        if (dwarf_attr_integrate(&core, DW_AT_type, &a) && dwarf_formref_die(&a, &pointee) && coreType(&pointee, &pc) &&
            dwarf_tag(&pc) == DW_TAG_base_type && dwarf_bytesize(&pc) == 1) {
            Dwarf_Attribute e;
            if (dwarf_attr_integrate(&pc, DW_AT_encoding, &e)) dwarf_formudata(&e, &enc);
            if (enc == DW_ATE_signed_char || enc == DW_ATE_unsigned_char) v.kind = SourceVariable::Kind::CharPointer;
        }
        // Pointeur vers une structure : ses membres, pour montrer la structure pointée.
        if (fieldsDepth == 0 && dwarf_attr_integrate(&core, DW_AT_type, &a) && dwarf_formref_die(&a, &pointee) && coreType(&pointee, &pc)) {
            const int tag = dwarf_tag(&pc);
            if (tag == DW_TAG_structure_type || tag == DW_TAG_class_type || tag == DW_TAG_union_type) {
                SourceVariable target;
                describeType(&pc, target);
                v.fields = std::move(target.fields);
            }
        }
        break;
    }
    case DW_TAG_array_type: {
        Dwarf_Die element;
        Dwarf_Word total = 0;
        if (dwarf_attr_integrate(&core, DW_AT_type, &a) && dwarf_formref_die(&a, &element)) {
            SourceVariable e;
            describeType(&element, e);
            if (e.count == 0 && e.size && dwarf_aggregate_size(&core, &total) == 0) {
                v.kind = e.kind;
                v.size = e.size;
                v.count = uint32_t(total / e.size);
                v.enumerators = std::move(e.enumerators);
            }
        }
        break;
    }
    default: {
        Dwarf_Word size = 0;
        if (dwarf_aggregate_size(&core, &size) == 0) v.size = uint32_t(size);
        const int tag = dwarf_tag(&core);
        if (fieldsDepth == 0 && (tag == DW_TAG_structure_type || tag == DW_TAG_class_type || tag == DW_TAG_union_type)) {
            Dwarf_Die child;
            if (dwarf_child(&core, &child) == 0)
                do {
                    if (dwarf_tag(&child) != DW_TAG_member || v.fields.size() >= 64) continue;
                    const char* name = dwarf_diename(&child);
                    Dwarf_Word offset = 0;
                    Dwarf_Attribute m;
                    if (dwarf_attr_integrate(&child, DW_AT_data_member_location, &m) && dwarf_formudata(&m, &offset) != 0) continue;
                    Dwarf_Die ft;
                    if (!dwarf_attr_integrate(&child, DW_AT_type, &m) || !dwarf_formref_die(&m, &ft)) continue;
                    SourceVariable f;
                    ++fieldsDepth;
                    describeType(&ft, f);
                    --fieldsDepth;
                    SourceVariable::Field field{name ? name : "", typeName(&ft), static_cast<uint32_t>(offset), f.kind, f.size, f.count};
                    field.enumerators = std::move(f.enumerators);
                    if (dwarfBitField(&child, &ft, field.offset, field.size, field.bits)) v.fields.push_back(std::move(field));
                } while (dwarf_siblingof(&child, &child) == 0);
        }
        break;
    }
    }
}

// Le DWARF des programmes 32 bits a ses propres numéros de registres (4 = esp, 5 = ebp, 8 = eip). Tout le reste de
// DollyDbg suit ceux du x86-64 (6 = rbp, 7 = rsp, 16 = rip). -1 : registre absent (drapeaux, pile flottante).
int fromI386(int reg)
{
    if (reg >= 21 && reg <= 28) return 17 + reg - 21; // xmm0…xmm7
    static constexpr int map[] = {0, 2, 1, 3, 7, 6, 4, 5, 16};
    return reg >= 0 && reg < 9 ? map[reg] : -1;
}
int toI386(int reg)
{
    for (int i = 0; i < 9; ++i)
        if (fromI386(i) == reg) return i;
    return -1;
}
// Expression dont les registres sont ceux de l'i386 ; vidée s'il en manque un.
void fromI386(std::vector<std::pair<uint8_t, uint64_t>>& expr)
{
    for (auto& [atom, number] : expr)
        for (const int first : {int(DW_OP_reg0), int(DW_OP_breg0)})
            if (atom >= first && atom <= first + 15) {
                const int reg = fromI386(atom - first);
                if (reg < 0 || reg > 15) return expr.clear();
                atom = uint8_t(first + reg);
                break;
            }
}

int locationRegister(const Dwarf_Op& op)
{
    if (op.atom >= DW_OP_reg0 && op.atom <= DW_OP_reg31) return op.atom - DW_OP_reg0;
    if (op.atom == DW_OP_regx && op.number <= 32) return int(op.number);
    return -1;
}

// Emplacement d'une variable à 'pc' (listes de localisation comprises) : une opération (programme non
// optimisé), ou les formes courantes des programmes optimisés : registre + décalage, valeur calculée
// (… DW_OP_stack_value), constante, variable en plusieurs registres (DW_OP_piece).
void locate(Dwarf_Die* die, Dwarf_Addr pc, uint64_t loadBias, SourceVariable& v)
{
    Dwarf_Attribute a;
    Dwarf_Op* ops = nullptr;
    size_t len = 0;
    if (!dwarf_attr_integrate(die, DW_AT_location, &a)) {
        // Une constante optimisée peut n'avoir ni emplacement ni registre, même dans un appelant.
        if (!v.count && v.size && v.size <= 8 && (v.kind == SourceVariable::Kind::Signed ||
            v.kind == SourceVariable::Kind::Unsigned || v.kind == SourceVariable::Kind::Bool)) {
            if (auto value = integerConstant(die)) {
                v.where = SourceVariable::Where::Constant;
                v.address = *value;
            }
        }
        return;
    }
    if (dwarf_getlocation_addr(&a, pc, &ops, &len, 1) != 1 || len == 0) return;
    if (ops[len - 1].atom == DW_OP_piece) {
        uint32_t at = 0;
        for (size_t i = 0; i < len;) {
            // Un morceau sans emplacement peut décrire du remplissage. Ne jamais inventer un champ manquant.
            int reg = -1;
            if (ops[i].atom != DW_OP_piece) {
                reg = locationRegister(ops[i++]);
                if (reg < 0) return;
            }
            if (i == len || ops[i].atom != DW_OP_piece || !ops[i].number || ops[i].number > 4096 - at) return;
            const auto bytes = uint32_t(ops[i++].number);
            if (reg >= 0) v.pieces.push_back({at, bytes, reg});
            at += bytes;
        }
        if (!v.pieces.empty()) v.where = SourceVariable::Where::Pieces;
        return;
    }
    const bool stackValue = len >= 2 && ops[len - 1].atom == DW_OP_stack_value;
    if (stackValue && len > 2) {
        // Calcul plus long (« rdx * 4 + 1 ») : gardé pour être évalué avec les registres de l'arrêt.
        v.where = SourceVariable::Where::Computed;
        for (size_t i = 0; i + 1 < len; ++i) v.expr.emplace_back(ops[i].atom, ops[i].number);
        return;
    }
    if (stackValue) {
        const Dwarf_Op& op = ops[0];
        // entry_value(regN) : le sous-bloc, lu comme une expression par libdw, doit être un seul DW_OP_regN.
        if (op.atom == DW_OP_entry_value || op.atom == DW_OP_GNU_entry_value) {
            Dwarf_Attribute sub;
            Dwarf_Op* subOps = nullptr;
            size_t subLen = 0;
            if (dwarf_getlocation_attr(&a, &ops[0], &sub) == 0 && dwarf_getlocation(&sub, &subOps, &subLen) == 0 && subLen == 1 &&
                subOps[0].atom >= DW_OP_reg0 && subOps[0].atom <= DW_OP_reg15) {
                v.where = SourceVariable::Where::EntryValue;
                v.reg = subOps[0].atom - DW_OP_reg0;
            }
            return;
        }
        if (op.atom >= DW_OP_lit0 && op.atom <= DW_OP_lit31) {
            v.where = SourceVariable::Where::Constant;
            v.address = op.atom - DW_OP_lit0;
        } else if (op.atom == DW_OP_constu || op.atom == DW_OP_consts || (op.atom >= DW_OP_const1u && op.atom <= DW_OP_const8s)) {
            v.where = SourceVariable::Where::Constant;
            v.address = op.number;
        } else if (op.atom >= DW_OP_breg0 && op.atom <= DW_OP_breg15) {
            v.where = SourceVariable::Where::RegisterValue;
            v.reg = op.atom - DW_OP_breg0;
            v.offset = int64_t(op.number);
        }
        return;
    }
    if (len != 1) return;
    const Dwarf_Op& op = ops[0];
    if (op.atom >= DW_OP_breg0 && op.atom <= DW_OP_breg15) {
        v.where = SourceVariable::Where::RegisterMemory;
        v.reg = op.atom - DW_OP_breg0;
        v.offset = int64_t(op.number);
        return;
    }
    if (op.atom == DW_OP_fbreg) {
        v.where = SourceVariable::Where::FrameBase;
        v.offset = int64_t(op.number);
    } else if (const int reg = locationRegister(op); reg >= 0) {
        v.where = SourceVariable::Where::Register;
        v.reg = reg;
    } else if (const auto address = dwarfAddress(&a, op)) {
        v.where = SourceVariable::Where::Static;
        v.address = *address + loadBias;
    }
}

// Ouvre le DWARF du fichier (ou de son fichier séparé) et appelle fn(dw, plus basse adresse chargée).
template <typename Fn> bool withDwarf(const std::string& path, Fn&& fn, int depth = 0)
{
    DebugFile file(path);
    if (Dwarf* dw = file.dwarf(); dw && file.low() && fn(dw, *file.low())) return true;
    const std::string separate = depth == 0 ? file.separateFile() : std::string();
    return !separate.empty() && withDwarf(separate, fn, 1);
}
#endif

} // namespace

std::optional<uint64_t> evaluateExpr(const std::vector<std::pair<uint8_t, uint64_t>>& expr,
                                     const std::function<std::optional<uint64_t>(int)>& reg)
{
#ifdef DD_HAVE_LIBDW
    std::vector<uint64_t> st;
    auto pop = [&]() -> std::optional<uint64_t> {
        if (st.empty()) return std::nullopt;
        const uint64_t x = st.back();
        st.pop_back();
        return x;
    };
    for (auto [op, n] : expr) {
        if (op >= DW_OP_lit0 && op <= DW_OP_lit31) st.push_back(op - DW_OP_lit0);
        else if (op == DW_OP_constu || op == DW_OP_consts || (op >= DW_OP_const1u && op <= DW_OP_const8s)) st.push_back(n);
        else if (op >= DW_OP_breg0 && op <= DW_OP_breg15) {
            auto r = reg(op - DW_OP_breg0);
            if (!r) return std::nullopt;
            st.push_back(*r + n);
        } else if (op >= DW_OP_reg0 && op <= DW_OP_reg15) {
            auto r = reg(op - DW_OP_reg0);
            if (!r) return std::nullopt;
            st.push_back(*r);
        } else if (op == DW_OP_plus_uconst) {
            auto a = pop();
            if (!a) return std::nullopt;
            st.push_back(*a + n);
        } else if (op == DW_OP_neg || op == DW_OP_not) {
            auto a = pop();
            if (!a) return std::nullopt;
            st.push_back(op == DW_OP_neg ? ~*a + 1 : ~*a);
        } else if (op == DW_OP_dup) {
            if (st.empty()) return std::nullopt;
            st.push_back(st.back());
        } else if (op == DW_OP_plus || op == DW_OP_minus || op == DW_OP_mul || op == DW_OP_and || op == DW_OP_or ||
                   op == DW_OP_xor || op == DW_OP_shl || op == DW_OP_shr || op == DW_OP_shra) {
            auto b = pop(), a = pop();
            if (!a || !b) return std::nullopt;
            uint64_t x = 0;
            switch (op) {
            case DW_OP_plus: x = *a + *b; break;
            case DW_OP_minus: x = *a - *b; break;
            case DW_OP_mul: x = *a * *b; break;
            case DW_OP_and: x = *a & *b; break;
            case DW_OP_or: x = *a | *b; break;
            case DW_OP_xor: x = *a ^ *b; break;
            case DW_OP_shl: x = *b < 64 ? *a << *b : 0; break;
            case DW_OP_shr: x = *b < 64 ? *a >> *b : 0; break;
            default: x = *b < 64 ? static_cast<uint64_t>(static_cast<int64_t>(*a) >> *b) : 0; break;
            }
            st.push_back(x);
        } else {
            return std::nullopt; // entry_value, deref, piece… : non compris
        }
    }
    return st.empty() ? std::nullopt : std::optional<uint64_t>(st.back());
#else
    (void)expr;
    (void)reg;
    return std::nullopt;
#endif
}

std::optional<SourceVariable> SourceLines::typeLayout(uint64_t address, const std::string& name)
{
    if (isPe(proc_, address)) {
        std::lock_guard lock(mtx_);
        ModuleLines* m = moduleFor(address);
        if (m && m->pdb) {
            PdbVariables* vars = m->variables();
            return vars ? vars->layout(name) : std::nullopt;
        }
    }
#ifdef DD_HAVE_LIBDW
    auto mod = proc_.moduleAt(address);
    if (!mod || mod->path.empty() || name.empty()) return std::nullopt;
    std::string want = name;
    for (const char* prefix : {"struct ", "class ", "union "})
        if (want.rfind(prefix, 0) == 0) want = want.substr(std::strlen(prefix));
    std::optional<SourceVariable> result;
    withDwarf(mod->path, [&](Dwarf* dw, uint64_t) {
        Dwarf_Off off = 0, next = 0;
        size_t headerSize = 0;
        while (!result && dwarf_nextcu(dw, off, &next, &headerSize, nullptr, nullptr, nullptr) == 0) {
            Dwarf_Die cu;
            if (dwarf_offdie(dw, off + headerSize, &cu)) {
                // Types au premier niveau de l'unité et dans les espaces de noms.
                std::function<void(Dwarf_Die*, int)> walk = [&](Dwarf_Die* parent, int depth) {
                    Dwarf_Die child;
                    if (result || depth > 4 || dwarf_child(parent, &child) != 0) return;
                    do {
                        const int tag = dwarf_tag(&child);
                        if (tag == DW_TAG_namespace) {
                            walk(&child, depth + 1);
                        } else if ((tag == DW_TAG_structure_type || tag == DW_TAG_class_type || tag == DW_TAG_union_type ||
                                    tag == DW_TAG_typedef) &&
                                   !dwarf_hasattr(&child, DW_AT_declaration)) {
                            const char* n = dwarf_diename(&child);
                            if (!n || want != n) continue;
                            SourceVariable v;
                            v.name = n;
                            v.type = typeName(&child);
                            describeType(&child, v);
                            if (v.fields.empty() && tag == DW_TAG_typedef) continue; // typedef d'un type simple
                            result = std::move(v);
                        }
                        if (result) return;
                    } while (dwarf_siblingof(&child, &child) == 0);
                };
                walk(&cu, 0);
            }
            off = next;
        }
        return result.has_value();
    });
    return result;
#else
    (void)address;
    (void)name;
    return std::nullopt;
#endif
}

std::optional<std::vector<std::pair<uint8_t, uint64_t>>> SourceLines::callSiteValue(uint64_t returnAddress, int reg)
{
#ifdef DD_HAVE_LIBDW
    auto mod = proc_.moduleAt(returnAddress);
    if (!mod || mod->path.empty()) return std::nullopt;
    std::optional<std::vector<std::pair<uint8_t, uint64_t>>> result;
    const bool is32 = !proc_.codeIs64(returnAddress);
    if (is32 && (reg = toI386(reg)) < 0) return std::nullopt;
    withDwarf(mod->path, [&](Dwarf* dw, uint64_t low) {
        const Dwarf_Addr pc = returnAddress - mod->base + low;
        Dwarf_Die cu;
        if (!compilationUnitAt(dw, pc - 1, cu)) return false;
        Dwarf_Die* scopes = nullptr;
        const int n = dwarf_getscopes(&cu, pc - 1, &scopes);
        // Fonction qui contient l'appel : la portée la plus extérieure de type subprogram.
        Dwarf_Die fn{};
        bool found = false;
        for (int i = 0; i < n; ++i)
            if (dwarf_tag(&scopes[i]) == DW_TAG_subprogram) {
                fn = scopes[i];
                found = true;
            }
        free(scopes);
        if (!found) return false;
        // Parcours en profondeur : site d'appel dont l'adresse de retour est 'pc', paramètre passé dans 'reg'.
        std::function<bool(Dwarf_Die*)> walk = [&](Dwarf_Die* parent) -> bool {
            Dwarf_Die child;
            if (dwarf_child(parent, &child) != 0) return false;
            do {
                const int tag = dwarf_tag(&child);
                if (tag == DW_TAG_call_site || tag == DW_TAG_GNU_call_site) {
                    Dwarf_Attribute at;
                    Dwarf_Addr ret = 0;
                    const bool match = (dwarf_attr(&child, DW_AT_call_return_pc, &at) && dwarf_formaddr(&at, &ret) == 0 && ret == pc) ||
                                       (dwarf_attr(&child, DW_AT_low_pc, &at) && dwarf_formaddr(&at, &ret) == 0 && ret == pc);
                    if (!match) continue;
                    Dwarf_Die param;
                    if (dwarf_child(&child, &param) != 0) return true;
                    do {
                        const int ptag = dwarf_tag(&param);
                        if (ptag != DW_TAG_call_site_parameter && ptag != DW_TAG_GNU_call_site_parameter) continue;
                        Dwarf_Attribute la, va;
                        Dwarf_Op* lops = nullptr;
                        size_t llen = 0;
                        if (!dwarf_attr(&param, DW_AT_location, &la) || dwarf_getlocation(&la, &lops, &llen) != 0 || llen != 1 ||
                            lops[0].atom != DW_OP_reg0 + reg)
                            continue;
                        if (!dwarf_attr(&param, DW_AT_call_value, &va) && !dwarf_attr(&param, DW_AT_GNU_call_site_value, &va)) continue;
                        Dwarf_Op* vops = nullptr;
                        size_t vlen = 0;
                        if (dwarf_getlocation(&va, &vops, &vlen) != 0 || vlen == 0) continue;
                        std::vector<std::pair<uint8_t, uint64_t>> expr;
                        for (size_t i = 0; i < vlen; ++i) expr.emplace_back(vops[i].atom, vops[i].number);
                        if (is32) fromI386(expr);
                        result = std::move(expr);
                        return true;
                    } while (dwarf_siblingof(&param, &param) == 0);
                    return true;
                }
                if (dwarf_haschildren(&child) && walk(&child)) return true;
            } while (dwarf_siblingof(&child, &child) == 0);
            return false;
        };
        walk(&fn);
        return true;
    });
    return result;
#else
    (void)returnAddress;
    (void)reg;
    return std::nullopt;
#endif
}

std::optional<SourceLines::RegisterSet> SourceLines::callerRegisters(uint64_t pc, const std::function<std::optional<uint64_t>(int)>& reg)
{
    if (isPe(proc_, pc)) {
        if (proc_.codeIs64(pc)) return unwindPe(proc_, pc, reg);
        // 32 bits : début de la fonction par le PDB.
        std::lock_guard lock(mtx_);
        ModuleLines* m = moduleFor(pc);
        if (!m) return std::nullopt;
        if (m->pdb) {
            const auto& fns = m->pdb->functions;
            const uint64_t rva = pc - m->base;
            auto it = std::upper_bound(fns.begin(), fns.end(), rva, [](uint64_t a, const PdbData::Function& f) { return a < f.rva; });
            if (it == fns.begin() || rva - std::prev(it)->rva >= std::prev(it)->size) return std::nullopt;
            return unwindEbp(proc_, pc, m->base + std::prev(it)->rva, reg);
        }
        // MinGW : par le DWARF.
    }
#ifdef DD_HAVE_LIBDW
    auto mod = proc_.moduleAt(pc);
    if (!mod || mod->path.empty()) return std::nullopt;
    std::optional<RegisterSet> result;
    const bool is64 = proc_.codeIs64(pc);
    DebugFile file(mod->path);
    if (Dwarf_CFI* cfi = file.cfi()) {
        const auto low = file.low();
        Dwarf_Frame* frame = nullptr;
        if (dwarf_cfi_addrframe(cfi, pc - mod->base + *low, &frame) == 0 && frame) {
            // Expression du CFI vers le petit évaluateur : DW_OP_call_frame_cfa devient une constante.
            auto run = [&](Dwarf_Op* ops, size_t n, std::optional<uint64_t> cfa, bool* isValue) -> std::optional<uint64_t> {
                std::vector<std::pair<uint8_t, uint64_t>> expr;
                *isValue = false;
                for (size_t i = 0; i < n; ++i) {
                    if (ops[i].atom == DW_OP_call_frame_cfa) {
                        if (!cfa) return std::nullopt;
                        expr.emplace_back(DW_OP_constu, *cfa);
                    } else if (ops[i].atom == DW_OP_stack_value) {
                        *isValue = true;
                    } else if (ops[i].atom == DW_OP_bregx && ops[i].number < 32) {
                        // Règle « registre + décalage » du CFI : libdw l'écrit avec bregx (registre, décalage).
                        expr.emplace_back(uint8_t(DW_OP_breg0 + ops[i].number), ops[i].number2);
                    } else {
                        expr.emplace_back(ops[i].atom, ops[i].number);
                    }
                }
                if (!is64) fromI386(expr);
                return evaluateExpr(expr, reg);
            };
            Dwarf_Op* ops = nullptr;
            size_t nops = 0;
            bool isValue = false;
            std::optional<uint64_t> cfa;
            if (dwarf_frame_cfa(frame, &ops, &nops) == 0) cfa = run(ops, nops, std::nullopt, &isValue);
            if (cfa) {
                RegisterSet out{};
                for (int r = 0; r <= 16; ++r) {
                    const int number = is64 ? r : toI386(r); // numéro dans le CFI
                    if (number < 0) continue;
                    Dwarf_Op mem[3];
                    Dwarf_Op* rops = nullptr;
                    size_t rn = 0;
                    // Registres préservés par l'appelé (ABI x86-64 : rbx, rbp, r12-r15 ; i386 : ebx, ebp, esi, edi) : sans règle dans le CFI, ils
                    // gardent leur valeur (libdw ne donne pas toujours les règles par défaut de l'ABI).
                    const bool calleeSaved = r == 3 || r == 6 || (r >= 12 && r <= 15) || (!is64 && (r == 4 || r == 5));
                    if (dwarf_frame_register(frame, number, mem, &rops, &rn) != 0) {
                        if (calleeSaved) out[size_t(r)] = reg(r);
                        continue;
                    }
                    if (rn == 0) {
                        if (rops || calleeSaved) out[size_t(r)] = reg(r); // même valeur que dans l'appelé
                        continue;                                         // sinon : perdu
                    }
                    auto x = run(rops, rn, cfa, &isValue);
                    if (!x) continue;
                    if (isValue) out[size_t(r)] = *x;
                    else if (uint64_t v = 0; proc_.read(*x, &v, is64 ? 8 : 4) == (is64 ? 8u : 4u)) out[size_t(r)] = v;
                }
                out[7] = *cfa; // rsp de l'appelant
                result = out;
            }
            free(frame);
        }
    }
    return result;
#else
    (void)pc;
    (void)reg;
    return std::nullopt;
#endif
}

std::optional<FrameVariables> SourceLines::variablesAt(uint64_t address)
{
    if (isPe(proc_, address)) {
        std::lock_guard lock(mtx_);
        ModuleLines* m = moduleFor(address);
        PdbVariables* vars = m ? m->variables() : nullptr;
        if (m && m->pdb) return vars ? vars->at(*m->pdb, static_cast<uint32_t>(address - m->base), m->base, proc_.codeIs64(address)) : std::nullopt;
    }
#ifdef DD_HAVE_LIBDW
    auto mod = proc_.moduleAt(address);
    if (!mod || mod->path.empty()) return std::nullopt;
    std::optional<FrameVariables> result;
    withDwarf(mod->path, [&](Dwarf* dw, uint64_t low) {
        const Dwarf_Addr pc = address - mod->base + low;
        const uint64_t bias = mod->base - low;
        Dwarf_Die cu;
        if (!compilationUnitAt(dw, pc, cu)) return false;
        Dwarf_Die* scopes = nullptr;
        const int n = dwarf_getscopes(&cu, pc, &scopes);
        if (n <= 0) return false;
        FrameVariables fv;
        for (int i = 0; i < n; ++i) {
            const int tag = dwarf_tag(&scopes[i]);
            const bool function = tag == DW_TAG_subprogram;
            if (!function && tag != DW_TAG_lexical_block && tag != DW_TAG_inlined_subroutine) continue;
            Dwarf_Die child;
            std::vector<SourceVariable> found;
            if (dwarf_child(&scopes[i], &child) == 0)
                do {
                    const int ct = dwarf_tag(&child);
                    if (ct != DW_TAG_variable && ct != DW_TAG_formal_parameter) continue;
                    const char* name = dwarf_diename(&child);
                    if (!name) continue;
                    SourceVariable v;
                    v.name = name;
                    v.parameter = ct == DW_TAG_formal_parameter;
                    Dwarf_Attribute a;
                    Dwarf_Die type;
                    if (dwarf_attr_integrate(&child, DW_AT_type, &a) && dwarf_formref_die(&a, &type)) {
                        v.type = typeName(&type);
                        describeType(&type, v);
                    }
                    locate(&child, pc, bias, v);
                    found.push_back(std::move(v));
                } while (dwarf_siblingof(&child, &child) == 0);
            // Arguments en tête, dans l'ordre de la déclaration.
            std::stable_partition(found.begin(), found.end(), [](const SourceVariable& v) { return v.parameter; });
            if (function) fv.variables.insert(fv.variables.begin(), found.begin(), found.end());
            else fv.variables.insert(fv.variables.end(), found.begin(), found.end());
            if (function) {
                if (const char* name = dwarf_diename(&scopes[i])) fv.function = name;
                Dwarf_Addr lowPc = 0;
                if (dwarf_lowpc(&scopes[i], &lowPc) == 0) fv.functionStart = lowPc + bias;
                Dwarf_Attribute fb;
                Dwarf_Op* ops = nullptr;
                size_t len = 0;
                if (dwarf_attr_integrate(&scopes[i], DW_AT_frame_base, &fb) && dwarf_getlocation_addr(&fb, pc, &ops, &len, 1) == 1 && len == 1) {
                    if (ops[0].atom >= DW_OP_breg0 && ops[0].atom <= DW_OP_breg15) {
                        fv.frameBaseReg = ops[0].atom - DW_OP_breg0;
                        fv.frameBaseOffset = int64_t(ops[0].number);
                    } else if (ops[0].atom >= DW_OP_reg0 && ops[0].atom <= DW_OP_reg15)
                        fv.frameBaseReg = ops[0].atom - DW_OP_reg0;
                }
                break;
            }
        }
        free(scopes);
        if (fv.function.empty()) return false;
        if (!proc_.codeIs64(address)) {
            if (fv.frameBaseReg >= 0) fv.frameBaseReg = fromI386(fv.frameBaseReg);
            for (SourceVariable& v : fv.variables) {
                v.reg = fromI386(v.reg);
                for (auto& piece : v.pieces) piece.reg = fromI386(piece.reg);
                fromI386(v.expr);
            }
        }
        result = std::move(fv);
        return true;
    });
    return result;
#else
    (void)address;
    return std::nullopt;
#endif
}

void SourceLines::prepareTypes(uint64_t address)
{
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(address);
    if (m && !m->variables()) m->dwarfTypes();
    else if (m) m->variables()->type({});
}

std::optional<DebugFunction> SourceLines::functionInfo(uint64_t start)
{
    const bool is64 = proc_.codeIs64(start);
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(start);
    if (!m) return std::nullopt;
    if (PdbVariables* v = m->variables()) {
        const auto rva = static_cast<uint32_t>(start - m->base);
        PdbVariables::Frame frame;
        if (is64) {
            std::tie(frame.stack, frame.frame) = frameOffsets(proc_, m->base, rva);
        } else {
            frame.virtualFrame = realignedFrame(proc_, start);
        }
        return v->function(*m->pdb, rva, is64, frame);
    }
    DwarfTypes* t = m->dwarfTypes();
    return t ? t->function(start - m->base, is64) : std::nullopt;
}

std::optional<DebugVariable> SourceLines::globalInfo(uint64_t address)
{
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(address);
    if (!m) return std::nullopt;
    std::optional<DebugVariable> v;
    if (PdbVariables* p = m->variables()) v = p->global(static_cast<uint32_t>(address - m->base));
    else if (DwarfTypes* t = m->dwarfTypes()) v = t->global(address - m->base);
    if (v) v->place += static_cast<int64_t>(m->base);
    return v;
}

std::optional<DebugType> SourceLines::typeInfo(uint64_t address, const std::string& name)
{
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(address);
    if (!m || name.empty()) return std::nullopt;
    if (PdbVariables* p = m->variables()) return p->type(name);
    DwarfTypes* t = m->dwarfTypes();
    return t ? t->type(name) : std::nullopt;
}

SourceLines::SourceLines(const Process& proc) : proc_(proc) {}
SourceLines::~SourceLines() = default;

std::optional<uint64_t> SourceLines::elfCodeAddress(const std::string& path, uint64_t fileOffset)
{
#ifdef DD_HAVE_LIBDW
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    elf_version(EV_CURRENT);
    std::optional<uint64_t> address;
    if (Elf* elf = elf_begin(fd, ELF_C_READ, nullptr)) {
        size_t count = 0;
        if (elf_getphdrnum(elf, &count) == 0) {
            for (size_t i = 0; i < count; ++i) {
                GElf_Phdr ph;
                if (!gelf_getphdr(elf, int(i), &ph) || ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || fileOffset < ph.p_offset) continue;
                const uint64_t delta = fileOffset - ph.p_offset;
                if (delta < ph.p_filesz && delta <= UINT64_MAX - ph.p_vaddr) {
                    address = ph.p_vaddr + delta;
                    break;
                }
            }
        }
        elf_end(elf);
    }
    ::close(fd);
    return address;
#else
    return {};
#endif
}

bool SourceLines::available()
{
#if defined(DD_HAVE_LIBDW) || defined(_WIN32)
    return true;
#else
    return false;
#endif
}

void SourceLines::clear()
{
    std::lock_guard lock(mtx_);
    modules_.clear();
    files_.clear();
}

SourceLines::ModuleLines* SourceLines::moduleFor(uint64_t address)
{
    auto mod = proc_.moduleAt(address);
    if (!mod || mod->path.empty()) return nullptr;
    const std::string key = mod->path + "@" + std::to_string(mod->base);
    auto it = modules_.find(key);
    if (it == modules_.end()) {
        auto m = std::make_unique<ModuleLines>();
        m->base = mod->base;
        m->size = mod->size;
        m->path = mod->path;
        uint8_t magic[2] = {};
        proc_.read(mod->base, magic, 2);
        if (magic[0] == 'M' && magic[1] == 'Z') {
            // Programme Windows (natif ou sous Wine) : lignes du fichier PDB ; sinon, ci-dessous, du DWARF de MinGW.
            if (auto pdb = pdbForModule(proc_, mod->base, mod->path)) {
                m->pdb = pdb;
                m->files = pdb->files;
                m->rows.reserve(pdb->lines.size());
                for (const auto& l : pdb->lines) m->rows.push_back({l.rva, l.file, l.line, l.line != 0});
            }
        }
#ifdef DD_HAVE_LIBDW
        if (!m->pdb) {
            loadLines(mod->path, *m);
            std::stable_sort(m->rows.begin(), m->rows.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
        }
#endif
        it = modules_.emplace(key, std::move(m)).first;
    }
    return it->second.get();
}

std::optional<SourceLine> SourceLines::lineAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    ModuleLines* m = moduleFor(address);
    if (!m || m->rows.empty()) return std::nullopt;
    const uint64_t off = address - m->base;
    auto it = std::upper_bound(m->rows.begin(), m->rows.end(), off, [](uint64_t o, const auto& r) { return o < r.offset; });
    if (it == m->rows.begin()) return std::nullopt;
    --it;
    if (it->line == 0) return std::nullopt;
    // Plusieurs lignes à la même adresse : la dernière l'emporte (déjà le cas avec upper_bound).
    SourceLine s;
    s.file = m->files[it->file];
    s.line = it->line;
    s.address = m->base + it->offset;
    s.statementStart = it->offset == off && it->stmt;
    return s;
}

std::optional<LineSpan> SourceLines::spanAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    const ModuleLines* m = moduleFor(address);
    if (!m || m->rows.empty()) return std::nullopt;
    const uint64_t off = address - m->base;
    const auto next = std::upper_bound(m->rows.begin(), m->rows.end(), off, [](uint64_t o, const auto& r) { return o < r.offset; });
    if (next == m->rows.begin()) return std::nullopt;
    const auto& row = *std::prev(next); // la dernière à cette adresse, comme dans lineAt()
    if (!row.line) return std::nullopt;
    LineSpan s{m->files[row.file], row.line, m->base + row.offset, next == m->rows.end() ? m->base + m->size : m->base + next->offset};
    for (auto it = next; it != m->rows.begin() && std::prev(it)->offset == row.offset; --it) {
        const auto& r = *std::prev(it);
        if (r.line == row.line && r.file == row.file) s.starts |= r.stmt;
        else if (r.line) s.severalLines = true;
    }
    return s;
}

const std::vector<std::string>& SourceLines::readSource(const std::string& file)
{
    auto it = files_.find(file);
    if (it != files_.end()) return it->second;
    std::vector<std::string> lines;
    std::ifstream f(file);
    if (!f) f.open(hostPath(proc_, file)); // chemin Windows d'un PDB, programme sous Wine
    for (const auto& [from, to] : folders_) {
        if (f) break;
        if (!file.starts_with(from)) continue;
        std::string moved = to + file.substr(from.size());
        std::replace(moved.begin(), moved.end(), '\\', '/');
        f.clear();
        f.open(moved);
    }
    for (std::string s; f && std::getline(f, s);) {
        if (!s.empty() && s.back() == '\r') s.pop_back();
        lines.push_back(std::move(s));
    }
    return files_.emplace(file, std::move(lines)).first->second;
}

std::optional<std::string> SourceLines::sourceText(const SourceLine& line)
{
    std::lock_guard lock(mtx_);
    const auto& lines = readSource(line.file);
    if (line.line == 0 || line.line > lines.size()) return std::nullopt;
    return lines[line.line - 1];
}

std::vector<std::string> SourceLines::fileText(const std::string& file)
{
    std::lock_guard lock(mtx_);
    return readSource(file);
}

void SourceLines::setSourceFolders(std::vector<std::pair<std::string, std::string>> folders)
{
    std::lock_guard lock(mtx_);
    folders_ = std::move(folders);
    files_.clear();
}

std::vector<std::string> SourceLines::sourceFiles(uint64_t address)
{
    std::lock_guard lock(mtx_);
    const ModuleLines* m = moduleFor(address);
    if (!m) return {};
    std::vector<bool> used(m->files.size());
    for (const auto& r : m->rows)
        if (r.line && r.file < used.size()) used[r.file] = true;
    std::vector<std::string> out;
    for (size_t i = 0; i < used.size(); ++i)
        if (used[i]) out.push_back(m->files[i]);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::map<uint32_t, std::vector<uint64_t>> SourceLines::lineAddresses(uint64_t address, const std::string& file)
{
    std::lock_guard lock(mtx_);
    std::map<uint32_t, std::vector<uint64_t>> out;
    const ModuleLines* m = moduleFor(address);
    if (!m) return out;
    const ModuleLines::Row* last = nullptr; // dernière ligne retenue
    size_t first = 0;                       // première entrée de la même adresse
    for (size_t i = 0; i < m->rows.size(); ++i) {
        const auto& r = m->rows[i];
        if (m->rows[first].offset != r.offset) first = i;
        // Plusieurs lignes à la même adresse : la dernière l'emporte, comme dans lineAt().
        if (i + 1 < m->rows.size() && m->rows[i + 1].offset == r.offset) continue;
        const bool continues = last && last->line == r.line && last->file == r.file;
        const bool starts = std::any_of(m->rows.begin() + static_cast<ptrdiff_t>(first), m->rows.begin() + static_cast<ptrdiff_t>(i) + 1,
                                        [&](const auto& e) { return e.stmt && e.line == r.line && e.file == r.file; });
        if (r.line && !starts) continue; // milieu d'une instruction du source
        last = &r;
        if (!r.line || continues || r.file >= m->files.size() || m->files[r.file] != file) continue;
        out[r.line].push_back(m->base + r.offset);
    }
    return out;
}

} // namespace cm
