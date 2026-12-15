#include "pdbvars.hpp"

#include "mappedfile.hpp"

#include "PDB.h"
#include "PDB_CoalescedMSFStream.h"
#include "PDB_DBIStream.h"
#include "PDB_RawFile.h"
#include "PDB_TPIStream.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace cm {

namespace {

// Lecture bornée d'un enregistrement : hors limites, tout vaut zéro.
struct Bytes {
    const uint8_t* p = nullptr;
    size_t n = 0;
    uint64_t u(size_t at, size_t size) const
    {
        uint64_t v = 0;
        if (at <= n && size <= n - at) std::memcpy(&v, p + at, size);
        return v;
    }
    std::string text(size_t at) const
    {
        if (at >= n) return {};
        const char* s = reinterpret_cast<const char*>(p + at);
        return std::string(s, strnlen(s, n - at));
    }
    // Nombre à longueur variable (LF_NUMERIC) ; avance 'at'.
    uint64_t number(size_t& at) const
    {
        const auto leaf = static_cast<uint16_t>(u(at, 2));
        at += 2;
        if (leaf < 0x8000) return leaf;
        size_t size = 0;
        bool negative = false;
        switch (leaf) {
        case 0x8000: size = 1, negative = true; break; // LF_CHAR
        case 0x8001: size = 2, negative = true; break;
        case 0x8002: size = 2; break;
        case 0x8003: size = 4, negative = true; break;
        case 0x8004: size = 4; break;
        case 0x8009: case 0x800A: size = 8; break;
        default: at = n; return 0;
        }
        uint64_t v = u(at, size);
        at += size;
        const int shift = int(64 - 8 * size);
        if (negative) v = static_cast<uint64_t>(static_cast<int64_t>(v << shift) >> shift);
        return v;
    }
};

// Registre CodeView → numéro DWARF x86-64 ; -1 : autre (xmm, drapeaux, ah…). Les registres 32 bits ont la même
// numérotation en x86 et en x64.
int dwarfRegister(uint32_t cv, bool is64)
{
    static const int legacy[8] = {0, 2, 1, 3, 7, 6, 4, 5}; // ax, cx, dx, bx, sp, bp, si, di
    if (cv >= 1 && cv <= 4) return legacy[cv - 1];         // al, cl, dl, bl
    if (cv >= 9 && cv <= 16) return legacy[cv - 9];        // ax…
    if (cv >= 17 && cv <= 24) return legacy[cv - 17];      // eax…
    if (!is64) return -1;
    static const int low[4] = {4, 5, 6, 7};                // sil, dil, bpl, spl
    static const int wide[8] = {0, 3, 2, 1, 4, 5, 6, 7};   // rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp
    if (cv >= 324 && cv <= 327) return low[cv - 324];
    if (cv >= 328 && cv <= 335) return wide[cv - 328];
    if (cv >= 336 && cv <= 343) return int(cv - 336) + 8; // r8…
    if (cv >= 344 && cv <= 367) return int((cv - 344) % 8) + 8; // r8b…, r8w…, r8d…
    return -1;
}
constexpr uint32_t kVFrame = 30006; // CV_ALLREG_VFRAME

struct SimpleType {
    uint8_t id;
    const char* name;
    uint8_t size;
    SourceVariable::Kind kind;
};
using K = SourceVariable::Kind;
constexpr SimpleType kSimple[] = {
    {0x03, "void", 0, K::Other}, {0x08, "HRESULT", 4, K::Signed}, {0x10, "signed char", 1, K::Signed}, {0x11, "short", 2, K::Signed},
    {0x12, "long", 4, K::Signed}, {0x13, "long long", 8, K::Signed}, {0x14, "__int128", 16, K::Other}, {0x20, "unsigned char", 1, K::Unsigned},
    {0x21, "unsigned short", 2, K::Unsigned}, {0x22, "unsigned long", 4, K::Unsigned}, {0x23, "unsigned long long", 8, K::Unsigned},
    {0x24, "unsigned __int128", 16, K::Other}, {0x30, "bool", 1, K::Bool}, {0x31, "bool", 2, K::Bool}, {0x32, "bool", 4, K::Bool},
    {0x33, "bool", 8, K::Bool}, {0x40, "float", 4, K::Float}, {0x41, "double", 8, K::Float}, {0x42, "long double", 10, K::Other},
    {0x68, "signed char", 1, K::Signed}, {0x69, "unsigned char", 1, K::Unsigned}, {0x70, "char", 1, K::Signed}, {0x71, "wchar_t", 2, K::Unsigned},
    {0x72, "short", 2, K::Signed}, {0x73, "unsigned short", 2, K::Unsigned}, {0x74, "int", 4, K::Signed}, {0x75, "unsigned int", 4, K::Unsigned},
    {0x76, "long long", 8, K::Signed}, {0x77, "unsigned long long", 8, K::Unsigned}, {0x78, "__int128", 16, K::Other},
    {0x79, "unsigned __int128", 16, K::Other}, {0x7A, "char16_t", 2, K::Unsigned}, {0x7B, "char32_t", 4, K::Unsigned}, {0x7C, "char8_t", 1, K::Unsigned},
};
const SimpleType* simpleType(uint32_t id)
{
    for (const SimpleType& t : kSimple)
        if (t.id == id) return &t;
    return nullptr;
}

enum : uint16_t {
    LfModifier = 0x1001, LfPointer = 0x1002, LfProcedure = 0x1008, LfMFunction = 0x1009, LfFieldList = 0x1203, LfBitfield = 0x1205,
    LfArray = 0x1503, LfClass = 0x1504, LfStructure = 0x1505, LfUnion = 0x1506, LfEnum = 0x1507, LfClass2 = 0x1608, LfStructure2 = 0x1609,
};

} // namespace

struct PdbVariables::Impl {
    explicit Impl(const std::string& path) : file(path) {}
    MappedFile file;
    std::optional<PDB::RawFile> raw;
    PDB::CoalescedMSFStream types; // flux TPI
    uint32_t firstType = 0x1000;
    std::vector<uint32_t> typeOffsets;
    std::unordered_map<std::string, uint32_t> definitions; // nom (et nom décoré) → définition complète
    bool definitionsRead = false;

    uint16_t kindOf(uint32_t index) const { return static_cast<uint16_t>(record(index).u(2, 2)); }
    Bytes record(uint32_t index) const
    {
        if (index < firstType || index - firstType >= typeOffsets.size()) return {};
        const uint32_t at = typeOffsets[index - firstType];
        const uint8_t* p = types.GetDataAtOffset<uint8_t>(at);
        uint16_t size = 0;
        std::memcpy(&size, p, 2);
        return {p, size_t(size) + 2};
    }

    void indexTypes()
    {
        if (PDB::HasValidTPIStream(*raw) != PDB::ErrorCode::Success) return;
        types = raw->CreateMSFStream<PDB::CoalescedMSFStream>(2);
        if (types.GetSize() < sizeof(PDB::TPI::StreamHeader)) return;
        firstType = types.GetDataAtOffset<PDB::TPI::StreamHeader>(0)->typeIndexBegin;
        for (size_t at = sizeof(PDB::TPI::StreamHeader); at + 4 <= types.GetSize();) {
            uint16_t size = 0;
            std::memcpy(&size, types.GetDataAtOffset<uint8_t>(at), 2);
            if (size < 2 || at + 2 + size > types.GetSize()) break;
            typeOffsets.push_back(static_cast<uint32_t>(at));
            at += size_t(size) + 2;
        }
    }

    // Structure, classe, union ou énumération.
    struct Udt {
        const char* keyword = nullptr; // nul : autre type
        uint32_t fields = 0, underlying = 0;
        uint64_t size = 0;
        bool forward = false;
        std::string name, unique;
    };
    Udt udt(uint32_t index) const
    {
        const Bytes b = record(index);
        Udt t;
        size_t at = 0;
        const uint64_t property = b.u(6, 2);
        switch (kindOf(index)) {
        case LfClass: t.keyword = "class ", t.fields = uint32_t(b.u(8, 4)), at = 20; break;
        case LfStructure: t.keyword = "struct ", t.fields = uint32_t(b.u(8, 4)), at = 20; break;
        case LfClass2: t.keyword = "class ", t.fields = uint32_t(b.u(10, 4)), at = 22; break;
        case LfStructure2: t.keyword = "struct ", t.fields = uint32_t(b.u(10, 4)), at = 22; break;
        case LfUnion: t.keyword = "union ", t.fields = uint32_t(b.u(8, 4)), at = 12; break;
        case LfEnum: t.keyword = "enum ", t.underlying = uint32_t(b.u(8, 4)), t.fields = uint32_t(b.u(12, 4)), at = 16; break;
        default: return t;
        }
        if (!t.underlying) t.size = b.number(at);
        t.forward = property & 0x80;
        t.name = b.text(at);
        if (property & 0x200) t.unique = b.text(at + t.name.size() + 1);
        return t;
    }
    // Déclaration sans corps → sa définition, si le fichier la contient.
    uint32_t complete(uint32_t index)
    {
        const Udt t = udt(index);
        if (!t.keyword || !t.forward) return index;
        const uint32_t found = definition(t.unique.empty() ? t.name : t.unique);
        return found ? found : index;
    }
    uint32_t definition(const std::string& name)
    {
        if (!definitionsRead) {
            definitionsRead = true;
            for (uint32_t i = 0; i < typeOffsets.size(); ++i) {
                const Udt t = udt(firstType + i);
                if (!t.keyword || t.forward) continue;
                definitions.emplace(t.name, firstType + i);
                if (!t.unique.empty()) definitions.emplace(t.unique, firstType + i);
            }
        }
        auto it = definitions.find(name);
        return it != definitions.end() ? it->second : 0;
    }

    // Sans const ni volatile.
    uint32_t core(uint32_t index) const
    {
        for (int i = 0; i < 8 && kindOf(index) == LfModifier; ++i) index = uint32_t(record(index).u(4, 4));
        return index;
    }

    // Type écrit comme en C, avec les mêmes conventions que pour DWARF (sourcelines.cpp).
    std::string name(uint32_t index, int depth = 0)
    {
        if (depth > 8) return "…";
        if (index < firstType) {
            const SimpleType* s = simpleType(index & 0xFF);
            return std::string(s ? s->name : "?") + ((index >> 8) & 7 ? "*" : "");
        }
        const Bytes b = record(index);
        switch (kindOf(index)) {
        case LfModifier: {
            const uint64_t flags = b.u(8, 2);
            return std::string(flags & 1 ? "const " : "") + (flags & 2 ? "volatile " : "") + name(uint32_t(b.u(4, 4)), depth + 1);
        }
        case LfPointer: {
            const uint64_t mode = (b.u(8, 4) >> 5) & 7; // 1 : T&, 4 : T&&
            return name(uint32_t(b.u(4, 4)), depth + 1) + (mode == 1 ? "&" : mode == 4 ? "&&" : "*");
        }
        case LfArray: {
            std::string dims;
            uint32_t element = index;
            for (int i = 0; i < 8 && kindOf(element) == LfArray; ++i) {
                const Bytes a = record(element);
                size_t at = 12;
                const uint64_t total = a.number(at);
                element = uint32_t(a.u(4, 4));
                const uint64_t one = sizeOf(element);
                dims += one && total ? "[" + std::to_string(total / one) + "]" : std::string("[]");
            }
            return name(element, depth + 1) + dims;
        }
        case LfProcedure: case LfMFunction: return name(uint32_t(b.u(4, 4)), depth + 1) + " ()";
        default: {
            const Udt t = udt(index);
            return t.keyword ? t.keyword + (t.name.empty() || t.name[0] == '<' ? std::string("{…}") : t.name) : std::string("?");
        }
        }
    }

    uint64_t sizeOf(uint32_t index, int depth = 0)
    {
        index = core(index);
        if (index < firstType) {
            const uint32_t mode = (index >> 8) & 7;
            if (mode) return mode == 6 ? 8 : 4;
            const SimpleType* s = simpleType(index & 0xFF);
            return s ? s->size : 0;
        }
        const Bytes b = record(index);
        size_t at = 12;
        switch (kindOf(index)) {
        case LfPointer: return (b.u(8, 4) >> 13) & 0x3F;
        case LfArray: return b.number(at);
        default: {
            const Udt t = udt(complete(index));
            return t.underlying && depth < 4 ? sizeOf(t.underlying, depth + 1) : t.size;
        }
        }
    }

    bool isChar(uint32_t index) const
    {
        index = core(index);
        return index == 0x10 || index == 0x20 || index == 0x70 || index == 0x68 || index == 0x69 || index == 0x7C;
    }

    // Genre, taille (d'un élément), nombre d'éléments et membres ('members' : un seul niveau).
    void describe(uint32_t index, SourceVariable& v, bool members = true)
    {
        index = core(index);
        auto pointer = [&](uint32_t target, uint32_t size) {
            v.size = size;
            v.kind = isChar(target) ? K::CharPointer : K::Pointer;
            target = core(target);
            if (members && target >= firstType && udt(target).keyword && !udt(target).underlying) readFields(target, v);
        };
        if (index < firstType) {
            if ((index >> 8) & 7) return pointer(index & 0xFF, uint32_t(sizeOf(index)));
            if (const SimpleType* s = simpleType(index & 0xFF)) v.kind = s->kind, v.size = s->size;
            return;
        }
        const Bytes b = record(index);
        switch (kindOf(index)) {
        case LfPointer: return pointer(uint32_t(b.u(4, 4)), uint32_t(sizeOf(index)));
        case LfArray: {
            const uint64_t total = sizeOf(index);
            uint32_t element = index;
            for (int i = 0; i < 8 && kindOf(element) == LfArray; ++i) element = core(uint32_t(record(element).u(4, 4)));
            SourceVariable e;
            describe(element, e, false);
            if (e.count == 0 && e.size) v.kind = e.kind, v.size = e.size, v.count = uint32_t(total / e.size);
            return;
        }
        default: {
            const Udt t = udt(index);
            if (!t.keyword) return;
            v.size = uint32_t(sizeOf(index));
            if (t.underlying) {
                v.kind = K::Signed;
                if (!v.size) v.size = 4;
            } else if (members) {
                readFields(index, v);
            }
        }
        }
    }

    void readFields(uint32_t index, SourceVariable& v)
    {
        uint32_t list = udt(complete(index)).fields;
        for (int part = 0; list && part < 64; ++part) { // une longue liste se poursuit dans une autre (LF_INDEX)
            if (kindOf(list) != LfFieldList) return;
            const Bytes b = record(list);
            list = 0;
            for (size_t at = 4; at + 2 < b.n;) {
                if (b.p[at] >= 0xF0) { // remplissage
                    at += std::max(1, b.p[at] & 15);
                    continue;
                }
                const auto leaf = static_cast<uint16_t>(b.u(at, 2));
                const uint64_t attributes = b.u(at + 2, 2);
                const auto type = static_cast<uint32_t>(b.u(at + 4, 4));
                at += 8;
                auto skipText = [&] { at += b.text(at).size() + 1; };
                switch (leaf) {
                case 0x150D: { // LF_MEMBER
                    const uint64_t offset = b.number(at);
                    const std::string member = b.text(at);
                    skipText();
                    if (kindOf(type) == LfBitfield || v.fields.size() >= 64) break;
                    SourceVariable f;
                    describe(type, f, false);
                    v.fields.push_back({member, name(type), static_cast<uint32_t>(offset), f.kind, f.size, f.count});
                    break;
                }
                case 0x1400: b.number(at); break;                            // LF_BCLASS
                case 0x1401: case 0x1402: at += 4, b.number(at), b.number(at); break; // LF_VBCLASS, LF_IVBCLASS
                case 0x1404: list = type; break;                             // LF_INDEX
                case 0x1409: break;                                          // LF_VFUNCTAB
                case 0x150E: case 0x150F: case 0x1510: case 0x1512: skipText(); break; // statique, méthodes, type imbriqué
                case 0x1511: { // LF_ONEMETHOD : décalage dans la table virtuelle pour une méthode qui l'introduit
                    const uint64_t property = (attributes >> 2) & 7;
                    if (property == 4 || property == 6) at += 4;
                    skipText();
                    break;
                }
                default: return; // inconnu : longueur inconnue
                }
            }
        }
    }
};

PdbVariables::PdbVariables(std::unique_ptr<Impl> impl) : d(std::move(impl)) {}
PdbVariables::~PdbVariables() = default;

std::unique_ptr<PdbVariables> PdbVariables::open(const PdbData& pdb)
{
    auto impl = std::make_unique<Impl>(pdb.path);
    if (!impl->file.data() || PDB::ValidateFile(impl->file.data(), impl->file.size()) != PDB::ErrorCode::Success) return nullptr;
    impl->raw.emplace(PDB::CreateRawFile(impl->file.data()));
    if (PDB::HasValidDBIStream(*impl->raw) != PDB::ErrorCode::Success) return nullptr;
    impl->indexTypes();
    return std::unique_ptr<PdbVariables>(new PdbVariables(std::move(impl)));
}

std::optional<SourceVariable> PdbVariables::layout(const std::string& name)
{
    std::string want = name;
    for (const char* prefix : {"struct ", "class ", "union "})
        if (want.rfind(prefix, 0) == 0) want = want.substr(std::strlen(prefix));
    const uint32_t index = want.empty() ? 0 : d->definition(want);
    if (!index || d->udt(index).underlying) return std::nullopt;
    SourceVariable v;
    v.name = want;
    v.type = d->name(index);
    d->describe(index, v);
    return v;
}

std::optional<FrameVariables> PdbVariables::at(const PdbData& pdb, uint32_t rva, uint64_t base, bool is64)
{
    auto fn = std::upper_bound(pdb.functions.begin(), pdb.functions.end(), rva, [](uint32_t a, const PdbData::Function& f) { return a < f.rva; });
    if (fn == pdb.functions.begin()) return std::nullopt;
    --fn;
    if (fn->module == UINT32_MAX || rva - fn->rva >= fn->size) return std::nullopt;
    const PDB::DBIStream dbi = PDB::CreateDBIStream(*d->raw);
    if (dbi.HasValidImageSectionStream(*d->raw) != PDB::ErrorCode::Success) return std::nullopt;
    const PDB::ImageSectionStream sections = dbi.CreateImageSectionStream(*d->raw);
    const PDB::ModuleInfoStream modules = dbi.CreateModuleInfoStream(*d->raw);
    const auto list = modules.GetModules();
    if (fn->module >= list.GetLength() || !list[fn->module].HasSymbolStream()) return std::nullopt;

    FrameVariables out;
    out.function = fn->name;
    out.functionStart = base + fn->rva;
    const uint32_t inside = rva - fn->rva;
    enum { Before, In, After } state = Before;
    std::vector<bool> scopes; // blocs ouverts dans la fonction : contient 'rva' ?
    int inlined = 0, skipped = 0; // fonctions intégrées ouvertes ; blocs ouverts sans 'rva'
    std::vector<bool> inlineScopes;
    uint32_t localBase = 0, paramBase = 0, frameSize = 0, prologue = 0, epilogue = 0;
    struct Found {
        SourceVariable v;
        bool inlined;
    };
    std::vector<Found> found;
    bool open = false; // les S_DEFRANGE_* qui suivent concernent la dernière variable

    const auto toRva = [&](const Bytes& b, size_t at) { return sections.ConvertSectionOffsetToRVA(uint16_t(b.u(at + 4, 2)), uint32_t(b.u(at, 4))); };
    // Plage de validité (début, section, longueur), puis trous (début relatif, longueur).
    auto covers = [&](const Bytes& b, size_t at) {
        const uint32_t start = toRva(b, at);
        const uint64_t length = b.u(at + 6, 2);
        if (!start || rva < start || rva - start >= length) return false;
        for (size_t gap = at + 8; gap + 4 <= b.n; gap += 4)
            if (rva - start >= b.u(gap, 2) && rva - start < b.u(gap, 2) + b.u(gap + 2, 2)) return false;
        return true;
    };
    auto inMemory = [&](SourceVariable& v, uint32_t cvRegister, int32_t offset) {
        if (cvRegister == kVFrame) {
            // Emplacement de l'adresse de retour (32 bits). FrameBase compte depuis cet emplacement + 8.
            v.where = SourceVariable::Where::FrameBase;
            v.offset = int64_t(offset) - 8;
            return;
        }
        v.reg = dwarfRegister(cvRegister, is64);
        v.offset = offset;
        v.where = v.reg < 0 ? SourceVariable::Where::Unknown : SourceVariable::Where::RegisterMemory;
    };
    auto add = [&](uint32_t type, std::string name, bool parameter) -> SourceVariable& {
        SourceVariable v;
        v.name = std::move(name);
        v.parameter = parameter && !inlined;
        v.type = d->name(type);
        d->describe(type, v);
        found.push_back({std::move(v), inlined > 0});
        return found.back().v;
    };
    // 32 bits : un argument passé par la pile est au-dessus de l'adresse de retour dès l'entrée de la fonction, avant le
    // début de validité donné par le compilateur (fin du prologue).
    auto argumentAtEntry = [&](SourceVariable& v, uint32_t cvRegister, int32_t offset, uint32_t start) {
        if (is64 || inlined || !v.parameter || rva >= start) return;
        SourceVariable there = v;
        // Cadre classique (push ebp ; mov ebp, esp) : ebp sera juste sous l'adresse de retour.
        if (cvRegister == 22 && paramBase == 22) inMemory(there, kVFrame, offset - 4);
        else inMemory(there, cvRegister, offset);
        if (there.where == SourceVariable::Where::FrameBase && there.offset >= -4) v = there;
    };
    // Registre de cadre codé par S_FRAMEPROC : 1 pile (32 bits : VFRAME), 2 rbp / ebp, 3 r13 / ebx.
    auto frameRegister = [&](uint32_t code) -> uint32_t {
        if (is64) return code == 1 ? 335 : code == 2 ? 334 : code == 3 ? 341 : 0;
        return code == 1 ? kVFrame : code == 2 ? 22 : code == 3 ? 20 : 0;
    };

    const PDB::ModuleSymbolStream stream = list[fn->module].CreateSymbolStream(*d->raw);
    stream.ForEachSymbol([&](const PDB::CodeView::DBI::Record* r) {
        if (state == After) return;
        const Bytes b{reinterpret_cast<const uint8_t*>(r), size_t(r->header.size) + 2};
        const auto kind = static_cast<uint16_t>(r->header.kind);
        if (state == Before) {
            if ((kind == 0x110F || kind == 0x1110 || kind == 0x1146 || kind == 0x1147) && toRva(b, 32) == fn->rva) { // S_[LG]PROC32[_ID]
                state = In;
                prologue = uint32_t(b.u(20, 4));
                epilogue = uint32_t(b.u(24, 4));
            }
            return;
        }
        if (kind < 0x1141 || kind > 0x1145) open = open && kind == 0x1177; // S_DEFRANGE_* seulement à la suite d'un S_LOCAL
        switch (kind) {
        case 0x0006: case 0x114E: case 0x114F: // S_END, S_INLINESITE_END, S_PROC_ID_END
            if (scopes.empty()) {
                state = After;
                return;
            }
            skipped -= !scopes.back();
            inlined -= inlineScopes.back();
            scopes.pop_back();
            inlineScopes.pop_back();
            return;
        case 0x1103: case 0x114D: case 0x115D: case 0x1102: case 0x1132: { // S_BLOCK32, S_INLINESITE[2], S_THUNK32, S_SEPCODE
            const bool site = kind == 0x114D || kind == 0x115D;
            bool contains = site;
            if (kind == 0x1103) {
                const uint32_t start = toRva(b, 16);
                contains = start && rva >= start && rva - start < b.u(12, 4);
            }
            scopes.push_back(contains);
            inlineScopes.push_back(site);
            skipped += !contains;
            inlined += site;
            return;
        }
        case 0x1012: { // S_FRAMEPROC
            const uint64_t flags = b.u(26, 4);
            frameSize = uint32_t(b.u(4, 4));
            localBase = frameRegister((flags >> 14) & 3);
            paramBase = frameRegister((flags >> 16) & 3);
            // Pile réalignée (and esp, -16) : locales relatives à un cadre virtuel que seules les données FPO décrivent.
            if (localBase == kVFrame && paramBase != kVFrame) localBase = 0;
            return;
        }
        default: break;
        }
        if (skipped) return;
        // Variables sans plage de validité (code non optimisé) : en place entre le prologue et l'épilogue.
        const bool established = inside >= prologue && (epilogue <= prologue || inside < epilogue);
        SourceVariable* last = open && !found.empty() ? &found.back().v : nullptr;
        switch (kind) {
        case 0x1111: { // S_REGREL32
            const auto offset = static_cast<int32_t>(b.u(4, 4));
            const auto reg = static_cast<uint32_t>(b.u(12, 2));
            const bool stack = dwarfRegister(reg, is64) == 7;
            SourceVariable& v = add(uint32_t(b.u(8, 4)), b.text(14), stack ? offset > int32_t(frameSize) : !is64 && offset > 0);
            if (established) inMemory(v, reg, offset);
            else argumentAtEntry(v, reg, offset, fn->rva + prologue);
            break;
        }
        case 0x110B: { // S_BPREL32
            const auto offset = static_cast<int32_t>(b.u(4, 4));
            SourceVariable& v = add(uint32_t(b.u(8, 4)), b.text(12), offset > 0);
            if (established) inMemory(v, is64 ? 334 : 22, offset);
            else argumentAtEntry(v, 22, offset, fn->rva + prologue);
            break;
        }
        case 0x1106: { // S_REGISTER
            SourceVariable& v = add(uint32_t(b.u(4, 4)), b.text(10), false);
            v.reg = dwarfRegister(uint32_t(b.u(8, 2)), is64);
            if (v.reg >= 0 && established) v.where = SourceVariable::Where::Register;
            break;
        }
        case 0x110C: case 0x110D: { // S_LDATA32, S_GDATA32 : variable statique de la fonction
            const uint32_t at = toRva(b, 8);
            SourceVariable& v = add(uint32_t(b.u(4, 4)), b.text(14), false);
            if (at) v.where = SourceVariable::Where::Static, v.address = base + at;
            break;
        }
        case 0x1107: { // S_CONSTANT
            size_t at = 8;
            const uint64_t value = b.number(at);
            SourceVariable& v = add(uint32_t(b.u(4, 4)), b.text(at), false);
            v.where = SourceVariable::Where::Constant;
            v.address = value;
            break;
        }
        case 0x113E: // S_LOCAL
            add(uint32_t(b.u(4, 4)), b.text(10), b.u(8, 2) & 1);
            open = true;
            break;
        case 0x1141: // S_DEFRANGE_REGISTER
            if (!last || !covers(b, 8)) break;
            last->reg = dwarfRegister(uint32_t(b.u(4, 2)), is64);
            last->where = last->reg < 0 ? SourceVariable::Where::Unknown : SourceVariable::Where::Register;
            break;
        case 0x1142: // S_DEFRANGE_FRAMEPOINTER_REL
            if (!last) break;
            if (covers(b, 8)) inMemory(*last, last->parameter ? paramBase : localBase, int32_t(b.u(4, 4)));
            else argumentAtEntry(*last, last->parameter ? paramBase : localBase, int32_t(b.u(4, 4)), toRva(b, 8));
            break;
        case 0x1144: // S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE
            if (last) inMemory(*last, last->parameter ? paramBase : localBase, int32_t(b.u(4, 4)));
            break;
        case 0x1145: // S_DEFRANGE_REGISTER_REL ; morceau d'une structure éclatée (bit 0, ou décalage non nul) : non relevé
            if (!last || (b.u(6, 2) & 1) || (b.u(6, 2) >> 4)) break;
            if (covers(b, 12)) inMemory(*last, uint32_t(b.u(4, 2)), int32_t(b.u(8, 4)));
            else argumentAtEntry(*last, uint32_t(b.u(4, 2)), int32_t(b.u(8, 4)), toRva(b, 12));
            break;
        default: break;
        }
    });
    if (state == Before) return std::nullopt;
    // Variable d'une fonction intégrée : montrée seulement là où elle existe.
    std::erase_if(found, [](const Found& f) { return f.inlined && (f.v.where == SourceVariable::Where::Unknown || f.v.where == SourceVariable::Where::Constant); });
    std::stable_partition(found.begin(), found.end(), [](const Found& f) { return f.v.parameter; });
    for (Found& f : found) out.variables.push_back(std::move(f.v));
    return out;
}

} // namespace cm
