#include "debugtypes.hpp"

#include <algorithm>
#include <map>
#include <unordered_map>

#ifdef DD_HAVE_LIBDW
#include <dwarf.h>
#include <elfutils/libdw.h>
#include "dwarfaddress.hpp"
#include <elfutils/libdwelf.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <unistd.h>
#endif

namespace cm {

std::string plainTypeName(std::string name)
{
    const bool confusing = name.empty() || name.find("(*") != std::string::npos || std::string(")]*&").find(name.back()) != std::string::npos ||
                           name.rfind("const ", 0) == 0;
    if (confusing) std::replace_if(name.begin(), name.end(), [](char c) { return std::string("()[]*& ").find(c) != std::string::npos; }, '_');
    return name;
}

#ifdef DD_HAVE_LIBDW

struct DwarfTypes::Impl {
    int fd = -1;
    Elf* elf = nullptr;
    Dwarf* dw = nullptr;
    uint64_t low = 0; // adresse du premier segment : les décalages partent de là
    std::unordered_map<uint64_t, Dwarf_Off> functions;
    struct Global {
        uint64_t size;
        Dwarf_Off die;
    };
    std::map<uint64_t, Global> globals;
    std::unordered_map<std::string, Dwarf_Off> types;       // nom complet → définition
    std::unordered_map<Dwarf_Off, std::string> scopedNames; // types d'un espace de noms ou d'une classe

    ~Impl()
    {
        if (dw) dwarf_end(dw);
        if (elf) elf_end(elf);
        if (fd >= 0) ::close(fd);
    }

    static std::unique_ptr<Impl> read(const std::string& path)
    {
        auto i = std::make_unique<Impl>();
        i->fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (i->fd < 0) return nullptr;
        elf_version(EV_CURRENT);
        i->elf = elf_begin(i->fd, ELF_C_READ_MMAP, nullptr);
        if (!i->elf) return nullptr;
        size_t count = 0;
        std::optional<uint64_t> low;
        if (elf_getphdrnum(i->elf, &count) == 0)
            for (size_t n = 0; n < count; ++n) {
                GElf_Phdr ph;
                if (gelf_getphdr(i->elf, int(n), &ph) && ph.p_type == PT_LOAD) low = std::min(low.value_or(UINT64_MAX), uint64_t(ph.p_vaddr & ~uint64_t(0xFFF)));
            }
        if (!low) return nullptr;
        i->low = *low;
        i->dw = dwarf_begin_elf(i->elf, DWARF_C_READ, nullptr);
        Dwarf_Off next = 0;
        size_t header = 0;
        if (i->dw && dwarf_nextcu(i->dw, 0, &next, &header, nullptr, nullptr, nullptr) == 0) return i;
        return nullptr;
    }

    static std::string debugFile(const std::string& path)
    {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return {};
        elf_version(EV_CURRENT);
        std::string out;
        if (Elf* elf = elf_begin(fd, ELF_C_READ_MMAP, nullptr)) {
            const void* id = nullptr;
            const ssize_t n = dwelf_elf_gnu_build_id(elf, &id);
            static const char digits[] = "0123456789abcdef";
            if (n > 1) {
                out = "/usr/lib/debug/.build-id/";
                for (ssize_t k = 0; k < n; ++k) {
                    const unsigned v = static_cast<const unsigned char*>(id)[k];
                    out += digits[v >> 4];
                    out += digits[v & 15];
                    if (k == 0) out += '/';
                }
                out += ".debug";
            }
            elf_end(elf);
        }
        ::close(fd);
        return out;
    }

    static bool isType(int tag)
    {
        return tag == DW_TAG_structure_type || tag == DW_TAG_class_type || tag == DW_TAG_union_type || tag == DW_TAG_enumeration_type || tag == DW_TAG_typedef;
    }

    void index()
    {
        Dwarf_Off at = 0, next = 0;
        size_t header = 0;
        while (dwarf_nextcu(dw, at, &next, &header, nullptr, nullptr, nullptr) == 0) {
            Dwarf_Die cu;
            if (dwarf_offdie(dw, at + header, &cu)) walk(&cu, {}, 0);
            at = next;
        }
    }

    void walk(Dwarf_Die* parent, const std::string& scope, int depth)
    {
        Dwarf_Die child;
        if (depth > 12 || dwarf_child(parent, &child) != 0) return;
        do {
            const int tag = dwarf_tag(&child);
            if (tag == DW_TAG_subprogram) {
                Dwarf_Addr pc = 0, end = 0, base = 0;
                if (dwarf_hasattr(&child, DW_AT_declaration)) continue;
                if (dwarf_entrypc(&child, &pc) == 0) functions.emplace(pc - low, dwarf_dieoffset(&child));
                else // en plusieurs morceaux : le début est l'un d'eux
                    for (ptrdiff_t at = 0; (at = dwarf_ranges(&child, at, &base, &pc, &end)) > 0;) functions.emplace(pc - low, dwarf_dieoffset(&child));
            } else if (tag == DW_TAG_variable) {
                addGlobal(&child);
            } else if (tag == DW_TAG_namespace) {
                const char* name = dwarf_diename(&child);
                walk(&child, name ? scope + name + "::" : scope, depth + 1);
            } else if (isType(tag)) {
                const char* name = dwarf_diename(&child);
                if (!name) continue;
                const std::string full = plainTypeName(scope + name);
                if (!scope.empty()) scopedNames.emplace(dwarf_dieoffset(&child), full);
                if (!dwarf_hasattr(&child, DW_AT_declaration)) types.emplace(full, dwarf_dieoffset(&child));
                if (tag != DW_TAG_typedef && tag != DW_TAG_enumeration_type) walk(&child, scope + name + "::", depth + 1);
            }
        } while (dwarf_siblingof(&child, &child) == 0);
    }

    void addGlobal(Dwarf_Die* die)
    {
        Dwarf_Attribute a;
        Dwarf_Op* ops = nullptr;
        size_t n = 0;
        Dwarf_Die type;
        if (!dwarf_attr(die, DW_AT_location, &a) || dwarf_getlocation(&a, &ops, &n) != 0 || n != 1 || !typeOf(die, &type)) return;
        const auto address = dwarfAddress(&a, ops[0]);
        const uint64_t size = sizeOf(&type);
        if (size && address) globals.emplace(*address - low, Global{size, dwarf_dieoffset(die)});
    }

    static bool typeOf(Dwarf_Die* die, Dwarf_Die* out)
    {
        Dwarf_Attribute a;
        return dwarf_attr_integrate(die, DW_AT_type, &a) && dwarf_formref_die(&a, out);
    }
    static uint64_t sizeOf(Dwarf_Die* type)
    {
        Dwarf_Word size = 0;
        Dwarf_Die copy = *type;
        return dwarf_aggregate_size(&copy, &size) == 0 ? size : 0;
    }
    static Dwarf_Word constant(Dwarf_Die* die, unsigned name, Dwarf_Word otherwise = 0)
    {
        Dwarf_Attribute a;
        Dwarf_Word v = 0;
        return dwarf_attr_integrate(die, name, &a) && dwarf_formudata(&a, &v) == 0 ? v : otherwise;
    }
    static bool flag(Dwarf_Die* die, unsigned name)
    {
        Dwarf_Attribute a;
        bool v = false;
        return dwarf_attr_integrate(die, name, &a) && dwarf_formflag(&a, &v) == 0 && v;
    }

    std::string nameOf(Dwarf_Die* die)
    {
        const Dwarf_Off at = dwarf_dieoffset(die);
        if (const auto it = scopedNames.find(at); it != scopedNames.end()) return it->second;
        const char* name = dwarf_diename(die);
        char place[32];
        std::snprintf(place, sizeof place, "anon_%llx", static_cast<unsigned long long>(at));
        std::string full = name ? plainTypeName(name) : std::string(place);
        // Type local à une fonction, ou sans nom : connu à partir d'ici.
        if (!dwarf_hasattr(die, DW_AT_declaration)) {
            const auto [it, added] = types.emplace(full, at);
            if (!added && !name) it->second = at;
        }
        return full;
    }

    static std::string baseName(Dwarf_Die* die)
    {
        const char* spelled = dwarf_diename(die);
        const std::string name = spelled ? spelled : "";
        for (const char* kept : {"char", "wchar_t", "char8_t", "char16_t", "char32_t", "bool"})
            if (name == kept) return name;
        const int size = dwarf_bytesize(die);
        switch (constant(die, DW_AT_encoding)) {
        case DW_ATE_boolean: return size == 1 ? "bool" : size == 4 ? "unsigned int" : "unsigned char";
        case DW_ATE_float: return size == 4 ? "float" : size == 8 ? "double" : "long double";
        case DW_ATE_UTF: return size == 1 ? "char8_t" : size == 2 ? "char16_t" : "char32_t";
        case DW_ATE_signed: case DW_ATE_signed_char: return size == 1 ? "signed char" : size == 2 ? "short" : size == 4 ? "int" : size == 8 ? "long long" : "__int128";
        case DW_ATE_unsigned: case DW_ATE_unsigned_char: case DW_ATE_address:
            return size == 1 ? "unsigned char" : size == 2 ? "unsigned short" : size == 4 ? "unsigned int" : size == 8 ? "unsigned long long" : "unsigned __int128";
        default: return "?";
        }
    }

    std::string text(Dwarf_Die* die, int depth = 0)
    {
        if (depth > 16) return "?";
        Dwarf_Die inner;
        const bool has = typeOf(die, &inner);
        switch (dwarf_tag(die)) {
        case DW_TAG_pointer_type: case DW_TAG_reference_type: case DW_TAG_rvalue_reference_type: return (has ? text(&inner, depth + 1) : std::string("void")) + "*";
        case DW_TAG_const_type: case DW_TAG_volatile_type: case DW_TAG_restrict_type: case DW_TAG_atomic_type: return has ? text(&inner, depth + 1) : "void";
        case DW_TAG_array_type: {
            std::string dims;
            Dwarf_Die child;
            if (dwarf_child(die, &child) == 0)
                do {
                    if (dwarf_tag(&child) != DW_TAG_subrange_type) continue;
                    Dwarf_Word n = constant(&child, DW_AT_count);
                    if (!n) n = constant(&child, DW_AT_upper_bound, Dwarf_Word(-1)) + 1;
                    dims += "[" + std::to_string(n) + "]";
                } while (dwarf_siblingof(&child, &child) == 0);
            return has ? text(&inner, depth + 1) + dims : std::string("?");
        }
        case DW_TAG_subroutine_type: { // fn<retour;argument;…>
            std::string out = "fn<" + (has ? text(&inner, depth + 1) : std::string("void"));
            Dwarf_Die child, type;
            if (dwarf_child(die, &child) == 0)
                do {
                    if (dwarf_tag(&child) == DW_TAG_unspecified_parameters) out += ";...";
                    if (dwarf_tag(&child) == DW_TAG_formal_parameter) out += ";" + (typeOf(&child, &type) ? text(&type, depth + 1) : std::string("?"));
                } while (dwarf_siblingof(&child, &child) == 0);
            return out.size() < 1000 ? out + ">" : "code";
        }
        case DW_TAG_unspecified_type: return "void*"; // std::nullptr_t
        case DW_TAG_base_type: return baseName(die);
        case DW_TAG_structure_type: case DW_TAG_class_type: case DW_TAG_union_type: case DW_TAG_enumeration_type: case DW_TAG_typedef: return nameOf(die);
        default: return "?";
        }
    }

    DebugVariable variable(Dwarf_Die* die)
    {
        DebugVariable v;
        if (const char* name = dwarf_diename(die)) v.name = name;
        Dwarf_Die type;
        if (typeOf(die, &type)) v.type = text(&type), v.size = static_cast<uint32_t>(sizeOf(&type));
        return v;
    }

    // Classe que le C++ passe et rend par adresse, quelle que soit sa taille (constructeur de copie, destructeur).
    static bool byReference(Dwarf_Die* type)
    {
        Dwarf_Die t = *type, inner;
        for (int i = 0; i < 8; ++i) {
            const int tag = dwarf_tag(&t);
            if (tag != DW_TAG_typedef && tag != DW_TAG_const_type && tag != DW_TAG_volatile_type) break;
            if (!typeOf(&t, &inner)) return false;
            t = inner;
        }
        return constant(&t, DW_AT_calling_convention) == DW_CC_pass_by_reference;
    }

    // Place fixe dans la pile, comptée depuis le pointeur de pile à l'entrée.
    static std::optional<int64_t> stackPlace(Dwarf_Die* die, const std::optional<int64_t>& frame)
    {
        Dwarf_Attribute a;
        Dwarf_Op* ops = nullptr;
        size_t n = 0;
        if (!frame || !dwarf_attr(die, DW_AT_location, &a) || dwarf_getlocation(&a, &ops, &n) != 0 || n != 1 || ops[0].atom != DW_OP_fbreg) return std::nullopt;
        return *frame + static_cast<int64_t>(ops[0].number);
    }

    void locals(Dwarf_Die* parent, const std::optional<int64_t>& frame, DebugFunction& f, int depth)
    {
        Dwarf_Die child;
        if (depth > 12 || f.locals.size() >= 512 || dwarf_child(parent, &child) != 0) return;
        do {
            const int tag = dwarf_tag(&child);
            if (tag == DW_TAG_lexical_block) locals(&child, frame, f, depth + 1);
            if (tag != DW_TAG_variable && tag != DW_TAG_formal_parameter) continue;
            const auto place = stackPlace(&child, frame);
            if (!place) continue;
            DebugVariable v = variable(&child);
            if (v.name.empty() || !v.size) continue;
            if (tag == DW_TAG_formal_parameter) {
                if (*place >= 0) continue;  // passé par la pile : c'est l'argument lui-même
                v.name += "_local";         // copie faite par un programme non optimisé
            }
            v.place = *place;
            f.locals.push_back(std::move(v));
        } while (dwarf_siblingof(&child, &child) == 0);
    }
};

DwarfTypes::DwarfTypes(std::unique_ptr<Impl> impl) : d(std::move(impl)) {}
DwarfTypes::~DwarfTypes() = default;

std::unique_ptr<DwarfTypes> DwarfTypes::open(const std::string& path)
{
    auto impl = Impl::read(path);
    if (!impl) impl = Impl::read(Impl::debugFile(path));
    if (!impl) return nullptr;
    impl->index();
    return std::unique_ptr<DwarfTypes>(new DwarfTypes(std::move(impl)));
}

std::optional<DebugFunction> DwarfTypes::function(uint64_t offset, bool is64)
{
    const auto it = d->functions.find(offset);
    Dwarf_Die die, type;
    if (it == d->functions.end() || !dwarf_offdie(d->dw, it->second, &die)) return std::nullopt;
    const int pointer = is64 ? 8 : 4;
    DebugFunction f;
    if (const char* name = dwarf_diename(&die)) f.name = name;
    f.noReturn = Impl::flag(&die, DW_AT_noreturn);
    f.returnType = "void";
    if (Impl::typeOf(&die, &type)) {
        f.returnType = d->text(&type);
        if (Impl::byReference(&type)) { // rendue à l'adresse reçue en premier argument
            f.returnType += "*";
            f.parameters.push_back({"result", f.returnType, uint32_t(pointer), 0});
        }
    }
    Dwarf_Die child;
    if (dwarf_child(&die, &child) == 0)
        do {
            if (dwarf_tag(&child) == DW_TAG_unspecified_parameters) f.variadic = true;
            if (dwarf_tag(&child) != DW_TAG_formal_parameter) continue;
            DebugVariable p = d->variable(&child);
            if (Impl::typeOf(&child, &type) && Impl::byReference(&type)) p.type += "*", p.size = uint32_t(pointer);
            f.parameters.push_back(std::move(p));
        } while (dwarf_siblingof(&child, &child) == 0);
    Dwarf_Attribute a;
    Dwarf_Op* ops = nullptr;
    size_t n = 0;
    std::optional<int64_t> frame;
    if (dwarf_attr_integrate(&die, DW_AT_frame_base, &a) && dwarf_getlocation(&a, &ops, &n) == 0 && n == 1) {
        if (ops[0].atom == DW_OP_call_frame_cfa) frame = pointer;                                        // au-dessus de l'adresse de retour
        else if (ops[0].atom == (is64 ? DW_OP_reg6 : DW_OP_reg5)) frame = -pointer;                       // rbp après « push rbp ; mov rbp, rsp »
    }
    d->locals(&die, frame, f, 0);
    return f;
}

std::optional<DebugVariable> DwarfTypes::global(uint64_t offset)
{
    auto it = d->globals.upper_bound(offset);
    if (it == d->globals.begin()) return std::nullopt;
    --it;
    Dwarf_Die die;
    if (offset - it->first >= it->second.size || !dwarf_offdie(d->dw, it->second.die, &die)) return std::nullopt;
    DebugVariable v = d->variable(&die);
    v.place = static_cast<int64_t>(it->first);
    if (v.name.empty()) return std::nullopt;
    return v;
}

std::optional<DebugType> DwarfTypes::type(const std::string& name)
{
    const auto it = d->types.find(name);
    Dwarf_Die die, child, inner;
    if (it == d->types.end() || !dwarf_offdie(d->dw, it->second, &die)) return std::nullopt;
    DebugType t;
    t.name = name;
    const int tag = dwarf_tag(&die);
    if (tag == DW_TAG_typedef) {
        t.kind = DebugType::Kind::Typedef;
        t.target = Impl::typeOf(&die, &inner) ? d->text(&inner) : "void";
        return t;
    }
    t.size = Impl::sizeOf(&die);
    t.kind = tag == DW_TAG_enumeration_type ? DebugType::Kind::Enum : tag == DW_TAG_union_type ? DebugType::Kind::Union : DebugType::Kind::Struct;
    if (dwarf_child(&die, &child) != 0) return t;
    do {
        const int kind = dwarf_tag(&child);
        if (kind == DW_TAG_enumerator) {
            Dwarf_Attribute a;
            Dwarf_Sword value = 0;
            if (const char* n = dwarf_diename(&child); n && dwarf_attr(&child, DW_AT_const_value, &a) && dwarf_formsdata(&a, &value) == 0) t.values.emplace_back(n, value);
            continue;
        }
        if (kind != DW_TAG_member && kind != DW_TAG_inheritance) continue;
        if (dwarf_hasattr(&child, DW_AT_bit_size) || dwarf_hasattr(&child, DW_AT_external) || !Impl::typeOf(&child, &inner)) continue;
        Dwarf_Attribute a;
        Dwarf_Word at = 0;
        if (dwarf_attr(&child, DW_AT_data_member_location, &a) && dwarf_formudata(&a, &at) != 0) continue; // base virtuelle : place calculée
        DebugType::Field f;
        f.type = d->text(&inner);
        f.offset = static_cast<uint32_t>(at);
        f.size = static_cast<uint32_t>(Impl::sizeOf(&inner));
        if (const char* n = dwarf_diename(&child)) f.name = n;
        else if (kind == DW_TAG_inheritance) {
            const std::string base = f.type.substr(0, f.type.find('<')); // « std::_Vector_base<int> » → « super__Vector_base »
            f.name = "super_" + base.substr(base.rfind(':') + 1);
        }
        else f.name = "field_" + std::to_string(at);
        if (f.size > 0 && t.fields.size() < 4096) t.fields.push_back(std::move(f));
    } while (dwarf_siblingof(&child, &child) == 0);
    return t;
}

#else
struct DwarfTypes::Impl {};
DwarfTypes::DwarfTypes(std::unique_ptr<Impl> impl) : d(std::move(impl)) {}
DwarfTypes::~DwarfTypes() = default;
std::unique_ptr<DwarfTypes> DwarfTypes::open(const std::string&) { return nullptr; }
std::optional<DebugFunction> DwarfTypes::function(uint64_t, bool) { return std::nullopt; }
std::optional<DebugVariable> DwarfTypes::global(uint64_t) { return std::nullopt; }
std::optional<DebugType> DwarfTypes::type(const std::string&) { return std::nullopt; }
#endif

} // namespace cm
