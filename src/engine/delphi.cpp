// DollyDbg - noms de fonctions des programmes Delphi et C++Builder (RTTI des VMT). Voir delphi.hpp.
#include "delphi.hpp"

#include "process.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <unordered_map>
#include <unordered_set>

namespace cm {

namespace {

uint64_t le(const uint8_t* p, unsigned n)
{
    uint64_t v = 0;
    for (unsigned i = n; i-- > 0;) v = (v << 8) | p[i];
    return v;
}

constexpr uint64_t kMaxImage = 1ull << 30; // garde-fou : 1 Gio

struct PeLayout {
    unsigned pointerSize = 0;
    uint64_t imageBase = 0, sizeOfImage = 0, sizeOfHeaders = 0;
    struct Section {
        uint64_t va, virtualSize, rawOffset, rawSize;
        bool code;
    };
    std::vector<Section> sections;
};

// En-têtes PE (au moins les 4 premiers Kio du module ou du fichier).
std::optional<PeLayout> parseHeaders(const std::vector<uint8_t>& h)
{
    auto at = [&](uint64_t off, unsigned n) -> std::optional<uint64_t> {
        if (off + n > h.size()) return std::nullopt;
        return le(h.data() + off, n);
    };
    if (at(0, 2) != 0x5A4Du) return std::nullopt;
    const auto nt = at(0x3C, 4);
    if (!nt || at(*nt, 4) != 0x4550u) return std::nullopt;
    const auto nsec = at(*nt + 6, 2), optSize = at(*nt + 20, 2);
    const uint64_t opt = *nt + 24;
    const auto magic = at(opt, 2);
    if (!nsec || !optSize || !magic || (*magic != 0x10B && *magic != 0x20B)) return std::nullopt;
    PeLayout l;
    l.pointerSize = *magic == 0x20B ? 8 : 4;
    const auto base = l.pointerSize == 8 ? at(opt + 24, 8) : at(opt + 28, 4);
    const auto size = at(opt + 56, 4), hdrs = at(opt + 60, 4);
    if (!base || !size || !hdrs || *size == 0 || *size > kMaxImage) return std::nullopt;
    l.imageBase = *base;
    l.sizeOfImage = *size;
    l.sizeOfHeaders = std::min<uint64_t>(*hdrs, *size);
    for (uint64_t i = 0, s = opt + *optSize; i < *nsec && i < 96; ++i, s += 40) {
        const auto vsize = at(s + 8, 4), va = at(s + 12, 4), rsize = at(s + 16, 4), rptr = at(s + 20, 4), chars = at(s + 36, 4);
        if (!vsize || !va || !rsize || !rptr || !chars) return std::nullopt;
        if (*va >= l.sizeOfImage) continue;
        // IMAGE_SCN_CNT_CODE (0x20) ou IMAGE_SCN_MEM_EXECUTE (0x20000000).
        l.sections.push_back({*va, *vsize ? *vsize : *rsize, *rptr, *rsize, (*chars & 0x20000020u) != 0});
    }
    return l;
}

void fillCode(PeImageView& v, const PeLayout& l)
{
    for (const auto& s : l.sections)
        if (s.code) v.code.emplace_back(v.base + s.va, v.base + std::min(s.va + s.virtualSize, l.sizeOfImage));
}

// ------------------------------------------------------------------------------------- analyse

class Reader {
public:
    explicit Reader(const PeImageView& v) : v_(v), ps_(v.pointerSize) {}
    bool has(uint64_t va, uint64_t n) const { return va >= v_.base && va - v_.base <= v_.bytes.size() && n <= v_.bytes.size() - (va - v_.base); }
    uint64_t u(uint64_t va, unsigned n) const { return has(va, n) ? le(v_.bytes.data() + (va - v_.base), n) : 0; }
    uint64_t ptr(uint64_t va) const { return u(va, ps_); }
    int64_t i16(uint64_t va) const { return static_cast<int16_t>(u(va, 2)); }
    int64_t i32(uint64_t va) const { return static_cast<int32_t>(u(va, 4)); }
    bool isCode(uint64_t va) const
    {
        for (const auto& [a, b] : v_.code)
            if (va >= a && va < b) return true;
        return false;
    }
    // ShortString : un octet de longueur, puis les caractères (UTF-8 depuis Delphi 2009).
    std::optional<std::string> shortString(uint64_t va) const
    {
        if (!has(va, 1)) return std::nullopt;
        const uint64_t n = u(va, 1);
        if (!has(va + 1, n)) return std::nullopt;
        const auto* p = v_.bytes.data() + (va + 1 - v_.base);
        return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
    }
    unsigned ps() const { return ps_; }

private:
    const PeImageView& v_;
    unsigned ps_;
};

// Nom de classe ou de méthode plausible : identifiant Delphi, génériques compris (TList<System.Integer>).
bool identifier(const std::string& s)
{
    if (s.empty()) return false;
    const auto c0 = static_cast<unsigned char>(s[0]);
    if (!(std::isalpha(c0) || c0 == '_' || c0 == '@' || c0 >= 0x80)) return false;
    for (unsigned char c : s)
        if (!(std::isalnum(c) || c == '_' || c == '@' || c == '<' || c == '>' || c == '.' || c == ',' || c == ':' || c >= 0x80)) return false;
    return true;
}

// Champs de l'en-tête placé avant la VMT, en pointeurs depuis son début (vmtSelfPtr).
enum Field { SelfPtr, IntfTable, AutoTable, InitTable, TypeInfo, FieldTable, MethodTable, DynamicTable, ClassName, InstanceSize, Parent, FirstVirtual };

const char* const kSystemVirtuals[] = {"Equals", "GetHashCode", "ToString", "SafeCallException", "AfterConstruction", "BeforeDestruction",
                                       "Dispatch", "DefaultHandler", "NewInstance", "FreeInstance", "Destroy"};

struct Layout {
    unsigned slots;
    uint64_t field(uint64_t vmt, Field f, unsigned ps) const { return vmt - uint64_t(slots) * ps + uint64_t(f) * ps; }
    // Méthodes virtuelles de TObject rangées avant la VMT : décalage (négatif, en octets) et nom.
    std::vector<std::pair<int64_t, std::string>> systemVirtuals(unsigned ps) const
    {
        std::vector<std::pair<int64_t, std::string>> out;
        const unsigned count = slots - FirstVirtual;              // 8, 11 ou 14
        const unsigned skip = count >= 11 ? 0 : 11 - count;       // Delphi ancien : ni Equals ni GetHashCode ni ToString
        int64_t off = -int64_t(count) * ps;
        for (unsigned i = skip; i < 11; ++i, off += ps) out.emplace_back(off, kSystemVirtuals[i]);
        for (unsigned i = 1; off < 0; ++i, off += ps) out.emplace_back(off, "CPP_ABI_" + std::to_string(i));
        return out;
    }
};

bool plausibleVmt(const Reader& r, const Layout& l, uint64_t vmt)
{
    const unsigned ps = r.ps();
    const auto name = r.shortString(r.ptr(l.field(vmt, ClassName, ps)));
    if (!name || !identifier(*name)) return false;
    const int64_t size = r.i32(l.field(vmt, InstanceSize, ps));
    if (size < int64_t(ps) || size > (1 << 24)) return false;
    const uint64_t parent = r.ptr(l.field(vmt, Parent, ps));
    return parent == 0 || r.has(parent, ps);
}

} // namespace

std::optional<PeImageView> peImageFromProcess(const Process& proc, uint64_t base)
{
    std::vector<uint8_t> head(0x1000);
    if (proc.read(base, head.data(), head.size()) < 0x200) return std::nullopt;
    const auto l = parseHeaders(head);
    if (!l) return std::nullopt;
    PeImageView v;
    v.base = base;
    v.pointerSize = l->pointerSize;
    v.bytes.assign(static_cast<size_t>(l->sizeOfImage), 0);
    std::memcpy(v.bytes.data(), head.data(), std::min<size_t>(head.size(), v.bytes.size()));
    // Par blocs : une page illisible (garde, section non engagée) ne fait perdre qu'un bloc.
    constexpr uint64_t kChunk = 1 << 20;
    for (const auto& s : l->sections) {
        const uint64_t end = std::min(s.va + s.virtualSize, l->sizeOfImage);
        for (uint64_t a = s.va; a < end; a += kChunk)
            proc.read(base + a, v.bytes.data() + a, static_cast<size_t>(std::min(kChunk, end - a)));
    }
    fillCode(v, *l);
    return v;
}

std::optional<PeImageView> peImageFromFile(const std::string& path, std::string* error)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        if (error) *error = "fichier illisible";
        return std::nullopt;
    }
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto l = parseHeaders(raw);
    if (!l) {
        if (error) *error = "pas un fichier PE";
        return std::nullopt;
    }
    PeImageView v;
    v.base = l->imageBase;
    v.pointerSize = l->pointerSize;
    v.bytes.assign(static_cast<size_t>(l->sizeOfImage), 0);
    std::memcpy(v.bytes.data(), raw.data(), static_cast<size_t>(std::min<uint64_t>({l->sizeOfHeaders, raw.size(), l->sizeOfImage})));
    for (const auto& s : l->sections) {
        if (s.rawOffset >= raw.size()) continue;
        const uint64_t n = std::min({s.rawSize, s.virtualSize, raw.size() - s.rawOffset, l->sizeOfImage - s.va});
        std::memcpy(v.bytes.data() + s.va, raw.data() + s.rawOffset, static_cast<size_t>(n));
    }
    fillCode(v, *l);
    return v;
}

std::optional<DelphiInfo> delphiRtti(const PeImageView& image)
{
    const unsigned ps = image.pointerSize;
    if ((ps != 4 && ps != 8) || image.bytes.size() < 256) return std::nullopt;
    const Reader r(image);
    static const unsigned kLayouts[] = {25, 22, 19};

    // 1. Candidats : un pointeur qui vise l'adresse située 'slots' pointeurs plus loin.
    std::unordered_map<unsigned, std::vector<uint64_t>> candidates;
    const uint8_t* data = image.bytes.data();
    const size_t n = image.bytes.size();
    for (size_t off = 0; off + ps <= n; off += ps) {
        const uint64_t v = ps == 8 ? le(data + off, 8) : le(data + off, 4);
        const uint64_t at = image.base + off;
        if (v <= at || v - at > 25u * ps || (v - at) % ps) continue;
        const auto slots = static_cast<unsigned>((v - at) / ps);
        if (slots == 25 || slots == 22 || slots == 19) candidates[slots].push_back(v);
    }

    // 2. Disposition retenue : celle qui donne le plus de VMT plausibles, TObject (sans parent) compris.
    Layout layout{0};
    std::vector<uint64_t> vmts;
    for (unsigned slots : kLayouts) {
        const Layout l{slots};
        std::vector<uint64_t> ok;
        bool hasTObject = false;
        for (uint64_t vmt : candidates[slots]) {
            if (!plausibleVmt(r, l, vmt)) continue;
            ok.push_back(vmt);
            if (!hasTObject && r.ptr(l.field(vmt, Parent, ps)) == 0 && r.shortString(r.ptr(l.field(vmt, ClassName, ps))) == "TObject")
                hasTObject = true;
        }
        if (hasTObject && ok.size() > vmts.size()) layout = l, vmts = std::move(ok);
    }
    if (vmts.empty()) return std::nullopt;
    std::sort(vmts.begin(), vmts.end());
    vmts.erase(std::unique(vmts.begin(), vmts.end()), vmts.end());
    const std::unordered_set<uint64_t> vmtSet(vmts.begin(), vmts.end());
    const uint64_t hdr = uint64_t(layout.slots) * ps;

    DelphiInfo info;
    info.pointerSize = ps;
    info.headerSlots = layout.slots;

    // 3. Classes.
    std::unordered_map<uint64_t, size_t> classIndex;
    for (uint64_t vmt : vmts) {
        DelphiClass c;
        c.vmt = vmt;
        c.name = *r.shortString(r.ptr(layout.field(vmt, ClassName, ps)));
        c.instanceSize = static_cast<int32_t>(r.i32(layout.field(vmt, InstanceSize, ps)));
        // vmtParent : adresse d'une variable qui contient la VMT parente (indirection des paquets).
        if (const uint64_t pp = r.ptr(layout.field(vmt, Parent, ps)); pp && vmtSet.count(r.ptr(pp))) c.parentVmt = r.ptr(pp);
        else if (pp && vmtSet.count(pp)) c.parentVmt = pp; // très anciens compilateurs : pointeur direct
        // TTypeInfo (tkClass = 7) : Kind, Name ; TTypeData : ClassType, ParentInfo, PropCount (2), UnitName.
        if (const uint64_t ti = r.ptr(layout.field(vmt, TypeInfo, ps)); ti && r.u(ti, 1) == 7)
            if (const auto tn = r.shortString(ti + 1))
                if (auto unit = r.shortString(ti + 2 + tn->size() + 2 * ps + 2); unit && identifier(*unit)) c.unit = std::move(*unit);
        classIndex[vmt] = info.classes.size();
        info.classes.push_back(std::move(c));
    }

    // Nombre d'emplacements virtuels : jusqu'à la première table annexe, la VMT suivante, ou un pointeur hors du code.
    auto virtualCount = [&](uint64_t vmt) -> uint64_t {
        uint64_t limit = vmt + 8192ull * ps;
        for (Field f : {IntfTable, AutoTable, InitTable, TypeInfo, FieldTable, MethodTable, DynamicTable, ClassName}) {
            const uint64_t p = r.ptr(layout.field(vmt, f, ps));
            if (p > vmt && p < limit) limit = p;
        }
        uint64_t count = 0;
        for (uint64_t a = vmt; a + ps <= limit; a += ps, ++count) {
            if (a != vmt && vmtSet.count(a + hdr)) break; // en-tête de la VMT suivante
            if (!r.isCode(r.ptr(a))) break;
        }
        return count;
    };
    std::unordered_map<uint64_t, uint64_t> vcount;
    for (uint64_t vmt : vmts) vcount[vmt] = virtualCount(vmt);

    // 4. Fonctions. Un nom exact (RTTI) remplace un nom d'emplacement ; sinon le premier trouvé reste.
    std::unordered_map<uint64_t, DelphiFunction> fn;
    auto add = [&](uint64_t addr, std::string name, bool exact) {
        if (!r.isCode(addr)) return;
        auto [it, inserted] = fn.try_emplace(addr, DelphiFunction{addr, name, exact});
        if (!inserted && exact && !it->second.exact) it->second = DelphiFunction{addr, std::move(name), true};
    };
    char buf[32];
    const auto system = layout.systemVirtuals(ps);
    for (const auto& c : info.classes) {
        const uint64_t vmt = c.vmt, parent = c.parentVmt;
        // Méthodes virtuelles : seulement celles que la classe introduit ou redéfinit.
        for (const auto& [off, name] : system) {
            const uint64_t code = r.ptr(vmt + off);
            if (!parent || r.ptr(parent + off) != code) add(code, c.name + "." + name, true);
        }
        const uint64_t pcount = parent ? vcount[parent] : 0;
        for (uint64_t i = 0; i < vcount[vmt]; ++i) {
            const uint64_t code = r.ptr(vmt + i * ps);
            if (i < pcount && r.ptr(parent + i * ps) == code) continue;
            std::snprintf(buf, sizeof buf, ".virt_0x%llX", static_cast<unsigned long long>(i * ps));
            add(code, c.name + buf, false);
        }
        // Méthodes dynamiques : Count, Count indices (SmallInt), Count adresses. Indice ≥ 0 : message Windows.
        if (const uint64_t dt = r.ptr(layout.field(vmt, DynamicTable, ps)); dt && r.has(dt, 2)) {
            const uint64_t count = r.u(dt, 2);
            if (count < 4096)
                for (uint64_t i = 0; i < count; ++i) {
                    const int64_t index = r.i16(dt + 2 + 2 * i);
                    if (index >= 0) std::snprintf(buf, sizeof buf, ".msg_0x%04llX", static_cast<unsigned long long>(index));
                    else std::snprintf(buf, sizeof buf, ".dyn_%lld", static_cast<long long>(index));
                    add(r.ptr(dt + 2 + 2 * count + i * ps), c.name + buf, false);
                }
        }
        // Table des méthodes : entrées publiées {Len, Code, Name}, puis (Delphi 2010+) entrées étendues
        // {Entry, Flags, VirtualIndex} vers des entrées de même forme : méthodes publiques notamment.
        const uint64_t mt = r.ptr(layout.field(vmt, MethodTable, ps));
        if (!mt || !r.has(mt, 2)) continue;
        auto entry = [&](uint64_t e) {
            if (auto name = r.shortString(e + 2 + ps); name && identifier(*name)) add(r.ptr(e + 2), c.name + "." + *name, true);
        };
        uint64_t p = mt + 2;
        const uint64_t count = r.u(mt, 2);
        bool sane = true;
        for (uint64_t i = 0; i < count && sane; ++i) {
            const uint64_t len = r.u(p, 2);
            if (len < 3 + ps || !r.has(p, len)) sane = false;
            else entry(p), p += len;
        }
        if (!sane || layout.slots < 22 || !r.has(p, 2)) continue;
        const uint64_t ex = r.u(p, 2);
        if (ex > 20000) continue;
        p += 2;
        for (uint64_t i = 0; i < ex && r.has(p, ps + 4); ++i, p += ps + 4)
            if (const uint64_t e = r.ptr(p); r.has(e, 3 + ps)) entry(e);
    }

    info.functions.reserve(fn.size());
    for (auto& [addr, f] : fn) info.functions.push_back(std::move(f));
    std::sort(info.functions.begin(), info.functions.end(), [](const auto& a, const auto& b) { return a.address < b.address; });
    return info;
}

} // namespace cm
