#include "cppclasses.hpp"

#include "analysis.hpp"
#include "disasm.hpp"
#include "process.hpp"
#include "symbols.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace cm {

namespace {
constexpr size_t kMostMethods = 4096;
constexpr int kDepth = 32; // classes de base imbriquées

class Reader {
public:
    Reader(const Process& proc, uint64_t base, uint64_t end, bool is64, const std::vector<std::pair<uint64_t, uint64_t>>& data)
        : proc_(proc), base_(base), end_(end), ps_(is64 ? 8 : 4)
    {
        for (const MemoryRegion& r : proc.regions())
            if (r.readable) regions_.push_back({r.base, r.end(), r.executable});
        std::sort(regions_.begin(), regions_.end(), [](const Region& a, const Region& b) { return a.start < b.start; });
        for (const auto& [from, to] : data) {
            const uint64_t start = (from + ps_ - 1) & ~uint64_t(ps_ - 1);
            if (to <= start || to - start > (512u << 20)) continue;
            Span s{start, std::vector<uint8_t>(static_cast<size_t>(to - start))};
            s.bytes.resize(proc.read(start, s.bytes.data(), s.bytes.size()));
            spans_.push_back(std::move(s));
        }
    }

    std::vector<CppClass> read()
    {
        forEachWord([&](const Span& s, size_t i) { // descriptions de type (Itanium)
            const uint64_t vptr = word(s, i);
            if (!vptr || i + 2 * ps_ > s.bytes.size()) return;
            const uint64_t name = word(s, i + ps_);
            if (name < 4096 || !region(vptr) || !region(name)) return;
            if (const auto c = peek(name); c && !typeNameStart(*c)) return;
            if (kindOf(vptr) != Kind::None) itanium(s.start + i);
        });
        forEachWord([&](const Span& s, size_t i) { // tables des méthodes virtuelles
            // Une case vide : destructeur d'une classe abstraite, ou méthode pure avec MinGW.
            if (i + 2 * ps_ > s.bytes.size() || (word(s, i + ps_) && !isCode(word(s, i + ps_)))) return;
            const uint64_t v = word(s, i);
            if (v < 4096) return;
            CppClass* c = nullptr;
            int64_t offset = 0;
            if (v >= base_ && v < end_)
                if (const auto found = microsoft(v)) c = found->first, offset = found->second;
            if (!c && i >= ps_) {
                const int64_t top = ps_ == 8 ? static_cast<int64_t>(word(s, i - ps_)) : static_cast<int32_t>(word(s, i - ps_));
                if (top > 0 || top < -(int64_t(1) << 24) || !region(v)) return;
                c = itanium(v);
                offset = -top;
            }
            if (!c) return;
            CppClass::Table t;
            t.address = s.start + i + ps_;
            t.offset = offset;
            size_t empty = 0;
            for (size_t at = i + ps_; at + ps_ <= s.bytes.size() && t.methods.size() < kMostMethods; at += ps_) {
                const uint64_t method = word(s, at);
                if (method ? !isCode(method) : ++empty > 64) break;
                t.methods.push_back(method);
            }
            while (!t.methods.empty() && !t.methods.back()) t.methods.pop_back();
            if (!t.methods.empty()) c->tables.push_back(std::move(t));
        });
        std::vector<CppClass> out;
        for (auto& [at, c] : classes_) {
            if (!c) continue;
            // Même place, plusieurs tables : celle d'abord de l'objet complet, puis celles de sa construction comme classe de base.
            std::stable_sort(c->tables.begin(), c->tables.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
            if (!c->tables.empty() || (at >= base_ && at < end_)) out.push_back(std::move(*c));
        }
        std::sort(out.begin(), out.end(), [](const CppClass& a, const CppClass& b) { return a.name != b.name ? a.name < b.name : a.typeInfo < b.typeInfo; });
        return out;
    }

private:
    struct Region {
        uint64_t start, end;
        bool code;
    };
    struct Span {
        uint64_t start;
        std::vector<uint8_t> bytes;
    };
    enum class Kind : uint8_t { None, Class, Single, Multiple };

    uint64_t word(const Span& s, size_t i) const
    {
        uint64_t v = 0;
        std::memcpy(&v, s.bytes.data() + i, ps_);
        return v;
    }
    void forEachWord(const std::function<void(const Span&, size_t)>& f) const
    {
        for (const Span& s : spans_)
            for (size_t i = 0; i + ps_ <= s.bytes.size(); i += ps_) f(s, i);
    }
    const Region* region(uint64_t at) const
    {
        auto it = std::upper_bound(regions_.begin(), regions_.end(), at, [](uint64_t a, const Region& r) { return a < r.start; });
        return it != regions_.begin() && at < std::prev(it)->end ? &*std::prev(it) : nullptr;
    }
    bool isCode(uint64_t at) const
    {
        const Region* r = at >= 4096 ? region(at) : nullptr;
        return r && r->code;
    }
    std::optional<char> peek(uint64_t at) const // octet des données du module, sans appel système
    {
        for (const Span& s : spans_)
            if (at >= s.start && at - s.start < s.bytes.size()) return static_cast<char>(s.bytes[at - s.start]);
        return std::nullopt;
    }
    uint64_t pointer(uint64_t at) const
    {
        uint64_t v = 0;
        return proc_.readExact(at, &v, ps_) ? v : 0;
    }
    uint32_t dword(uint64_t at) const
    {
        uint32_t v = 0;
        return proc_.readExact(at, &v, 4) ? v : 0;
    }
    std::string text(uint64_t at) const
    {
        std::string out(2048, '\0');
        out.resize(proc_.read(at, out.data(), out.size()));
        const size_t end = out.find('\0');
        if (end == std::string::npos) return {};
        out.resize(end);
        return std::all_of(out.begin(), out.end(), [](unsigned char c) { return c > 32 && c < 127; }) ? out : std::string();
    }

    // ---------------------------------------------------------------- Itanium
    static bool typeNameStart(char c) { return c == '*' || (c >= '0' && c <= '9') || c == 'N' || c == 'S' || c == 'Z'; }
    // Une description de type est un objet de __class_type_info ou d'une classe dérivée ; la table de celle-ci a elle-même sa description,
    // dont le nom ne change pas d'une bibliothèque C++ à l'autre.
    Kind kindOf(uint64_t vptr)
    {
        const auto [it, added] = kinds_.try_emplace(vptr, Kind::None);
        if (!added) return it->second;
        const uint64_t info = pointer(vptr - ps_);
        const uint64_t name = info ? pointer(info + ps_) : 0;
        if (!name) return Kind::None;
        std::string n = text(name);
        if (!n.empty() && n.front() == '*') n.erase(0, 1);
        return it->second = n == "N10__cxxabiv117__class_type_infoE" ? Kind::Class : n == "N10__cxxabiv120__si_class_type_infoE" ? Kind::Single
                          : n == "N10__cxxabiv121__vmi_class_type_infoE" ? Kind::Multiple : Kind::None;
    }
    CppClass* itanium(uint64_t at)
    {
        const auto [it, added] = classes_.try_emplace(at);
        if (!added) return it->second ? &*it->second : nullptr;
        const uint64_t vptr = pointer(at);
        const Kind kind = vptr ? kindOf(vptr) : Kind::None;
        if (kind == Kind::None) return nullptr;
        CppClass c;
        c.typeInfo = at;
        c.name = itaniumName(at);
        if (c.name.empty()) return nullptr;
        if (kind == Kind::Single) {
            const uint64_t base = pointer(at + 2 * ps_);
            c.bases.push_back({itaniumName(base), base, 0, false});
        } else if (kind == Kind::Multiple) {
            const uint32_t count = std::min<uint32_t>(dword(at + 2 * ps_ + 4), 256);
            for (uint32_t i = 0; i < count; ++i) {
                const uint64_t entry = at + 2 * ps_ + 8 + uint64_t(i) * 2 * ps_, base = pointer(entry), flags = pointer(entry + ps_);
                const int64_t where = ps_ == 8 ? static_cast<int64_t>(flags) >> 8 : static_cast<int32_t>(flags) >> 8;
                const bool isVirtual = flags & 1;
                c.bases.push_back({itaniumName(base), base, isVirtual ? -1 : where, isVirtual});
            }
        }
        std::erase_if(c.bases, [](const CppClass::Base& b) { return b.name.empty(); });
        it->second = std::move(c);
        return &*it->second;
    }
    std::string itaniumName(uint64_t info) const
    {
        const uint64_t at = info ? pointer(info + ps_) : 0;
        std::string raw = at ? text(at) : std::string();
        if (!raw.empty() && raw.front() == '*') raw.erase(0, 1);
        if (raw.empty() || !typeNameStart(raw.front())) return {};
        const std::string full = demangle("_ZTS" + raw);
        static constexpr std::string_view prefix = "typeinfo name for ";
        return full.starts_with(prefix) ? full.substr(prefix.size()) : raw;
    }

    // ---------------------------------------------------------------- Visual C++
    // Avant la table, l'adresse d'un « complete object locator » ; en 64 bits, ce qu'il désigne est relatif à l'image.
    std::optional<std::pair<CppClass*, int64_t>> microsoft(uint64_t locator)
    {
        const bool relative = ps_ == 8;
        uint32_t l[6] = {};
        if (locator & 3) return std::nullopt;
        const auto known = locators_.find(locator);
        if (known != locators_.end()) return known->second;
        auto& out = locators_[locator];
        if (!proc_.readExact(locator, l, relative ? 24 : 20) || l[0] != (relative ? 1u : 0u) || l[1] > (1u << 24)) return out;
        if (relative && base_ + l[5] != locator) return out;
        const uint64_t type = address(l[3]), hierarchy = address(l[4]);
        const std::string name = microsoftName(type);
        if (name.empty()) return out;
        auto& slot = classes_[type];
        if (!slot) {
            CppClass c;
            c.typeInfo = type;
            c.microsoft = true;
            c.name = name;
            const uint32_t count = std::min<uint32_t>(dword(hierarchy + 8), 1024);
            const uint64_t list = address(dword(hierarchy + 12));
            for (uint32_t i = 1; i < count;) { // la classe elle-même, puis chaque base suivie des siennes
                const uint64_t b = address(dword(list + uint64_t(i) * 4));
                CppClass::Base base{microsoftName(address(dword(b))), address(dword(b)), static_cast<int32_t>(dword(b + 8)), dword(b + 12) != 0xFFFFFFFFu};
                if (base.isVirtual) base.offset = -1;
                if (base.name.empty()) break;
                c.bases.push_back(std::move(base));
                i += 1 + std::min<uint32_t>(dword(b + 4), count);
            }
            slot = std::move(c);
        }
        return out = std::make_pair(&*slot, static_cast<int64_t>(l[1]));
    }
    uint64_t address(uint32_t v) const { return v && ps_ == 8 ? base_ + v : v; }
    std::string microsoftName(uint64_t type) const
    {
        const std::string raw = type >= base_ && type < end_ ? text(type + 2 * ps_) : std::string();
        if (!raw.starts_with(".?A")) return {};
        std::string full = demangle("??_R0" + raw.substr(1) + "@8");
        const size_t end = full.find(" `RTTI");
        if (end == std::string::npos) return raw.substr(4);
        full.resize(end);
        for (const std::string_view word : {"class ", "struct ", "union "}) // « Box<struct Item> » compris
            for (size_t at = 0; (at = full.find(word, at)) != std::string::npos;) {
                if (at && (std::isalnum(static_cast<unsigned char>(full[at - 1])) || full[at - 1] == '_')) ++at;
                else full.erase(at, word.size());
            }
        return full;
    }

    const Process& proc_;
    const uint64_t base_, end_;
    const size_t ps_;
    std::vector<Region> regions_;
    std::vector<Span> spans_;
    std::unordered_map<uint64_t, Kind> kinds_;
    std::map<uint64_t, std::optional<CppClass>> classes_; // par adresse de description ; vide : ce n'en est pas une
    std::unordered_map<uint64_t, std::optional<std::pair<CppClass*, int64_t>>> locators_;
};

std::string lastPart(const std::string& name) // « Player::what() const » → « what »
{
    const std::string s = shortSymbolName(name);
    const size_t at = s.rfind("::");
    std::string out = at == std::string::npos ? s : s.substr(at + 2);
    if (out.ends_with(" const")) out.resize(out.size() - 6);
    if (const size_t end = out.find_first_of(" [@("); end != std::string::npos && !out.starts_with("operator")) out.resize(end);
    return out;
}

std::string hexOffset(uint64_t v)
{
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}
} // namespace

bool CppClass::library() const
{
    for (const std::string_view prefix : {"std::", "__cxxabiv1::", "__gnu_cxx::", "__crt_", "stdext::", "Concurrency::", "__scrt_"})
        if (name.starts_with(prefix)) return true;
    return name == "type_info" || name.find("std::") < name.find('<'); // std::_Ref_count_obj<…>, (anonymous)::std…
}

std::string CppClass::shortName() const
{
    size_t from = 0; // après le dernier « :: » qui n'est pas dans des arguments
    int depth = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        if (std::strchr("<({[", name[i])) ++depth;
        else if (std::strchr(">)}]", name[i])) --depth;
        else if (depth == 0 && name.compare(i, 2, "::") == 0) from = i + 2;
    }
    const std::string last = name.substr(from);
    const size_t arguments = last.find('<');
    return arguments == std::string::npos || arguments == 0 ? last : last.substr(0, arguments);
}

std::vector<CppClass> readCppClasses(const Process& proc, uint64_t base, uint64_t end, bool is64, const std::vector<std::pair<uint64_t, uint64_t>>& data)
{
    return Reader(proc, base, end, is64, data).read();
}

int nameCppMethods(const Process& proc, SymbolTable* symbols, ModuleAnalysis& a)
{
    if (a.classes.empty()) return 0;
    const bool is64 = proc.codeIs64(a.module.base);
    const uint64_t ps = is64 ? 8 : 4;
    uint8_t mz[2] = {};
    const bool windows = proc.read(a.module.base, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z';

    // Le code désigne une autre table à l'intérieur de celle-ci : une classe sans RTTI la suit.
    for (CppClass& c : a.classes)
        for (CppClass::Table& t : c.tables)
            for (size_t i = 1; i < t.methods.size(); ++i)
                if (a.refCount(t.address + i * ps)) {
                    t.methods.resize(i);
                    break;
                }

    std::unordered_map<uint64_t, const CppClass*> byType;
    for (const CppClass& c : a.classes) byType[c.typeInfo] = &c;
    auto function = [&](uint64_t at) -> AnalyzedFunction* {
        auto it = std::lower_bound(a.functions.begin(), a.functions.end(), at, [](const AnalyzedFunction& f, uint64_t x) { return f.start < x; });
        return it != a.functions.end() && it->start == at ? &*it : nullptr;
    };
    auto nameOf = [&](uint64_t at) -> std::string { // nom connu d'une fonction, de ce module ou d'un autre
        if (const AnalyzedFunction* f = function(at); f && f->named()) return f->name.find(" / ") == std::string::npos ? f->name : std::string();
        if (symbols)
            if (const auto hit = symbols->lookup(at); hit && hit->offset == 0) return hit->name;
        return {};
    };
    auto calleeName = [&](const Instruction& i) -> std::string {
        if (i.target) return nameOf(*i.target);
        if (const auto slot = i.fixedAddress(is64); slot && symbols) return symbols->importAt(*slot).value_or(std::string());
        return {};
    };

    // Destructeur qui libère l'objet. Itanium : case qui suit celle du destructeur simple. Visual C++ : une seule case, dont
    // l'argument dit s'il faut libérer.
    struct Deleting {
        bool yes = false;
        uint64_t size = 0;
    };
    std::unordered_map<uint64_t, Deleting> deletes;
    uint64_t release = 0; // « operator delete » sans nom, reconnu à son usage
    auto deleting = [&](uint64_t at) -> Deleting {
        const auto [it, added] = deletes.try_emplace(at);
        if (!added) return it->second;
        const AnalyzedFunction* f = function(at);
        if (!f || f->size > 1024) return {};
        std::optional<uint64_t> size, pushed;
        bool flag = false, calls = false;
        int count = 0;
        for (const Instruction& i : disassemble(proc, f->start, static_cast<size_t>(std::min<uint64_t>(f->size, 400)))) {
            if (i.address >= f->start + f->size || ++count > 200) break;
            const std::string into = i.operands.substr(0, i.operands.find(','));
            if (i.mnemonic == "test" && i.imm == 1) flag = true;
            if (i.mnemonic == "push" && i.imm) pushed = static_cast<uint64_t>(*i.imm);
            if (!is64 && i.mnemonic == "mov" && i.imm && i.mem.present && i.mem.base == 7 && i.mem.disp == 4) pushed = static_cast<uint64_t>(*i.imm); // MinGW
            if (is64 && i.mnemonic == "mov" && i.imm && registerFamily(into) == (windows ? 3 : 4)) size = static_cast<uint64_t>(*i.imm) & 0xFFFFFFFF;
            if (!i.isCall && !(i.isJump && !i.conditional)) continue;
            if ((release && i.target == release) || calleeName(i).find("operator delete") != std::string::npos) {
                // Les membres sont libérés d'abord : l'objet lui-même l'est en dernier, avec une taille constante.
                if (const uint64_t s = is64 ? size.value_or(0) : pushed.value_or(0); s || !it->second.yes) it->second = {true, s};
            } else {
                calls |= i.isCall;
                if (flag && calls && windows && f->size <= 160) it->second = {true, is64 ? size.value_or(0) : pushed.value_or(0)};
            }
            if (i.isCall) size.reset(), pushed.reset();
        }
        return it->second;
    };

    // Sans symboles, « operator delete(objet, taille) » est la fonction par laquelle finissent plusieurs destructeurs, chacun avec
    // une taille constante, juste après une case qui n'en fait pas autant.
    auto lastSized = [&](uint64_t at) -> uint64_t {
        const AnalyzedFunction* f = function(at);
        if (!f || f->size > 1024) return 0;
        bool sized = false;
        uint64_t last = 0;
        for (const Instruction& i : disassemble(proc, f->start, static_cast<size_t>(std::min<uint64_t>(f->size, 400)))) {
            if (i.address >= f->start + f->size) break;
            const std::string into = i.operands.substr(0, i.operands.find(','));
            const bool constant = i.imm && *i.imm >= static_cast<int64_t>(ps) && *i.imm < (1 << 20);
            if (is64 ? i.mnemonic == "mov" && registerFamily(into) == (windows ? 3 : 4)
                     : i.mnemonic == "push" ? i.imm.has_value() : i.mnemonic == "mov" && i.mem.present && i.mem.base == 7 && i.mem.disp == 4)
                sized = constant;
            if (i.isCall || (i.isJump && !i.conditional)) {
                if (i.target && !f->contains(*i.target)) last = sized ? *i.target : 0;
                sized = false;
            }
        }
        return last;
    };
    std::map<uint64_t, std::set<uint64_t>> votes;
    for (const CppClass& c : a.classes)
        for (const CppClass::Table& t : c.tables)
            for (size_t i = 0; i + 1 < t.methods.size() && i < 64; ++i)
                if (const uint64_t m = t.methods[i], n = t.methods[i + 1]; m && n && m != n)
                    if (const uint64_t to = lastSized(n); to && to != m && lastSized(m) != to) votes[to].insert(n);
    std::unordered_set<uint64_t> virtuals;
    for (const CppClass& c : a.classes)
        for (const CppClass::Table& t : c.tables) virtuals.insert(t.methods.begin(), t.methods.end());
    for (const auto& [to, from] : votes)
        if (from.size() >= 3 && !virtuals.count(to) && (!release || from.size() > votes[release].size()) && nameOf(to).empty()) release = to;

    // Tables de classes qu'une fonction désigne : un constructeur ou un destructeur y fait pointer l'objet.
    std::unordered_map<uint64_t, std::unordered_set<uint64_t>> tablesOf;
    for (const CppClass& c : a.classes)
        for (const CppClass::Table& t : c.tables)
            for (const CodeRef& r : a.refsTo(t.address))
                if (const AnalyzedFunction* f = a.functionAt(r.from)) tablesOf[f->start].insert(t.address);
    auto tablesIn = [&](const AnalyzedFunction& f) -> const std::unordered_set<uint64_t>& { return tablesOf[f.start]; };

    // Une classe après ses bases : elle en reprend le nom des cases.
    std::vector<CppClass*> order;
    std::unordered_set<const CppClass*> placed;
    std::function<void(CppClass&, int)> place = [&](CppClass& c, int depth) {
        if (depth > kDepth || !placed.insert(&c).second) return;
        for (const CppClass::Base& b : c.bases)
            if (const auto it = byType.find(b.typeInfo); it != byType.end()) place(const_cast<CppClass&>(*it->second), depth + 1);
        order.push_back(&c);
    };
    for (CppClass& c : a.classes) place(c, 0);

    // Cases de la classe de base qui occupe la place 'offset' de l'objet.
    std::unordered_map<std::string, std::vector<std::string>> outside; // classe d'un autre module
    std::function<std::vector<std::string>(const CppClass&, int64_t, int)> inherited = [&](const CppClass& c, int64_t offset, int depth) {
        std::vector<std::string> best;
        if (depth > kDepth) return best;
        for (const CppClass::Base& b : c.bases) {
            if (b.offset < 0 || b.offset > offset) continue;
            std::vector<std::string> names;
            const auto it = byType.find(b.typeInfo);
            if (it != byType.end() && !it->second->tables.empty()) {
                for (const CppClass::Table& t : it->second->tables)
                    if (t.offset == offset - b.offset && names.empty()) names = t.names;
                if (names.empty()) names = inherited(*it->second, offset - b.offset, depth + 1);
            } else if (offset == b.offset && symbols) {
                const auto [known, added] = outside.try_emplace(b.name);
                if (added) {
                    const auto table = symbols->addressOf("vtable for " + b.name);
                    std::map<uint64_t, int> places; // une même fonction vide à plusieurs places : son nom ne vaut que pour une
                    for (uint64_t i = 2; table && i < 64; ++i) {
                        uint64_t method = 0;
                        if (!proc.readExact(*table + i * ps, &method, ps) || nameOf(method).empty()) break;
                        ++places[method];
                    }
                    for (uint64_t i = 2; table && i < 64; ++i) {
                        uint64_t method = 0;
                        if (!proc.readExact(*table + i * ps, &method, ps)) break;
                        const std::string n = method ? nameOf(method) : std::string();
                        if (n.empty()) break;
                        std::string part = lastPart(n);
                        if (part.starts_with("~")) part = !known->second.empty() && known->second.back() == "~" ? "~delete" : "~";
                        if (part == "__cxa_pure_virtual" || places[method] > 1) part.clear();
                        known->second.push_back(std::move(part));
                    }
                }
                names = known->second;
            }
            if (names.size() > best.size()) best = std::move(names);
        }
        return best;
    };
    std::unordered_map<uint64_t, std::vector<std::pair<const CppClass*, std::string>>> wanted; // méthode → classes qui l'introduisent, nom
    std::unordered_map<const CppClass*, std::unordered_set<uint64_t>> owned;                  // méthodes de la classe et de ses bases
    for (CppClass* c : order) {
        std::unordered_set<uint64_t> before;
        for (const CppClass::Base& b : c->bases)
            if (const auto it = byType.find(b.typeInfo); it != byType.end()) before.insert(owned[it->second].begin(), owned[it->second].end());
        for (size_t k = 0; k < c->tables.size(); ++k) {
            CppClass::Table& t = c->tables[k];
            t.names = inherited(*c, t.offset, 0);
            t.names.resize(t.methods.size());
            const bool second = k && c->tables[k - 1].offset == t.offset; // table de construction : mêmes cases
            for (size_t i = 0; i < t.methods.size(); ++i) {
                const uint64_t m = t.methods[i];
                const std::string known = m ? nameOf(m) : std::string();
                if (!m) c->abstract = true;
                if (known.find("__cxa_pure_virtual") != std::string::npos || known.find("_purecall") != std::string::npos) {
                    c->abstract = true;
                } else if (m && (t.names[i].empty() || t.names[i].starts_with("virt_"))) {
                    if (const std::string part = known.empty() ? std::string() : lastPart(known); part.starts_with("~"))
                        t.names[i] = i && t.names[i - 1] == "~" ? "~delete" : "~";
                    else if (!part.empty() && std::count(t.methods.begin(), t.methods.end(), m) == 1 && !part.starts_with("sub_") && known.find("::") != std::string::npos) t.names[i] = part;
                }
            }
            for (size_t i = 0; i < t.methods.size(); ++i) {
                if (t.names[i].starts_with("~") || (!t.names[i].empty() && !t.names[i].starts_with("virt_"))) continue;
                const uint64_t m = t.methods[i], next = i + 1 < t.methods.size() ? t.methods[i + 1] : 0;
                if (!m && !next && !windows && i + 1 < t.methods.size()) {
                    t.names[i] = "~", t.names[i + 1] = "~delete";
                } else if (!c->microsoft && m && next && m != next && deleting(next).yes) {
                    // Le second appelle le premier, ou remet comme lui la table d'une classe ; sinon le premier est vide.
                    const AnalyzedFunction *f = function(m), *g = function(next);
                    bool pair = f && g && f->size <= 16 && g->size <= 40;
                    if (f && g && !pair)
                        for (const CodeRef& r : a.refsTo(m)) pair |= g->contains(r.from);
                    if (f && g && !pair) {
                        const auto &left = tablesIn(*f), &right = tablesIn(*g);
                        pair = std::any_of(left.begin(), left.end(), [&](uint64_t x) { return right.count(x) != 0; });
                    }
                    if (pair) t.names[i] = "~", t.names[i + 1] = "~delete";
                } else if (m && c->microsoft && deleting(m).yes) {
                    t.names[i] = "~delete";
                }
                if (t.names[i].empty()) t.names[i] = "virt_" + hexOffset(i * ps);
            }
            if (t.offset == 0 && !c->size)
                for (size_t i = 0; i < t.methods.size(); ++i)
                    if (t.names[i] == "~delete" && t.methods[i] && !before.count(t.methods[i]))
                        if (const uint64_t size = deleting(t.methods[i]).size; size >= ps && size < (1u << 28)) c->size = size;
            if (second) continue;
            for (size_t i = 0; i < t.methods.size(); ++i)
                if (t.methods[i] && !before.count(t.methods[i])) {
                    std::string n = t.names[i];
                    if (t.offset && (n.starts_with("virt_") || n.starts_with("~"))) n += "_at_" + hexOffset(static_cast<uint64_t>(t.offset));
                    auto& list = wanted[t.methods[i]];
                    if (std::none_of(list.begin(), list.end(), [&](const auto& w) { return w.first == c; })) list.emplace_back(c, std::move(n));
                }
        }
        for (const CppClass::Table& t : c->tables) before.insert(t.methods.begin(), t.methods.end());
        owned[c] = std::move(before);
    }

    int named = 0;
    if (AnalyzedFunction* f = release ? function(release) : nullptr; f && !f->named()) {
        f->name = f->shortName = "operator delete";
        f->deduced = true;
        ++named;
    }
    auto give = [&](AnalyzedFunction& f, const CppClass& c, const std::string& method) {
        std::string last = method;
        if (method.starts_with("~delete")) last = "~" + c.shortName() + "_delete" + method.substr(7);
        else if (method.starts_with("~")) last = "~" + c.shortName() + method.substr(1);
        f.name = c.name + "::" + last;
        f.shortName = shortSymbolName(c.name + "::m");
        f.shortName.replace(f.shortName.size() - 1, 1, last);
        f.deduced = true;
        if (c.library() && f.library.empty()) f.library = "C++";
        ++named;
    };
    std::vector<AnalyzedFunction*> thunks;
    for (auto& [at, list] : wanted) {
        AnalyzedFunction* f = function(at);
        if (!f) continue;
        if (list.size() == 1) a.methods[at] = static_cast<size_t>(list.front().first - a.classes.data());
        if (f->named() || list.size() != 1) continue; // code identique partagé par des classes sans lien : à aucune
        // Relais d'une base qui n'est pas au début de l'objet : « this » est corrigé, puis la vraie méthode s'exécute.
        const auto code = disassemble(proc, at, 24);
        if (code.size() >= 2 && (code[0].mnemonic == "sub" || code[0].mnemonic == "add") && code[0].imm && code[1].isJump && !code[1].conditional && code[1].target) {
            thunks.push_back(f);
            continue;
        }
        give(*f, *list.front().first, list.front().second);
    }
    for (AnalyzedFunction* f : thunks) {
        a.methods.erase(f->start);
        const auto code = disassemble(proc, f->start, 24);
        const AnalyzedFunction* to = function(*code[1].target);
        if (!to || !to->named()) continue;
        f->name = to->name + " (this)";
        f->shortName = to->shortName + "_this";
        f->deduced = true;
        ++named;
    }
    return named;
}

std::vector<std::pair<uint64_t, uint64_t>> findPointers(const Process& proc, const std::vector<uint64_t>& values, bool is64, size_t most, const std::atomic<bool>& cancel)
{
    std::vector<std::pair<uint64_t, uint64_t>> out;
    if (values.empty()) return out;
    const size_t ps = is64 ? 8 : 4;
    std::vector<uint8_t> chunk(1u << 20);
    for (const MemoryRegion& r : proc.regions()) {
        if (!r.readable || !r.writable) continue;
        for (uint64_t at = r.base; at < r.end() && !cancel; at += chunk.size()) {
            const size_t got = proc.read(at, chunk.data(), static_cast<size_t>(std::min<uint64_t>(chunk.size(), r.end() - at)));
            for (size_t i = 0; i + ps <= got; i += ps) {
                uint64_t v = 0;
                std::memcpy(&v, chunk.data() + i, ps);
                if (v < values.front() || v > values.back() || !std::binary_search(values.begin(), values.end(), v)) continue;
                out.emplace_back(at + i, v);
                if (out.size() >= most) return out;
            }
        }
    }
    return out;
}

} // namespace cm
