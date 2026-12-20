#include "symbols.hpp"

#include "delphi.hpp"
#include "demangle_msvc.hpp"
#include "i18n.hpp"
#include "pdb.hpp"
#include "process.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>
#include <set>
#include <stdexcept>
#include <tuple>

#if __has_include(<cxxabi.h>)
#include <cxxabi.h>
#define CM_HAVE_CXXABI 1
#endif

namespace cm {

// ====================================================================== décodage des noms

namespace {

struct DemangleError : std::runtime_error {
    DemangleError() : std::runtime_error("demangle") {}
};

// Rust v0 (RFC 2603). Couvre chemins, impl, génériques, types courants et renvois (backrefs).
class RustV0 {
public:
    explicit RustV0(std::string_view s) : s_(s) {}

    std::string run()
    {
        if (s_.substr(0, 2) != "_R") throw DemangleError();
        base_ = 2;
        pos_ = 2;
        if (pos_ < s_.size() && isDigit(s_[pos_])) decimal(); // version d'encodage
        std::string out = path(false);
        return out; // la crate d'instanciation éventuelle qui suit est ignorée
    }

private:
    static bool isDigit(char c) { return c >= '0' && c <= '9'; }
    static bool isLower(char c) { return c >= 'a' && c <= 'z'; }
    static bool isUpper(char c) { return c >= 'A' && c <= 'Z'; }

    char peek() const { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    char next()
    {
        if (pos_ >= s_.size()) throw DemangleError();
        return s_[pos_++];
    }
    bool eat(char c)
    {
        if (peek() != c) return false;
        ++pos_;
        return true;
    }
    void enter()
    {
        if (++depth_ > 200) throw DemangleError();
    }

    uint64_t decimal()
    {
        if (!isDigit(peek())) throw DemangleError();
        if (peek() == '0') {
            ++pos_;
            return 0;
        }
        uint64_t v = 0;
        while (isDigit(peek())) {
            v = v * 10 + static_cast<uint64_t>(next() - '0');
            if (v > (1ull << 32)) throw DemangleError();
        }
        return v;
    }
    uint64_t base62()
    {
        if (eat('_')) return 0;
        uint64_t v = 0;
        for (;;) {
            char c = next();
            if (c == '_') return v + 1;
            int d;
            if (isDigit(c)) d = c - '0';
            else if (isLower(c)) d = c - 'a' + 10;
            else if (isUpper(c)) d = c - 'A' + 36;
            else throw DemangleError();
            v = v * 62 + static_cast<uint64_t>(d); // les empreintes de crate débordent : sans importance
        }
    }
    uint64_t disambiguator() { return eat('s') ? base62() + 1 : 0; }

    std::string identifier()
    {
        disambiguator();
        return undisambiguated();
    }
    std::string undisambiguated()
    {
        eat('u'); // punycode : affiché tel quel
        uint64_t len = decimal();
        eat('_');
        if (pos_ + len > s_.size()) throw DemangleError();
        std::string id(s_.substr(pos_, static_cast<size_t>(len)));
        pos_ += static_cast<size_t>(len);
        return id;
    }

    template <class F> std::string backref(F&& parse)
    {
        uint64_t target = base62();
        size_t at = base_ + static_cast<size_t>(target);
        if (at >= pos_) throw DemangleError();
        size_t saved = pos_;
        pos_ = at;
        std::string out = parse();
        pos_ = saved;
        return out;
    }

    std::string path(bool inType)
    {
        enter();
        std::string out;
        const size_t start = pos_;
        char c = next();
        switch (c) {
        case 'C': out = identifier(); break;
        case 'M': {
            disambiguator();
            path(false); // module de l'impl : non affiché
            out = "<" + type() + ">";
            break;
        }
        case 'X': {
            disambiguator();
            path(false);
            std::string t = type();
            out = "<" + t + " as " + path(true) + ">";
            break;
        }
        case 'Y': {
            std::string t = type();
            out = "<" + t + " as " + path(true) + ">";
            break;
        }
        case 'N': {
            char ns = next();
            std::string parent = path(inType);
            uint64_t dis = disambiguator();
            std::string id = undisambiguated();
            if (isLower(ns)) out = id.empty() ? parent : parent + "::" + id;
            else if (ns == 'C') out = parent + "::{closure" + (id.empty() ? "" : ":" + id) + "#" + std::to_string(dis) + "}";
            else if (ns == 'S') out = parent + "::{shim" + (id.empty() ? "" : ":" + id) + "#" + std::to_string(dis) + "}";
            else out = parent + "::{" + std::string(1, ns) + (id.empty() ? "" : ":" + id) + "#" + std::to_string(dis) + "}";
            break;
        }
        case 'I': {
            std::string p = path(inType);
            std::string args;
            while (!eat('E')) {
                if (!args.empty()) args += ", ";
                args += genericArg();
            }
            out = p + (inType ? "<" : "::<") + args + ">";
            break;
        }
        case 'B': out = backref([&] { return path(inType); }); break;
        default: throw DemangleError();
        }
        (void)start;
        --depth_;
        return out;
    }

    std::string genericArg()
    {
        if (eat('L')) {
            base62();
            return "'_";
        }
        if (eat('K')) return constant();
        return type();
    }

    std::string constant()
    {
        if (eat('p')) return "_";
        if (eat('B')) return backref([&] { return constant(); });
        std::string t = type();
        bool neg = eat('n');
        std::string hex;
        while (peek() != '_') hex += next();
        next();
        uint64_t v = 0;
        for (char h : hex) {
            int d = isDigit(h) ? h - '0' : (h >= 'a' && h <= 'f') ? h - 'a' + 10 : -1;
            if (d < 0) throw DemangleError();
            v = v * 16 + static_cast<uint64_t>(d);
        }
        if (t == "bool") return v ? "true" : "false";
        return (neg ? "-" : "") + std::to_string(v);
    }

    std::string type()
    {
        enter();
        std::string out;
        char c = peek();
        static const char* const basic[26] = {"i8",  "bool", "char", "f64", "str", "f32", nullptr, "u8",  "isize",
                                              "usize", nullptr, "i32", "u32", "i128", "u128", "_",   nullptr, nullptr,
                                              "i16", "u16",  "()",   "...", nullptr, "i64", "u64", "!"};
        if (isLower(c) && basic[c - 'a']) {
            ++pos_;
            out = basic[c - 'a'];
        } else if (eat('A')) {
            std::string t = type();
            out = "[" + t + "; " + constant() + "]";
        } else if (eat('S')) {
            out = "[" + type() + "]";
        } else if (eat('T')) {
            std::string items;
            int n = 0;
            while (!eat('E')) {
                if (n++) items += ", ";
                items += type();
            }
            out = "(" + items + (n == 1 ? ",)" : ")");
        } else if (eat('R') || eat('Q')) {
            const bool mut = s_[pos_ - 1] == 'Q';
            if (eat('L')) base62();
            out = std::string(mut ? "&mut " : "&") + type();
        } else if (eat('P')) {
            out = "*const " + type();
        } else if (eat('O')) {
            out = "*mut " + type();
        } else if (eat('F')) {
            if (eat('G')) base62();
            std::string prefix = eat('U') ? "unsafe " : "";
            if (eat('K')) {
                if (eat('C')) prefix += "extern \"C\" ";
                else prefix += "extern \"" + undisambiguated() + "\" ";
            }
            std::string args;
            int n = 0;
            while (!eat('E')) {
                if (n++) args += ", ";
                args += type();
            }
            std::string ret = type();
            out = prefix + "fn(" + args + ")" + (ret == "()" ? "" : " -> " + ret);
        } else if (eat('D')) {
            if (eat('G')) base62();
            std::string bounds;
            while (!eat('E')) {
                if (!bounds.empty()) bounds += " + ";
                std::string p = path(true);
                std::string assoc;
                while (eat('p')) {
                    std::string name = undisambiguated();
                    if (!assoc.empty()) assoc += ", ";
                    assoc += name + " = " + type();
                }
                if (!assoc.empty()) {
                    if (!p.empty() && p.back() == '>') p = p.substr(0, p.size() - 1) + ", " + assoc + ">";
                    else p += "<" + assoc + ">";
                }
                bounds += p;
            }
            if (!eat('L')) throw DemangleError();
            base62();
            out = "dyn " + bounds;
        } else if (eat('B')) {
            out = backref([&] { return type(); });
        } else {
            out = path(true);
        }
        --depth_;
        return out;
    }

    std::string_view s_;
    size_t pos_ = 0, base_ = 0;
    int depth_ = 0;
};

// Rust ancien format : _ZN 6chenille 4game 4Game 6update 17h0123456789abcdefE
std::optional<std::string> rustLegacy(std::string_view s)
{
    if (s.substr(0, 3) != "_ZN" || s.back() != 'E') return std::nullopt;
    size_t pos = 3;
    std::vector<std::string> parts;
    while (pos < s.size() && s[pos] != 'E') {
        size_t len = 0;
        if (s[pos] < '0' || s[pos] > '9') return std::nullopt;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') len = len * 10 + static_cast<size_t>(s[pos++] - '0');
        if (pos + len > s.size()) return std::nullopt;
        parts.emplace_back(s.substr(pos, len));
        pos += len;
    }
    if (parts.empty()) return std::nullopt;
    const std::string& last = parts.back();
    auto isHash = last.size() == 17 && last[0] == 'h' &&
                  std::all_of(last.begin() + 1, last.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); });
    if (!isHash) return std::nullopt; // probablement du C++ : laissé à __cxa_demangle
    parts.pop_back();
    static const struct {
        const char* esc;
        const char* text;
    } escapes[] = {{"$SP$", "@"}, {"$BP$", "*"},  {"$RF$", "&"},  {"$LT$", "<"},  {"$GT$", ">"},  {"$LP$", "("},
                   {"$RP$", ")"}, {"$C$", ","},   {"$u7e$", "~"}, {"$u20$", " "}, {"$u27$", "'"}, {"$u5b$", "["},
                   {"$u5d$", "]"}, {"$u7b$", "{"}, {"$u7d$", "}"}, {"$u3b$", ";"}, {"$u2b$", "+"}, {"$u22$", "\""}};
    std::string out;
    for (auto& p : parts) {
        if (!out.empty()) out += "::";
        std::string q = p;
        if (q.rfind("_$", 0) == 0) q.erase(0, 1);
        for (size_t i = 0; i < q.size();) {
            bool done = false;
            if (q[i] == '$')
                for (auto& e : escapes)
                    if (q.compare(i, std::strlen(e.esc), e.esc) == 0) {
                        out += e.text;
                        i += std::strlen(e.esc);
                        done = true;
                        break;
                    }
            if (done) continue;
            if (q.compare(i, 2, "..") == 0) {
                out += "::";
                i += 2;
            } else out += q[i++];
        }
    }
    return out;
}

// Retire les groupes équilibrés ouverts par 'open' (et le "::" qui les précède).
std::string stripGroups(const std::string& s, char open, char close)
{
    std::string out;
    int depth = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        // Nom d'opérateur C++ (« operator() », « operator< ») : ses symboles ne sont pas des groupes.
        if (depth == 0 && out.size() >= 8 && out.compare(out.size() - 8, 8, "operator") == 0) {
            static constexpr std::string_view ops = "<>=!+-*/%^&|~,";
            if ((c == '(' && i + 1 < s.size() && s[i + 1] == ')') || (c == '[' && i + 1 < s.size() && s[i + 1] == ']')) {
                out += s.substr(i, 2);
                ++i;
                continue;
            }
            if (ops.find(c) != std::string_view::npos) {
                while (i < s.size() && ops.find(s[i]) != std::string_view::npos && (s[i] != '<' || out.back() != '>'))
                    out += s[i++];
                --i;
                continue;
            }
        }
        if (c == open) {
            if (depth++ == 0 && out.size() >= 2 && out.compare(out.size() - 2, 2, "::") == 0) out.resize(out.size() - 2);
            continue;
        }
        if (c == close && depth > 0) {
            --depth;
            continue;
        }
        if (depth == 0) out += c;
    }
    return out;
}

} // namespace

std::string demangle(std::string_view name)
{
    if (name.rfind("_R", 0) == 0) {
        try {
            return RustV0(name).run();
        } catch (const DemangleError&) {
            return std::string(name);
        }
    }
    if (!name.empty() && name[0] == '?') return demangleMsvc(name).value_or(std::string(name));
    if (auto r = rustLegacy(name)) return *r;
    if (auto r = undecorateC(name)) return *r;
#ifdef CM_HAVE_CXXABI
    if (name.rfind("_Z", 0) == 0) {
        int status = 0;
        std::string n(name);
        char* d = abi::__cxa_demangle(n.c_str(), nullptr, nullptr, &status);
        if (d && status == 0) {
            std::string out = d;
            std::free(d);
            return out;
        }
        std::free(d);
    }
#endif
    return std::string(name);
}

std::string shortSymbolName(std::string_view demangled)
{
    std::string s(demangled);
    // <T as Trait>::f → T::f ; <T>::f → T::f
    if (!s.empty() && s[0] == '<') {
        int depth = 0;
        size_t close = std::string::npos;
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '<') ++depth;
            else if (s[i] == '>' && --depth == 0) {
                close = i;
                break;
            }
        }
        if (close != std::string::npos) {
            std::string inner = s.substr(1, close - 1);
            int d = 0;
            for (size_t i = 0; i + 4 <= inner.size(); ++i) {
                if (inner[i] == '<') ++d;
                else if (inner[i] == '>') --d;
                else if (d == 0 && inner.compare(i, 4, " as ") == 0) {
                    inner.resize(i);
                    break;
                }
            }
            s = inner + s.substr(close + 1);
        }
    }
    s = stripGroups(s, '<', '>');
    s = stripGroups(s, '(', ')'); // paramètres C++
    // Les deux derniers éléments du chemin (en sautant les fermetures).
    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t i = 0; i + 1 < s.size(); ++i)
        if (s[i] == ':' && s[i + 1] == ':') {
            parts.push_back(s.substr(start, i - start));
            start = i + 2;
            ++i;
        }
    parts.push_back(s.substr(start));
    size_t keep = 2;
    if (parts.size() >= 3 && parts.back().rfind("{", 0) == 0) keep = 3;
    std::string out;
    for (size_t i = parts.size() > keep ? parts.size() - keep : 0; i < parts.size(); ++i) {
        if (!out.empty()) out += "::";
        out += parts[i];
    }
    return out.empty() ? std::string(demangled) : out;
}

// ====================================================================== tables de symboles

struct SymbolTable::Module {
    uint64_t base = 0, end = 0;
    struct Sym {
        uint64_t start, size;
        std::string raw;
        mutable std::string name, shortName; // décodés à la demande
        uint64_t limit = 0;   // taille inconnue : fin de la section (ou du segment) qui le contient, 0 si inconnue
        uint64_t end = 0;     // fin de la plage nommée par le symbole (calculée au chargement)
        bool exactEnd = false; // taille inconnue mais fin sûre (dernier de sa section, entrée de .pdata)
    };
    struct Section {
        uint64_t start, size;
        std::string name;
    };
    std::vector<Section> sections;
    std::vector<Sym> syms;                     // triés par adresse
    std::vector<Sym> vars;                     // variables (symboles de données) : résolues par leur nom seulement
    std::vector<Sym> aliases;                  // autres noms d'une adresse déjà nommée : résolus par leur nom seulement
    std::map<uint64_t, std::string> imports;   // emplacement GOT / IAT → fonction
    std::map<uint64_t, std::string> libraries; // emplacement IAT → DLL
    std::map<uint64_t, std::string> numbered;  // emplacement IAT → « #12 » (import par numéro, sans nom)
    std::set<uint64_t> delayed;                // cases de l’IAT des imports différés
    std::vector<ExportedSymbol> exports;       // noms bruts
    std::vector<DelphiClass> delphiClasses;    // RTTI Delphi / C++Builder, triées par VMT
    std::vector<std::pair<uint64_t, uint64_t>> unwind; // PE 64 bits : fonctions de .pdata [début, fin), triées
    std::vector<std::pair<uint64_t, uint64_t>> unwindRoots; // les mêmes, morceaux chaînés rattachés ou écartés
    std::vector<std::pair<uint64_t, uint64_t>> code; // sections (PE) ou segments (ELF en mémoire) exécutables
};

namespace {

uint64_t le(const uint8_t* p, int n)
{
    uint64_t v = 0;
    for (int i = n; i-- > 0;) v = (v << 8) | p[i];
    return v;
}

class FileReader {
public:
    explicit FileReader(const std::string& path) : f_(path, std::ios::binary | std::ios::ate)
    {
        if (f_) size_ = static_cast<uint64_t>(f_.tellg());
    }
    uint64_t size() const { return size_; }
    bool ok() const { return static_cast<bool>(f_); }
    bool read(uint64_t off, void* dst, size_t n)
    {
        f_.clear();
        f_.seekg(static_cast<std::streamoff>(off));
        f_.read(static_cast<char*>(dst), static_cast<std::streamsize>(n));
        return static_cast<size_t>(f_.gcount()) == n;
    }

private:
    std::ifstream f_;
    uint64_t size_ = 0;
};

// Fichier d'un module, au besoin par la racine du processus (conteneur, bac à sable).
class ModuleFile {
public:
    ModuleFile(const Process& proc, const std::string& path) : direct_(path)
    {
#ifndef _WIN32
        if (!direct_.ok()) viaRoot_.emplace("/proc/" + std::to_string(proc.pid()) + "/root" + path);
#else
        (void)proc;
#endif
    }
    FileReader& get() { return viaRoot_ ? *viaRoot_ : direct_; }

private:
    FileReader direct_;
    std::optional<FileReader> viaRoot_;
};

std::string cstr(const std::vector<uint8_t>& tab, uint64_t off)
{
    if (off >= tab.size()) return {};
    const char* p = reinterpret_cast<const char*>(tab.data() + off);
    return std::string(p, strnlen(p, tab.size() - static_cast<size_t>(off)));
}

// Repères indépendants des tables de symboles, lus uniquement dans les segments présents sur disque.
void addElfCodeStarts(ElfCodeIndex& index, const ReadFileBytes& read, uint64_t fileSize, bool b64,
                      uint64_t entry, const std::vector<uint8_t>& headers, unsigned stride)
{
    struct Segment { uint64_t addr, off, size; };
    std::vector<Segment> executable;
    Segment unwind{};
    for (size_t pos = 0; pos < headers.size(); pos += stride) {
        const auto* p = headers.data() + pos;
        const auto type = le(p, 4);
        const auto flags = le(p + (b64 ? 4 : 24), 4);
        Segment seg{le(p + (b64 ? 16 : 8), b64 ? 8 : 4), le(p + (b64 ? 8 : 4), b64 ? 8 : 4),
                    le(p + (b64 ? 32 : 16), b64 ? 8 : 4)};
        if (seg.off > fileSize || seg.size > fileSize - seg.off || seg.size > UINT64_MAX - seg.addr) continue;
        if (type == 1 && (flags & 1) && seg.size <= le(p + (b64 ? 40 : 20), b64 ? 8 : 4)) executable.push_back(seg);
        if (type == 0x6474e550) unwind = seg; // PT_GNU_EH_FRAME
    }
    std::sort(executable.begin(), executable.end(), [](const auto& a, const auto& b) { return a.addr < b.addr; });
    auto add = [&](uint64_t va, ElfCodeRange::Origin origin) {
        auto after = std::upper_bound(executable.begin(), executable.end(), va,
                                      [](uint64_t a, const Segment& b) { return a < b.addr; });
        if (after == executable.begin()) return;
        const auto& seg = *std::prev(after);
        const auto delta = va - seg.addr;
        if (delta < seg.size) index.functions.push_back({{}, va, seg.off + delta, seg.size - delta, false, origin});
    };
    if (entry) add(entry, ElfCodeRange::Origin::Entry);

    // Codage GNU usuel : pointeur pcrel/sdata4, compteur udata4, couples de sdata4 relatifs à l'en-tête.
    // Les adresses de début sont indiquées par la table ; elle ne donne aucune longueur de fonction.
    uint8_t prefix[12];
    if (unwind.size < sizeof(prefix) || !read(unwind.off, prefix, sizeof(prefix)) ||
        prefix[0] != 1 || prefix[1] != 0x1b || prefix[2] != 3 || prefix[3] != 0x3b) return;
    const auto count = le(prefix + 8, 4);
    if (count > (unwind.size - sizeof(prefix)) / 8 || count > 1000000) return;
    uint8_t batch[4096];
    for (uint64_t first = 0; first < count;) {
        const size_t n = std::min<uint64_t>(count - first, sizeof(batch) / 8);
        if (!read(unwind.off + sizeof(prefix) + 8 * first, batch, n * 8)) return;
        for (size_t i = 0; i < n; ++i) {
            const int64_t delta = static_cast<int32_t>(le(batch + 8 * i, 4));
            if ((delta < 0 && uint64_t(-delta) > unwind.addr) ||
                (delta >= 0 && uint64_t(delta) > UINT64_MAX - unwind.addr)) continue;
            const auto va = unwind.addr + uint64_t(delta);
            if (va != entry) add(va, ElfCodeRange::Origin::Unwind);
        }
        first += n;
    }
}

// Symbole dynamique défini par le module : visible des autres s'il est global ou faible, et ni caché ni interne.
void addElfExport(SymbolTable::Module& m, uint64_t address, const std::string& name, uint8_t info, uint8_t other)
{
    const int type = info & 0xF, binding = info >> 4, visibility = other & 3;
    const bool function = type == 2 || type == 10;
    if ((!function && type != 1) || (binding != 1 && binding != 2 && binding != 10) || visibility == 1 || visibility == 2) return;
    m.exports.push_back({address, name, {}, 0, !function, type == 10});
}

void loadElf(const ReadFileBytes& read, uint64_t fileSize, SymbolTable::Module* module, std::vector<FileSymbol>* fileSymbols,
             ElfCodeIndex* code = nullptr)
{
    auto fits = [](uint64_t offset, uint64_t size, uint64_t limit) {
        return offset <= limit && size <= limit - offset;
    };
    auto block = [&](uint64_t offset, uint64_t size) {
        std::vector<uint8_t> data;
        if (fits(offset, size, fileSize) && size <= (256ull << 20)) {
            data.resize(static_cast<size_t>(size));
            if (size && !read(offset, data.data(), data.size())) data.clear();
        }
        return data;
    };
    uint8_t eh[64]{};
    if (!read(0, eh, 52) || std::memcmp(eh, "\x7f" "ELF", 4) != 0 || (eh[4] != 1 && eh[4] != 2) || (eh[5] != 1 && eh[5] != 2)) return;
    const bool b64 = eh[4] == 2;
    if (b64 && !read(52, eh + 52, 12)) return;
    auto field = [&](const uint8_t* p, int n) {
        if (eh[5] == 1) return le(p, n);
        uint64_t v = 0;
        for (int i = 0; i < n; ++i) v = (v << 8) | p[i];
        return v;
    };
    const uint64_t phoff = b64 ? field(eh + 32, 8) : field(eh + 28, 4);
    const uint64_t shoff = b64 ? field(eh + 40, 8) : field(eh + 32, 4);
    const unsigned phent = static_cast<unsigned>(field(eh + (b64 ? 54 : 42), 2)), phnum = static_cast<unsigned>(field(eh + (b64 ? 56 : 44), 2));
    const unsigned shent = static_cast<unsigned>(field(eh + (b64 ? 58 : 46), 2)), shnum = static_cast<unsigned>(field(eh + (b64 ? 60 : 48), 2));
    const uint64_t fileType = field(eh + 16, 2);
    if (code) {
        using Arch = ElfCodeIndex::Architecture;
        const auto machine = field(eh + 18, 2);
        if (eh[5] != 1 || (b64 ? machine != 62 : machine != 3) || fileType < 1 || fileType > 3) {
            code->architecture = Arch::Unsupported;
            return;
        }
        code->architecture = b64 ? Arch::X64 : Arch::X86;
        code->sectionRelative = fileType == 1;
        // Même sans symboles ni sections, e_entry reste consultable s'il est adossé à des octets exécutables.
        const uint64_t entry = field(eh + 24, b64 ? 8 : 4);
        if (fileType != 1 && phent >= (b64 ? 56u : 32u))
            addElfCodeStarts(*code, read, fileSize, b64, entry, block(phoff, uint64_t(phent) * phnum), phent);
    }
    // Adresse de chargement : le premier PT_LOAD (aligné sur la page) correspond à la base du module.
    if (!shoff || shent < (b64 ? 64u : 40u)) return;
    uint64_t minVaddr = 0;
    if (module) {
        if (phent < (b64 ? 56u : 32u)) return;
        auto ph = block(phoff, uint64_t(phent) * phnum);
        minVaddr = UINT64_MAX;
        for (unsigned i = 0; i < phnum && !ph.empty(); ++i) {
            const uint8_t* p = ph.data() + size_t(i) * phent;
            if (field(p, 4) == 1) minVaddr = std::min(minVaddr, field(p + (b64 ? 16 : 8), b64 ? 8 : 4));
        }
        if (minVaddr == UINT64_MAX) return;
        minVaddr &= ~0xFFFull;
    }
    auto toAddr = [&](uint64_t vaddr) { return module->base + (vaddr - minVaddr); };

    auto sh = block(shoff, uint64_t(shent) * shnum);
    if (sh.empty()) return;
    struct Sec {
        uint32_t type, link;
        uint64_t offset, size, entsize, addr, flags;
    };
    std::vector<Sec> secs;
    for (unsigned i = 0; i < shnum; ++i) {
        const uint8_t* s = sh.data() + size_t(i) * shent;
        if (b64)
            secs.push_back({static_cast<uint32_t>(field(s + 4, 4)), static_cast<uint32_t>(field(s + 40, 4)), field(s + 24, 8),
                            field(s + 32, 8), field(s + 56, 8), field(s + 16, 8), field(s + 8, 8)});
        else
            secs.push_back({static_cast<uint32_t>(field(s + 4, 4)), static_cast<uint32_t>(field(s + 24, 4)), field(s + 16, 4),
                            field(s + 20, 4), field(s + 36, 4), field(s + 12, 4), field(s + 8, 4)});
    }
    if (code && code->sectionRelative) {
        const auto shstr = field(eh + (b64 ? 62 : 50), 2);
        if (shstr < secs.size() && secs[shstr].type == 3 && !(secs[shstr].flags & 0x800)) {
            const auto names = block(secs[shstr].offset, secs[shstr].size);
            code->sectionNames.resize(secs.size());
            for (size_t i = 0; i < secs.size(); ++i) {
                if (!(secs[i].flags & 4)) continue;
                const auto at = field(sh.data() + i * shent, 4);
                if (at >= names.size()) continue;
                const char* name = reinterpret_cast<const char*>(names.data() + at);
                // Un nom démesuré ou non terminé reste identifiable par le numéro de section.
                const auto limit = std::min<size_t>(names.size() - at, 1024);
                const auto length = strnlen(name, limit);
                if (length < limit) code->sectionNames[i].assign(name, length);
            }
        }
    }
    const size_t symSize = b64 ? 24 : 16;
    std::map<uint64_t, std::vector<std::string>> dynNames; // section de symboles → noms par index
    auto readSymbols = [&](size_t idx, bool keepFuncs) -> std::vector<std::string>& {
        auto& names = dynNames[idx];
        if (!names.empty()) return names;
        const Sec& s = secs[idx];
        if (s.link >= secs.size() || secs[s.link].type != 3 || s.entsize != symSize) return names;
        auto data = block(s.offset, s.size);
        auto strs = block(secs[s.link].offset, secs[s.link].size);
        const size_t count = data.size() / symSize;
        if (module) names.resize(count);
        for (size_t k = 0; k < count; ++k) {
            const uint8_t* e = data.data() + k * symSize;
            const uint64_t nameOff = field(e, 4);
            const uint8_t info = b64 ? e[4] : e[12];
            const uint64_t shndx = b64 ? field(e + 6, 2) : field(e + 14, 2);
            const uint64_t value = b64 ? field(e + 8, 8) : field(e + 4, 4);
            const uint64_t size = b64 ? field(e + 16, 8) : field(e + 8, 4);
            const int type = info & 0xF;
            if (code && (type != 2 && type != 10)) continue;
            const std::string name = cstr(strs, nameOff);
            if (module) names[k] = name;
            if (code && shndx && shndx < secs.size() && !name.empty()) {
                const auto& sec = secs[shndx];
                const auto base = fileType == 1 ? 0 : sec.addr;
                if (!(sec.flags & 4) || (sec.flags & 0x800) || sec.type != 1 || value < base ||
                    !fits(sec.offset, sec.size, fileSize) || value - base >= sec.size) continue;
                const auto available = sec.size - (value - base);
                const auto length = size ? size : available;
                if (length <= available && fits(value, length, UINT64_MAX))
                    code->functions.push_back({demangle(name), value, sec.offset + (value - base), length, size != 0,
                                               ElfCodeRange::Origin::Symbol, uint32_t(shndx)});
            }
            if (module && keepFuncs && (type == 2 || type == 10) && shndx != 0 && value && !name.empty()) {
                // Taille inconnue (_init, _fini, code assembleur) : le symbole ne dépasse pas sa section.
                uint64_t limit = 0;
                if (!size && shndx < secs.size() && (secs[shndx].flags & 2) && value >= secs[shndx].addr &&
                    value - secs[shndx].addr < secs[shndx].size)
                    limit = toAddr(secs[shndx].addr + secs[shndx].size);
                module->syms.push_back({toAddr(value), size, name, {}, {}, limit});
            }
            if (module && s.type == 11 && shndx && value && !name.empty()) addElfExport(*module, toAddr(value), name, info, b64 ? e[5] : e[13]);
            if (module && keepFuncs && type == 1 /* STT_OBJECT */ && shndx != 0 && value && !name.empty())
                module->vars.push_back({toAddr(value), size, name, {}, {}});
            if (fileSymbols && shndx && shndx < secs.size() && size && !name.empty() &&
                (type == 0 || type == 1 || type == 2 || type == 10)) {
                const Sec& section = secs[shndx];
                const uint64_t base = field(eh + 16, 2) == 1 ? 0 : section.addr; // ET_REL : valeur relative
                if (section.type != 8 && !(section.flags & 0x800) && value >= base && fits(value - base, size, section.size) &&
                    fits(section.offset, section.size, fileSize))
                    fileSymbols->push_back({demangle(name), section.offset + (value - base), size});
            }
        }
        return names;
    };
    for (size_t i = 0; i < secs.size(); ++i)
        if (secs[i].type == 2 || secs[i].type == 11) readSymbols(i, true); // SHT_SYMTAB, SHT_DYNSYM
    if (!module) return;
    // Relocations GLOB_DAT / JUMP_SLOT : emplacement GOT → fonction importée.
    for (auto& s : secs) {
        if (s.type != 4 && s.type != 9) continue; // SHT_RELA, SHT_REL
        if (s.link >= secs.size()) continue;
        auto& names = readSymbols(s.link, false);
        const size_t ent = s.entsize ? static_cast<size_t>(s.entsize) : (b64 ? 24 : (s.type == 4 ? 12 : 8));
        if (ent < (b64 ? 16u : 8u) || ent > s.size) continue;
        auto data = block(s.offset, s.size);
        for (size_t k = 0; k + ent <= data.size(); k += ent) {
            const uint8_t* r = data.data() + k;
            const uint64_t off = b64 ? field(r, 8) : field(r, 4);
            const uint64_t info = b64 ? field(r + 8, 8) : field(r + 4, 4);
            const uint64_t sym = b64 ? info >> 32 : info >> 8;
            const uint64_t type = b64 ? info & 0xFFFFFFFF : info & 0xFF;
            if ((type == 6 || type == 7) && sym && sym < names.size() && !names[sym].empty())
                module->imports[toAddr(off)] = names[sym];
        }
    }
    // Souches PLT (.plt, .plt.sec, .plt.got) : « jmp [case GOT] », éventuellement après endbr64 et bnd. Chacune
    // devient un symbole « fonction@plt » de la taille d'une entrée (sinon : _init+30 ou .plt sans nom).
    const auto shstr = field(eh + (b64 ? 62 : 50), 2);
    if (shstr >= secs.size() || secs[shstr].type != 3) return;
    const auto names = block(secs[shstr].offset, secs[shstr].size);
    auto sectionName = [&](size_t i) {
        const auto at = field(sh.data() + i * shent, 4);
        return at < names.size() ? cstr(names, at) : std::string();
    };
    uint64_t gotPlt = 0; // i386 PIC : ebx désigne .got.plt
    for (size_t i = 0; i < secs.size(); ++i)
        if (sectionName(i) == ".got.plt") gotPlt = secs[i].addr;
    for (size_t i = 0; i < secs.size(); ++i) {
        const Sec& s = secs[i];
        const std::string name = sectionName(i);
        if ((s.flags & 2) && s.addr >= minVaddr && s.size && !name.empty() && name.size() <= 256)
            module->sections.push_back({toAddr(s.addr), s.size, name});
        if (s.type != 1 || !(s.flags & 4) || (name != ".plt" && name != ".plt.sec" && name != ".plt.got")) continue;
        const uint64_t step = s.entsize == 8 || s.entsize == 16 ? s.entsize : 16;
        const auto data = block(s.offset, s.size);
        for (uint64_t at = 0; at + step <= data.size(); at += step) {
            const uint8_t* p = data.data() + at;
            size_t k = 0;
            if (step >= 16 && p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && (p[3] == 0xFA || p[3] == 0xFB)) k = 4;
            if (p[k] == 0xF2) ++k; // bnd
            if (k + 6 > step || p[k] != 0xFF || (p[k + 1] != 0x25 && p[k + 1] != 0xA3)) continue;
            const uint64_t disp = le(p + k + 2, 4);
            uint64_t slot;
            if (p[k + 1] == 0xA3) { // jmp [ebx + d] (i386 PIC)
                if (b64 || !gotPlt) continue;
                slot = (gotPlt + disp) & 0xFFFFFFFFull;
            } else if (b64) {
                slot = s.addr + at + k + 6 + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(disp)));
            } else {
                slot = disp;
            }
            auto imp = module->imports.find(toAddr(slot));
            if (imp == module->imports.end()) continue;
            SymbolTable::Module::Sym stub{toAddr(s.addr + at), step, imp->second + "@plt", {}, {}};
            stub.name = demangle(imp->second) + "@plt";
            stub.shortName = shortSymbolName(demangle(imp->second)) + "@plt";
            module->syms.push_back(std::move(stub));
        }
    }
}

void loadPe(const Process& proc, SymbolTable::Module& m)
{
    auto u = [&](uint64_t a, int n) -> uint64_t {
        uint8_t b[8] = {};
        if (!proc.readExact(a, b, static_cast<size_t>(n))) throw std::runtime_error("pe");
        return le(b, n);
    };
    auto str = [&](uint64_t a) {
        char buf[257] = {};
        size_t got = proc.read(a, buf, 256);
        return std::string(buf, strnlen(buf, got));
    };
    try {
        const uint64_t b = m.base;
        if (u(b, 2) != 0x5A4D) return;
        const uint64_t nt = b + u(b + 0x3C, 4);
        if (u(nt, 4) != 0x4550) return;
        const uint64_t opt = nt + 24;
        const bool pe64 = u(opt, 2) == 0x20B;
        const uint64_t dirs = opt + (pe64 ? 112 : 96);
        const int ptr = pe64 ? 8 : 4;
        const uint64_t expRva = u(dirs, 4), expSize = u(dirs + 4, 4);
        if (expRva) {
            const uint64_t ed = b + expRva;
            const uint64_t nNames = std::min<uint64_t>(u(ed + 24, 4), 200000);
            const uint64_t funcs = b + u(ed + 28, 4), names = b + u(ed + 32, 4), ords = b + u(ed + 36, 4);
            const uint64_t firstOrdinal = u(ed + 16, 4), nFuncs = std::min<uint64_t>(u(ed + 20, 4), 200000);
            std::vector<bool> named(static_cast<size_t>(nFuncs));
            auto addExport = [&](uint64_t ord, uint64_t rva, std::string name) {
                const bool forwarded = rva >= expRva && rva < expRva + expSize;
                m.exports.push_back({forwarded ? 0 : b + rva, std::move(name), forwarded ? str(b + rva) : std::string(), static_cast<uint32_t>(firstOrdinal + ord), false});
            };
            for (uint64_t i = 0; i < nNames; ++i) {
                const uint64_t ord = u(ords + i * 2, 2);
                const uint64_t rva = u(funcs + ord * 4, 4);
                std::string name = str(b + u(names + i * 4, 4));
                if (ord < nFuncs) named[static_cast<size_t>(ord)] = true;
                addExport(ord, rva, name);
                if (rva >= expRva && rva < expRva + expSize) continue; // export redirigé
                m.syms.push_back({b + rva, 0, std::move(name), {}, {}});
            }
            for (uint64_t ord = 0; ord < nFuncs; ++ord)
                if (!named[static_cast<size_t>(ord)])
                    if (const uint64_t rva = u(funcs + ord * 4, 4)) addExport(ord, rva, "#" + std::to_string(firstOrdinal + ord));
        }
        // Sections exécutables : un export sans taille ne nomme rien au-delà de la sienne.
        {
            const uint64_t count = std::min<uint64_t>(u(nt + 6, 2), 96), optSize = u(nt + 20, 2);
            for (uint64_t i = 0; i < count; ++i) {
                const uint64_t sec = opt + optSize + 40 * i;
                const uint64_t vsize = u(sec + 8, 4), va = u(sec + 12, 4), flags = u(sec + 36, 4);
                char name[9] = {};
                if (vsize && proc.readExact(sec, name, 8) && *name) m.sections.push_back({b + va, vsize, name});
                if ((flags & 0x20000000) || (flags & 0x20)) m.code.emplace_back(b + va, b + va + std::max<uint64_t>(vsize, 1));
            }
            for (ExportedSymbol& e : m.exports)
                e.data = e.address && std::none_of(m.code.begin(), m.code.end(), [&](const auto& c) { return e.address >= c.first && e.address < c.second; });
        }
        // Fonctions de .pdata (PE 64 bits) : début et fin de chaque fonction qui n'est pas une feuille.
        if (pe64) {
            const uint64_t pdRva = u(dirs + 3 * 8, 4), pdSize = std::min<uint64_t>(u(dirs + 3 * 8 + 4, 4), 12ull << 20);
            std::vector<uint32_t> raw(static_cast<size_t>(pdSize / 12) * 3);
            struct Entry {
                uint32_t start, end, info;
            };
            std::vector<Entry> entries;
            if (pdRva && !raw.empty() && proc.readExact(b + pdRva, raw.data(), raw.size() * 4))
                for (size_t i = 0; i + 2 < raw.size(); i += 3)
                    if (raw[i] && raw[i + 1] > raw[i]) entries.push_back({raw[i], raw[i + 1], raw[i + 2]});
            std::sort(entries.begin(), entries.end(), [](const Entry& x, const Entry& y) { return std::tie(x.start, x.end) < std::tie(y.start, y.end); });
            // Les UNWIND_INFO se suivent : lus d'un bloc (un octet à la fois serait lent pour un gros module).
            uint32_t lo = UINT32_MAX, hi = 0;
            for (const Entry& e : entries) {
                lo = std::min(lo, e.info);
                hi = std::max(hi, e.info);
            }
            std::vector<uint8_t> infos;
            if (!entries.empty() && hi - lo < (64u << 20)) {
                infos.resize(size_t(hi - lo) + 1);
                infos.resize(proc.read(b + lo, infos.data(), infos.size()));
            }
            for (const Entry& e : entries) {
                m.unwind.emplace_back(b + e.start, b + e.end);
                const size_t at = e.info - lo;
                // Bit 0 de l'adresse : renvoi vers une autre entrée ; drapeau 4 : UNW_FLAG_CHAININFO.
                const bool chained = (e.info & 1) || (at < infos.size() && ((infos[at] >> 3) & 4));
                if (!chained) m.unwindRoots.push_back(m.unwind.back());
                else if (!m.unwindRoots.empty() && m.unwindRoots.back().second == b + e.start) m.unwindRoots.back().second = b + e.end;
            }
        }
        // Descripteurs ordinaires (20 octets) et différés (32). Les anciens descripteurs
        // différés de PE32 emploient des adresses virtuelles au lieu de RVA.
        const uint64_t imageSize = std::min(m.end - b, u(opt + 56, 4));
        const uint64_t directories = u(dirs - 4, 4), optSize = u(nt + 20, 2);
        auto imports = [&](unsigned index, bool delayed) {
            if (index >= directories || dirs - opt + (index + 1) * 8 > optSize) return;
            const uint64_t rva = u(dirs + index * 8, 4);
            if (!rva || rva >= imageSize) return;
            const uint64_t stride = delayed ? 32 : 20;
            const uint64_t length = std::min(u(dirs + index * 8 + 4, 4), imageSize - rva);
            const uint64_t count = std::min<uint64_t>(length / stride, 4096);
            uint64_t remaining = 200000;
            for (uint64_t i = 0; i < count && remaining; ++i) {
                const uint64_t d = b + rva + i * stride;
                const uint64_t attributes = delayed ? u(d, 4) : 1;
                if (attributes > 1 || (!attributes && pe64)) continue;
                auto offset = [&](uint64_t field) { return attributes || !field ? field : field - b; };
                const auto names = offset(u(d + (delayed ? 16 : 0), 4));
                const auto iat = offset(u(d + (delayed ? 12 : 16), 4));
                const auto dll = offset(u(d + (delayed ? 4 : 12), 4));
                if (!names && !iat && !dll) break;
                if (!names || !iat || !dll || std::max({names, iat, dll}) >= imageSize) continue;
                const std::string library = str(b + dll);
                const auto slots = std::min(remaining, (imageSize - std::max(names, iat)) / ptr);
                for (uint64_t k = 0; k < slots; ++k) {
                    const uint64_t t = u(b + names + k * ptr, ptr);
                    if (!t) break;
                    --remaining;
                    const uint64_t slot = b + iat + k * ptr;
                    if (t >> (ptr * 8 - 1)) m.numbered[slot] = "#" + std::to_string(t & 0xFFFF);
                    else {
                        const auto name = offset(t);
                        if (!name || name >= imageSize || imageSize - name < 3) continue;
                        const auto symbol = str(b + name + 2);
                        if (symbol.empty()) continue;
                        m.imports[slot] = symbol;
                    }
                    m.libraries[slot] = library;
                    if (delayed) m.delayed.insert(slot);
                }
            }
        };
        imports(1, false);
        imports(13, true);
    } catch (const std::runtime_error&) {
    }
}

// Table de symboles COFF que MinGW (GCC, Clang) laisse dans l'exécutable : fonctions et variables, y compris internes
// à leur fichier source. Elle n'est pas chargée en mémoire : 'file' est le fichier du module.
void loadCoff(const Process& proc, FileReader& file, SymbolTable::Module& m)
{
    uint8_t dos[0x40] = {}, head[24 + 64] = {}, loaded[sizeof head] = {};
    if (!file.read(0, dos, sizeof dos) || le(dos, 2) != 0x5A4D) return;
    const uint64_t nt = le(dos + 0x3C, 4);
    if (!file.read(nt, head, sizeof head) || le(head, 4) != 0x4550) return;
    // Fichier remplacé depuis le lancement : date et taille de l'image différentes de celles en mémoire.
    if (!proc.readExact(m.base + nt, loaded, sizeof loaded) || le(head + 8, 4) != le(loaded + 8, 4) || le(head + 24 + 56, 4) != le(loaded + 24 + 56, 4))
        return;
    const bool i386 = le(head + 4, 2) == 0x14C;
    const uint64_t sections = le(head + 6, 2), table = le(head + 12, 4), count = le(head + 16, 4);
    constexpr uint64_t kEntry = 18;
    if (!table || !count || table > file.size() || count > (file.size() - table) / kEntry) return;
    std::vector<uint8_t> headers(static_cast<size_t>(sections * 40)), raw(static_cast<size_t>(count * kEntry)), strings;
    if (!file.read(nt + 24 + le(head + 20, 2), headers.data(), headers.size()) || !file.read(table, raw.data(), raw.size())) return;
    const uint64_t stringsAt = table + raw.size();
    uint8_t length[4] = {};
    if (file.read(stringsAt, length, 4)) {
        strings.resize(static_cast<size_t>(std::min<uint64_t>(le(length, 4), file.size() - stringsAt)));
        if (!file.read(stringsAt, strings.data(), strings.size())) strings.clear();
    }
    for (uint64_t i = 0; i < count; ++i) {
        const uint8_t* s = raw.data() + i * kEntry;
        i += s[17]; // entrées auxiliaires
        const uint64_t section = le(s + 12, 2), type = le(s + 14, 2);
        const bool external = s[16] == 2;
        if (!section || section > sections || (!external && s[16] != 3)) continue;
        const uint8_t* sec = headers.data() + (section - 1) * 40;
        const uint64_t flags = le(sec + 36, 4), value = le(s + 8, 4);
        const bool code = (flags & 0x20000000) != 0, function = (type >> 4 & 3) == 2;
        if ((flags & 0x02000000) || value >= std::max<uint64_t>(le(sec + 8, 4), 1)) continue; // débogage ; borne de fin
        if (code && !function && !external) continue;                                          // étiquette interne
        std::string name = le(s, 4) ? std::string(reinterpret_cast<const char*>(s), strnlen(reinterpret_cast<const char*>(s), 8)) : cstr(strings, le(s + 4, 4));
        // En 32 bits, le compilateur ajoute un « _ » devant chaque nom C ; « _f@8 » est décodé par demangle().
        if (i386 && name.size() > 1 && name[0] == '_') {
            const size_t at = name.rfind('@');
            const bool stdcall = at != std::string::npos && at + 1 < name.size() && name.find_first_not_of("0123456789", at + 1) == std::string::npos;
            if (!stdcall) name.erase(0, 1);
        }
        // Noms de section, .refptr.x, .weak.x ; pointeurs d'import, déjà connus par l'IAT.
        if (name.empty() || name[0] == '.' || name.rfind("__imp_", 0) == 0 || name.rfind("_imp_", 0) == 0) continue;
        (code ? m.syms : m.vars).push_back({m.base + le(sec + 12, 4) + value, 0, std::move(name), {}, {}});
    }
}

} // namespace

ElfCodeIndex elfCodeIndex(uint64_t fileSize, const ReadFileBytes& read)
{
    ElfCodeIndex index;
    loadElf(read, fileSize, nullptr, nullptr, &index);
    auto& rows = index.functions;
    auto key = [](const ElfCodeRange& r) { return std::tie(r.offset, r.address, r.origin, r.name, r.length, r.knownSize, r.sectionIndex); };
    std::sort(rows.begin(), rows.end(), [&](const auto& a, const auto& b) { return key(a) < key(b); });
    rows.erase(std::unique(rows.begin(), rows.end(), [&](const auto& a, const auto& b) { return key(a) == key(b); }), rows.end());
    size_t kept = 0;
    for (size_t first = 0; first < rows.size();) {
        size_t next = first + 1;
        while (next < rows.size() && rows[next].offset == rows[first].offset) ++next;
        for (size_t i = first; i < next; ++i) {
            // Le nom tiré des symboles est préférable au repère de déroulement à la même adresse.
            if (rows[i].origin == ElfCodeRange::Origin::Unwind && i > first && rows[i - 1].address == rows[i].address) continue;
            if (!rows[i].knownSize && next < rows.size()) rows[i].length = std::min(rows[i].length, rows[next].offset - rows[i].offset);
            if (kept != i) rows[kept] = std::move(rows[i]);
            ++kept;
        }
        first = next;
    }
    rows.resize(kept);
    return index;
}

std::vector<FileSymbol> elfFileSymbols(uint64_t fileSize, const ReadFileBytes& read)
{
    std::vector<FileSymbol> result;
    loadElf(read, fileSize, nullptr, &result);
    auto key = [](const FileSymbol& s) { return std::tie(s.name, s.offset, s.size); };
    std::sort(result.begin(), result.end(), [&](const auto& a, const auto& b) { return key(a) < key(b); });
    result.erase(std::unique(result.begin(), result.end(), [&](const auto& a, const auto& b) { return key(a) == key(b); }), result.end());
    return result;
}

SymbolTable::SymbolTable(const Process& proc) : proc_(proc) {}
SymbolTable::~SymbolTable() = default;

namespace {

// Symboles lus dans la mémoire du processus, par le segment PT_DYNAMIC : pour un module sans table des
// sections (sstrip) ou sans fichier (programme décompressé en mémoire, module « nom.mem »). Donne les
// fonctions importées (cases de la GOT) et les fonctions exportées.
void loadElfMemory(const Process& proc, SymbolTable::Module& m)
{
    uint8_t eh[64];
    if (!proc.readExact(m.base, eh, sizeof eh) || std::memcmp(eh, "\x7f" "ELF", 4) != 0 || eh[5] != 1) return;
    const bool b64 = eh[4] == 2;
    const unsigned word = b64 ? 8 : 4;
    const uint64_t phoff = le(eh + (b64 ? 32 : 28), word);
    const unsigned phent = static_cast<unsigned>(le(eh + (b64 ? 54 : 42), 2)), phnum = static_cast<unsigned>(le(eh + (b64 ? 56 : 44), 2));
    if (phent != (b64 ? 56u : 32u) || !phnum || phnum > 128) return;
    std::vector<uint8_t> ph(size_t(phent) * phnum);
    if (!proc.readExact(m.base + phoff, ph.data(), ph.size())) return;
    uint64_t minVaddr = UINT64_MAX, dynAddr = 0, dynSize = 0;
    for (unsigned i = 0; i < phnum; ++i) {
        const uint8_t* p = ph.data() + size_t(i) * phent;
        const uint64_t type = le(p, 4), vaddr = le(p + (b64 ? 16 : 8), word);
        if (type == 1) minVaddr = std::min(minVaddr, vaddr);
        if (type == 2) dynAddr = vaddr, dynSize = le(p + (b64 ? 40 : 20), word);
    }
    if (minVaddr == UINT64_MAX || !dynAddr || dynSize > (1u << 20)) return;
    const uint64_t bias = m.base - (minVaddr & ~0xFFFull);
    for (unsigned i = 0; i < phnum; ++i) {
        const uint8_t* p = ph.data() + size_t(i) * phent;
        if (le(p, 4) == 1 && (le(p + 4, 4) & 1) && b64) m.code.emplace_back(bias + le(p + 16, 8), bias + le(p + 16, 8) + le(p + 32, 8));
        if (le(p, 4) == 1 && (le(p + 24, 4) & 1) && !b64) m.code.emplace_back(bias + le(p + 8, 4), bias + le(p + 8, 4) + le(p + 16, 4));
    }
    // Une adresse de .dynamic est relative dans le fichier, absolue une fois le module pris en charge par le chargeur.
    auto toAddr = [&](uint64_t v) { return v >= m.base && v < m.end ? v : bias + v; };
    std::vector<uint8_t> dyn(static_cast<size_t>(dynSize));
    if (!proc.readExact(bias + dynAddr, dyn.data(), dyn.size())) return;
    std::map<uint64_t, uint64_t> tags;
    for (size_t at = 0; at + 2 * word <= dyn.size(); at += 2 * word) {
        const uint64_t tag = le(dyn.data() + at, word);
        if (!tag) break;
        tags.emplace(tag, le(dyn.data() + at + word, word));
    }
    auto tag = [&](uint64_t t) { auto it = tags.find(t); return it == tags.end() ? 0 : it->second; };
    const uint64_t symtab = tag(6), strtab = tag(5), strsz = tag(10);
    const size_t symSize = b64 ? 24 : 16;
    if (!symtab || !strtab || !strsz || strsz > (64u << 20)) return;
    std::vector<uint8_t> strs(static_cast<size_t>(strsz));
    if (!proc.readExact(toAddr(strtab), strs.data(), strs.size())) return;
    auto symbolName = [&](uint64_t index) -> std::string {
        uint8_t e[24];
        if (!proc.readExact(toAddr(symtab) + index * symSize, e, symSize)) return {};
        return cstr(strs, le(e, 4));
    };
    // Relocations GLOB_DAT / JUMP_SLOT : case de la GOT → fonction importée.
    uint64_t maxSym = 0;
    auto relocs = [&](uint64_t table, uint64_t size, bool rela) {
        const size_t ent = (rela ? 3 : 2) * word;
        if (!table || !size || size > (64u << 20)) return;
        std::vector<uint8_t> data(static_cast<size_t>(size));
        if (!proc.readExact(toAddr(table), data.data(), data.size())) return;
        for (size_t k = 0; k + ent <= data.size(); k += ent) {
            const uint64_t off = le(data.data() + k, word), info = le(data.data() + k + word, word);
            const uint64_t sym = b64 ? info >> 32 : info >> 8, type = b64 ? info & 0xFFFFFFFF : info & 0xFF;
            maxSym = std::max(maxSym, sym);
            if ((type != 6 && type != 7) || !sym) continue;
            if (std::string name = symbolName(sym); !name.empty()) m.imports[bias + off] = std::move(name);
        }
    };
    relocs(tag(7), tag(8), true);                // DT_RELA
    relocs(tag(17), tag(18), false);             // DT_REL
    relocs(tag(23), tag(2), tag(20) == 7);       // DT_JMPREL
    // Fonctions définies : la table des symboles s'arrête d'ordinaire où commence celle des chaînes.
    uint64_t count = maxSym + 1;
    if (toAddr(strtab) > toAddr(symtab)) count = std::max(count, (toAddr(strtab) - toAddr(symtab)) / symSize);
    count = std::min<uint64_t>(count, 1u << 20);
    std::vector<uint8_t> syms(static_cast<size_t>(count * symSize));
    if (proc.read(toAddr(symtab), syms.data(), syms.size()) != syms.size()) return;
    for (uint64_t k = 1; k < count; ++k) {
        const uint8_t* e = syms.data() + k * symSize;
        const uint8_t info = b64 ? e[4] : e[12];
        const uint64_t shndx = le(e + (b64 ? 6 : 14), 2), value = le(e + (b64 ? 8 : 4), word), size = le(e + (b64 ? 16 : 8), word);
        const int type = info & 0xF;
        if (!shndx || !value || bias + value >= m.end) continue;
        if (const std::string name = cstr(strs, le(e, 4)); !name.empty()) addElfExport(m, bias + value, name, info, e[b64 ? 5 : 13]);
        if (type != 2 && type != 10) continue;
        if (std::string name = cstr(strs, le(e, 4)); !name.empty()) m.syms.push_back({bias + value, size, name, {}, {}});
    }
}

// Fonctions décrites par .eh_frame (programme ELF, même sans symboles), lu en mémoire par la table triée de
// .eh_frame_hdr : début et fin exactes de chacune. Les relais de la PLT et les morceaux « froids » que GCC sépare de
// leur fonction n'en sont pas.
void loadEhFrame(const Process& proc, SymbolTable::Module& m)
{
    uint8_t eh[64] = {};
    if (!proc.readExact(m.base, eh, sizeof eh) || (eh[4] != 1 && eh[4] != 2) || eh[5] != 1) return;
    const bool b64 = eh[4] == 2;
    const uint64_t phoff = le(eh + (b64 ? 32 : 28), b64 ? 8 : 4), phent = le(eh + (b64 ? 54 : 42), 2), phnum = le(eh + (b64 ? 56 : 44), 2);
    if (phent < (b64 ? 56u : 32u) || phent > 256 || phnum > 256) return;
    std::vector<uint8_t> ph(static_cast<size_t>(phent * phnum));
    if (ph.empty() || !proc.readExact(m.base + phoff, ph.data(), ph.size())) return;
    uint64_t lowest = UINT64_MAX, header = 0;
    for (size_t at = 0; at < ph.size(); at += phent) {
        const uint64_t type = le(&ph[at], 4), address = le(&ph[at] + (b64 ? 16 : 8), b64 ? 8 : 4);
        if (type == 1) lowest = std::min<uint64_t>(lowest, address & ~0xFFFull);
        if (type == 0x6474e550) header = address; // PT_GNU_EH_FRAME
    }
    if (!header || lowest == UINT64_MAX) return;
    header += m.base - lowest;
    uint8_t prefix[12];
    // Codage usuel : adresse de .eh_frame relative, nombre d'entrées, puis couples (fonction, description) relatifs à l'en-tête.
    if (!proc.readExact(header, prefix, sizeof prefix) || prefix[0] != 1 || prefix[1] != 0x1b || prefix[2] != 3 || prefix[3] != 0x3b) return;
    const uint64_t count = le(prefix + 8, 4);
    if (!count || count > 4000000) return;
    std::vector<uint8_t> table(static_cast<size_t>(count) * 8);
    if (!proc.readExact(header + sizeof prefix, table.data(), table.size())) return;
    auto relative = [](const uint8_t* p) { return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(le(p, 4)))); };
    const uint64_t frames = header + 4 + relative(prefix + 4);
    uint64_t last = frames;
    for (size_t i = 0; i < count; ++i) last = std::max(last, header + relative(&table[i * 8 + 4]));
    if (last - frames > (512ull << 20)) return;
    std::vector<uint8_t> d(static_cast<size_t>(last - frames) + 4096);
    d.resize(proc.read(frames, d.data(), d.size()));

    struct Cie {
        uint8_t encoding = 0xFF; // pointeurs des FDE
        bool sized = false;      // « z » : longueur des données supplémentaires
    };
    std::map<size_t, Cie> cies;
    auto number = [&](size_t& at) { // ULEB128
        uint64_t v = 0;
        for (int shift = 0; at < d.size() && shift < 64; shift += 7) {
            const uint8_t b = d[at++];
            v |= uint64_t(b & 0x7F) << shift;
            if (!(b & 0x80)) break;
        }
        return v;
    };
    auto cieAt = [&](size_t start) -> const Cie& {
        const auto [it, added] = cies.try_emplace(start);
        Cie& c = it->second;
        if (!added || start + 12 > d.size()) return c;
        size_t at = start + 8;
        const uint8_t version = d[at++];
        std::string letters;
        while (at < d.size() && d[at]) letters += static_cast<char>(d[at++]);
        ++at;
        c.encoding = 0;
        if (version == 4) at += 2;
        number(at), number(at); // alignements
        if (version == 1) ++at;
        else number(at);
        if (letters.empty() || letters[0] != 'z') return c;
        c.sized = true;
        number(at);
        for (const char l : letters.substr(1)) {
            if (at >= d.size()) break;
            if (l == 'R') c.encoding = d[at++];
            else if (l == 'L') ++at;
            else if (l == 'P') {
                const uint8_t e = d[at++] & 0x0F;
                at += e == 0 ? (b64 ? 8 : 4) : e == 2 || e == 10 ? 2 : e == 3 || e == 11 ? 4 : 8;
            }
        }
        return c;
    };
    for (size_t i = 0; i < count; ++i) {
        const uint64_t start = header + relative(&table[i * 8]), where = header + relative(&table[i * 8 + 4]) - frames;
        if (where + 24 > d.size()) continue;
        const uint64_t length = le(&d[where], 4), back = le(&d[where + 4], 4);
        if (length == 0xFFFFFFFF || back > where + 4) continue;
        const Cie& cie = cieAt(static_cast<size_t>(where + 4 - back));
        const int format = cie.encoding & 0x0F;
        const int size = format == 0 ? (b64 ? 8 : 4) : format == 3 || format == 11 ? 4 : format == 4 || format == 12 ? 8 : 0;
        if (!size || where + 8 + 2 * static_cast<size_t>(size) > d.size()) continue;
        const uint64_t bytes = le(&d[where + 8 + static_cast<size_t>(size)], size);
        size_t at = where + 8 + 2 * static_cast<size_t>(size);
        if (cie.sized) at += number(at);
        while (at < d.size() && at < where + 4 + length && d[at] == 0) ++at; // DW_CFA_nop
        // Pile déjà entamée à la première instruction : morceau froid (def_cfa, def_cfa_register, def_cfa_offset).
        if (at < d.size() && at < where + 4 + length && d[at] >= 0x0C && d[at] <= 0x0E) continue;
        uint8_t first[8] = {};
        if (!bytes || start < m.base || start + bytes > m.end || !proc.readExact(start, first, sizeof first)) continue;
        const uint8_t* b = first;
        if (b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E) b += 4; // endbr
        if (*b == 0xF2) ++b;                                      // bnd
        if (b[0] == 0xFF && (b[1] == 0x25 || b[1] == 0x35 || b[1] == 0xA3 || b[1] == 0xB3)) continue; // PLT
        m.unwindRoots.emplace_back(start, start + bytes);
    }
    std::sort(m.unwindRoots.begin(), m.unwindRoots.end());
    m.unwindRoots.erase(std::unique(m.unwindRoots.begin(), m.unwindRoots.end(), [](const auto& x, const auto& y) { return x.first == y.first; }), m.unwindRoots.end());
}

} // namespace

void SymbolTable::clear()
{
    std::lock_guard lock(mtx_);
    modules_.clear();
    functionRanges_.clear();
    deduced_.clear();
    deducedVariables_.clear();
}

void SymbolTable::setFunctionRanges(uint64_t base, std::vector<std::pair<uint64_t, uint64_t>> ranges)
{
    std::lock_guard lock(mtx_);
    functionRanges_[base] = std::move(ranges);
}

void SymbolTable::setDeducedFunctions(uint64_t base, std::vector<FunctionSymbol> functions)
{
    std::lock_guard lock(mtx_);
    deduced_[base] = std::move(functions);
}

void SymbolTable::setDeducedVariables(uint64_t base, std::vector<FunctionSymbol> variables)
{
    std::sort(variables.begin(), variables.end(), [](const FunctionSymbol& a, const FunctionSymbol& b) { return a.start < b.start; });
    std::lock_guard lock(mtx_);
    deducedVariables_[base] = std::move(variables);
}

SymbolTable::Module* SymbolTable::moduleFor(uint64_t address)
{
    auto mod = proc_.moduleAt(address);
    if (!mod) return nullptr;
    const std::string key = mod->path + "@" + std::to_string(mod->base);
    auto it = modules_.find(key);
    if (it != modules_.end()) return it->second.get();
    auto m = std::make_unique<Module>();
    m->base = mod->base;
    m->end = mod->end();
    uint8_t magic[4] = {};
    proc_.read(mod->base, magic, 4);
    if (magic[0] == 'M' && magic[1] == 'Z') {
        loadPe(proc_, *m);
        // Fichier PDB : toutes les fonctions, avec leur taille (les exports n'en donnent qu'une partie).
        bool havePdb = false;
        if (auto pdb = pdbForModule(proc_, mod->base, mod->path)) {
            havePdb = !pdb->functions.empty();
            for (const auto& f : pdb->functions) m->syms.push_back({mod->base + f.rva, f.size, f.name, {}, {}});
            for (const auto& v : pdb->variables) {
                const uint64_t at = mod->base + v.rva;
                const bool code = std::any_of(m->code.begin(), m->code.end(), [&](const auto& c) { return at >= c.first && at < c.second; });
                if (!code) m->vars.push_back({at, 0, v.name, {}, {}}); // sinon une étiquette d'assembleur
            }
        }
        if (!havePdb) {
            ModuleFile file(proc_, mod->path);
            if (file.get().ok()) loadCoff(proc_, file.get(), *m);
        }
        // Sans PDB : programme Delphi ou C++Builder ? Noms des méthodes tirés de la RTTI des classes
        // (TClasse.Methode), et la VMT de chaque classe comme variable (VMT_TClasse).
        if (!havePdb)
            if (auto image = peImageFromProcess(proc_, mod->base))
                if (auto delphi = delphiRtti(*image)) {
                    image.reset();
                    for (auto& f : delphi->functions) m->syms.push_back({f.address, 0, std::move(f.name), {}, {}});
                    for (auto& c : delphi->classes) m->vars.push_back({c.vmt, 0, "VMT_" + c.name, {}, {}});
                    m->delphiClasses = std::move(delphi->classes);
                }
    }
    else if (std::memcmp(magic, "\x7f" "ELF", 4) == 0) {
        ModuleFile file(proc_, mod->path);
        FileReader& reader = file.get();
        if (reader.ok())
            loadElf([&](uint64_t off, void* dst, size_t n) { return reader.read(off, dst, n); }, reader.size(), m.get(), nullptr);
        // Rien dans le fichier (pas de table des sections, ou pas de fichier) : symboles dynamiques en mémoire.
        if (m->syms.empty() && m->imports.empty()) loadElfMemory(proc_, *m);
        loadEhFrame(proc_, *m);
    }
    // À la même adresse : le symbole qui a une taille, puis le nom public (fflush avant _o_fflush, printf avant
    // _IO_printf).
    std::stable_sort(m->syms.begin(), m->syms.end(), [](const Module::Sym& a, const Module::Sym& b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.size != b.size) return a.size > b.size;
        const size_t ua = a.raw.find_first_not_of('_'), ub = b.raw.find_first_not_of('_');
        if (ua != ub) return ua < ub;
        return a.raw.size() < b.raw.size();
    });
    // Doublons (.symtab et .dynsym) : un seul nom par adresse ; les autres noms (printf et _IO_printf) restent
    // utilisables pour trouver l'adresse.
    for (size_t i = 1; i < m->syms.size(); ++i)
        if (m->syms[i].start == m->syms[i - 1].start && m->syms[i].raw != m->syms[i - 1].raw) m->aliases.push_back(m->syms[i]);
    m->syms.erase(std::unique(m->syms.begin(), m->syms.end(),
                              [](const Module::Sym& a, const Module::Sym& b) { return a.start == b.start; }),
                  m->syms.end());
    // Fin de la plage nommée par chaque symbole. Taille inconnue : jusqu'au symbole suivant, sans dépasser la
    // section ou le segment exécutable qui le contient, ni la fonction de .pdata qui commence là (ou la suivante) ;
    // 1 Mio au plus. Au-delà, l'adresse n'est pas nommée par ce symbole (données, remplissage, autre fonction).
    std::sort(m->code.begin(), m->code.end());
    for (size_t i = 0; i < m->syms.size(); ++i) {
        auto& s = m->syms[i];
        if (s.size) {
            s.end = s.start + s.size;
            continue;
        }
        uint64_t limit = s.limit;
        bool exact = limit != 0; // section ELF : fin sûre ; segment ou section PE : simple borne
        if (!limit)
            for (const auto& [lo, hi] : m->code)
                if (s.start >= lo && s.start < hi) limit = hi;
        if (!m->unwind.empty()) {
            auto u = std::upper_bound(m->unwind.begin(), m->unwind.end(), std::make_pair(s.start, UINT64_MAX));
            if (u != m->unwind.begin() && std::prev(u)->first <= s.start && s.start < std::prev(u)->second) {
                limit = limit ? std::min(limit, std::prev(u)->second) : std::prev(u)->second;
                exact = std::prev(u)->first == s.start;
            } else if (u != m->unwind.end()) {
                limit = limit ? std::min(limit, u->first) : u->first;
            }
        }
        uint64_t end = limit ? limit : s.start + 0x100000;
        if (i + 1 < m->syms.size() && m->syms[i + 1].start < end) {
            end = m->syms[i + 1].start;
            exact = false;
        }
        s.end = std::max(end, s.start + 1);
        s.exactEnd = exact;
    }
    return modules_.emplace(key, std::move(m)).first->second.get();
}

std::optional<SymbolHit> SymbolTable::lookup(uint64_t address)
{
    std::lock_guard lock(mtx_);
    std::optional<SymbolHit> hit;
    Module* m = moduleFor(address);
    // Fonctions du module trouvées par l'analyse, si elle a eu lieu.
    static const std::vector<std::pair<uint64_t, uint64_t>> none;
    const auto known = m ? functionRanges_.find(m->base) : functionRanges_.end();
    const auto& ranges = known != functionRanges_.end() ? known->second : none;
    auto rangeAfter = [&](uint64_t a) { return std::upper_bound(ranges.begin(), ranges.end(), std::make_pair(a, UINT64_MAX)); };
    if (m && !m->syms.empty()) {
        auto it = std::upper_bound(m->syms.begin(), m->syms.end(), address,
                                   [](uint64_t a, const Module::Sym& s) { return a < s.start; });
        if (it != m->syms.begin()) {
            const auto& s = *--it;
            const uint64_t off = address - s.start;
            uint64_t end = s.end;
            // Taille inconnue : celle que l'analyse a trouvée (le remplissage qui suit n'est pas nommé).
            if (!s.size)
                if (auto r = rangeAfter(s.start); r != ranges.begin() && std::prev(r)->first == s.start)
                    end = std::min(end, std::prev(r)->second);
            if (address < end) {
                if (s.name.empty()) {
                    s.name = demangle(s.raw);
                    s.shortName = shortSymbolName(s.name);
                }
                hit = SymbolHit{s.name, s.shortName, s.start, off, s.size};
            }
        }
    }
    if (const auto d = m ? deduced_.find(m->base) : deduced_.end(); !hit && d != deduced_.end()) {
        auto f = std::upper_bound(d->second.begin(), d->second.end(), address, [](uint64_t a, const FunctionSymbol& s) { return a < s.start; });
        if (f != d->second.begin() && address - std::prev(f)->start < std::max<uint64_t>(std::prev(f)->size, 1)) {
            --f;
            hit = SymbolHit{f->name, f->shortName, f->start, address - f->start, f->size};
        }
    }
    // Étiquette de l'utilisateur plus proche que le symbole. Elle nomme le code qui la suit sans dépasser la
    // fonction qui la contient (symbole, ou fonction trouvée par l'analyse) ; hors de toute fonction, jusqu'au
    // symbole ou à la fonction qui suit, et à moins de 64 Kio.
    if (auto l = labels_.upper_bound(address); l != labels_.begin()) {
        --l;
        const uint64_t off = address - l->first;
        uint64_t end = l->first + 0x10000;
        if (m && l->first >= m->base && l->first < m->end) {
            if (auto r = rangeAfter(l->first); r != ranges.begin() && l->first < std::prev(r)->second)
                end = std::prev(r)->second;
            else if (r != ranges.end())
                end = std::min(end, r->first);
            auto next = std::upper_bound(m->syms.begin(), m->syms.end(), l->first,
                                         [](uint64_t a, const Module::Sym& s) { return a < s.start; });
            if (next != m->syms.end()) end = std::min(end, next->start);
            if (next != m->syms.begin() && l->first < std::prev(next)->end) end = std::min(end, std::prev(next)->end);
        } else if (m) {
            end = l->first; // étiquette d'un autre module
        }
        if (address < end && (!hit || l->first >= hit->start)) hit = SymbolHit{l->second, l->second, l->first, off};
    }
    return hit;
}

std::optional<uint64_t> SymbolTable::addressOf(std::string_view name)
{
    if (name.empty()) return std::nullopt;
    std::lock_guard lock(mtx_);
    for (const auto& [a, n] : labels_)
        if (n == name) return a;
    auto lower = [](std::string_view s) {
        std::string r(s);
        for (char& c : r) c = char(std::tolower(static_cast<unsigned char>(c)));
        return r;
    };
    auto mods = proc_.modules();
    std::sort(mods.begin(), mods.end(), [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });
    // « module!symbole » (kernel32.dll!Sleep, libc.so.6!fflush) : ce module seulement ; son nom se donne avec ou
    // sans extension, sans tenir compte de la casse.
    if (const size_t bang = name.find('!'); bang != std::string_view::npos && bang > 0 && bang + 1 < name.size()) {
        const std::string want = lower(name.substr(0, bang));
        std::erase_if(mods, [&](const ModuleInfo& mi) {
            const std::string n = lower(mi.name);
            return n != want && n.substr(0, n.find('.')) != want && n.substr(0, n.rfind('.')) != want;
        });
        if (mods.empty()) return std::nullopt;
        name = name.substr(bang + 1);
    }
    // Programme principal d'abord. Sous Wine (programme PE), les modules Windows passent avant les
    // bibliothèques Linux du chargeur : fflush est celle d'ucrtbase.dll, pas celle de la libc.
    {
        const auto main = proc_.mainModule();
        auto isPe = [&](const ModuleInfo& mi) {
            uint8_t mz[2] = {};
            return proc_.read(mi.base, mz, 2) == 2 && mz[0] == 'M' && mz[1] == 'Z';
        };
        const bool wine = main && isPe(*main);
        std::vector<std::pair<int, ModuleInfo>> ranked;
        for (auto& mi : mods) ranked.emplace_back(main && mi.base == main->base ? 0 : wine && isPe(mi) ? 1 : 2, std::move(mi));
        std::stable_sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        mods.clear();
        for (auto& [rank, mi] : ranked) mods.push_back(std::move(mi));
    }
    const std::string low = lower(name);
    // Dernier élément d'un chemin « a::b::c » (nom de fonction seul).
    auto last = [](std::string_view s) {
        const size_t p = s.rfind("::");
        return p == std::string_view::npos ? s : s.substr(p + 2);
    };
    std::optional<uint64_t> loose;
    for (const auto& mi : mods) {
        Module* m = moduleFor(mi.base);
        if (!m) continue;
        for (const auto& s : m->syms) {
            if (s.raw == name) return s.start;
            if (s.name.empty()) {
                s.name = demangle(s.raw);
                s.shortName = shortSymbolName(s.name);
            }
            if (s.name == name || s.shortName == name) return s.start;
            if (!loose && (lower(s.shortName) == low || lower(last(s.shortName)) == low)) loose = s.start;
        }
        // Autres noms des fonctions, puis variables globales (g_world, Game::instance) du même module.
        for (const auto& s : m->aliases) {
            if (s.raw == name) return s.start;
            if (s.name.empty()) {
                s.name = demangle(s.raw);
                s.shortName = shortSymbolName(s.name);
            }
            if (s.name == name || s.shortName == name) return s.start;
        }
        for (const auto& s : m->vars) {
            if (s.raw == name) return s.start;
            if (s.name.empty()) {
                s.name = demangle(s.raw);
                s.shortName = shortSymbolName(s.name);
            }
            if (s.name == name || s.shortName == name) return s.start;
        }
        if (const auto d = deduced_.find(m->base); d != deduced_.end())
            for (const FunctionSymbol& f : d->second) {
                if (f.name == name || f.shortName == name) return f.start;
                if (!loose && lower(f.shortName) == low) loose = f.start;
            }
        if (const auto d = deducedVariables_.find(m->base); d != deducedVariables_.end())
            for (const FunctionSymbol& v : d->second)
                if (v.name == name || v.shortName == name) return v.start;
        // Une correspondance approchée dans le programme principal (ou dans un module Windows) passe avant les
        // bibliothèques.
        if (loose) return loose;
    }
    return loose;
}

std::vector<DelphiClass> SymbolTable::delphiClasses(uint64_t address)
{
    std::lock_guard lock(mtx_);
    Module* m = moduleFor(address);
    return m ? m->delphiClasses : std::vector<DelphiClass>{};
}

std::optional<DelphiClass> SymbolTable::delphiClassAt(uint64_t vmt)
{
    std::lock_guard lock(mtx_);
    Module* m = moduleFor(vmt);
    if (!m) return std::nullopt;
    auto it = std::lower_bound(m->delphiClasses.begin(), m->delphiClasses.end(), vmt,
                               [](const DelphiClass& c, uint64_t a) { return c.vmt < a; });
    if (it == m->delphiClasses.end() || it->vmt != vmt) return std::nullopt;
    return *it;
}

SymbolTable::DelphiObject SymbolTable::delphiObjectAt(uint64_t address)
{
    DelphiObject result;
    auto c = delphiClassAt(address);
    if (!c) {
        result.pointer = proc_.readPointer(address); // taille du programme, y compris les PE32 sous WoW64
        if (result.pointer && *result.pointer) c = delphiClassAt(*result.pointer);
    }
    std::set<uint64_t> visited;
    while (c && visited.size() < 64 && visited.insert(c->vmt).second) {
        result.hierarchy.push_back(*c);
        c = c->parentVmt ? delphiClassAt(c->parentVmt) : std::nullopt;
    }
    return result;
}

std::optional<SymbolHit> SymbolTable::variableAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    Module* m = moduleFor(address);
    if (!m) return std::nullopt;
    for (const auto& s : m->vars) {
        // Taille inconnue : la variable ne couvre que son adresse.
        if (address < s.start || address >= s.start + (s.size ? s.size : 1)) continue;
        if (s.name.empty()) {
            s.name = demangle(s.raw);
            s.shortName = shortSymbolName(s.name);
        }
        return SymbolHit{s.name, s.shortName, s.start, address - s.start, s.size};
    }
    if (const auto d = deducedVariables_.find(m->base); d != deducedVariables_.end()) {
        const auto v = std::lower_bound(d->second.begin(), d->second.end(), address, [](const FunctionSymbol& x, uint64_t at) { return x.start < at; });
        if (v != d->second.end() && v->start == address) return SymbolHit{v->name, v->shortName, v->start, 0, v->size};
    }
    return std::nullopt;
}

std::vector<FunctionSymbol> SymbolTable::moduleFunctions(uint64_t address)
{
    std::lock_guard lock(mtx_);
    std::vector<FunctionSymbol> out;
    Module* m = moduleFor(address);
    if (!m) return out;
    out.reserve(m->syms.size());
    for (const auto& s : m->syms) {
        if (s.name.empty()) {
            s.name = demangle(s.raw);
            s.shortName = shortSymbolName(s.name);
        }
        out.push_back({s.start, s.size ? s.size : s.exactEnd ? s.end - s.start : 0, s.name, s.shortName});
    }
    return out;
}

std::vector<std::pair<uint64_t, uint64_t>> SymbolTable::unwindFunctions(uint64_t address)
{
    std::lock_guard lock(mtx_);
    const Module* m = moduleFor(address);
    return m ? m->unwindRoots : std::vector<std::pair<uint64_t, uint64_t>>{};
}

void SymbolTable::setUserLabels(std::map<uint64_t, std::string> labels)
{
    std::lock_guard lock(mtx_);
    labels_ = std::move(labels);
}

std::optional<std::string> SymbolTable::userLabelAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    auto it = labels_.find(address);
    if (it == labels_.end()) return std::nullopt;
    return it->second;
}

std::optional<std::string> SymbolTable::importAt(uint64_t slot)
{
    std::lock_guard lock(mtx_);
    Module* m = moduleFor(slot);
    if (!m) return std::nullopt;
    auto it = m->imports.find(slot);
    if (it == m->imports.end()) return std::nullopt;
    return shortSymbolName(demangle(it->second));
}

std::string SymbolTable::sectionAt(uint64_t address)
{
    std::lock_guard lock(mtx_);
    if (const Module* m = moduleFor(address))
        for (const auto& s : m->sections)
            if (address >= s.start && address - s.start < s.size) return s.name;
    return {};
}

ImportedSymbol::Binding ImportedSymbol::binding(const Process& proc) const
{
    // L'IAT peut changer entre deux arrêts. Sa largeur est celle du module, même sous WoW64.
    Binding value;
    if (!proc.readExact(slot, &value.address, proc.codeIs64(slot) ? 8 : 4)) return {};
    if (delayed || stub) {
        const auto module = proc.moduleAt(slot);
        value.pending = module && value.address >= module->base && value.address < module->end();
    }
    return value;
}

std::vector<ImportedSymbol> SymbolTable::moduleImports(uint64_t address)
{
    std::lock_guard lock(mtx_);
    std::vector<ImportedSymbol> out;
    const Module* m = moduleFor(address);
    if (!m) return out;
    std::map<std::string, uint64_t> stubs; // « strlen@plt »
    for (const auto& s : m->syms)
        if (s.raw.ends_with("@plt")) stubs.emplace(s.raw.substr(0, s.raw.size() - 4), s.start);
    for (const auto* list : {&m->imports, &m->numbered})
        for (const auto& [slot, raw] : *list) {
            const auto stub = stubs.find(raw);
            const auto library = m->libraries.find(slot);
            out.push_back({slot, stub == stubs.end() ? 0 : stub->second, demangle(raw), library == m->libraries.end() ? std::string() : library->second, m->delayed.contains(slot)});
        }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return std::tie(a.library, a.name, a.slot) < std::tie(b.library, b.name, b.slot); });
    return out;
}

std::vector<ExportedSymbol> SymbolTable::moduleExports(uint64_t address)
{
    std::lock_guard lock(mtx_);
    const Module* m = moduleFor(address);
    if (!m) return {};
    std::vector<ExportedSymbol> out = m->exports;
    for (ExportedSymbol& e : out) e.name = demangle(e.name);
    // Versions d'un même symbole (memcpy@GLIBC_2.2.5 et @@GLIBC_2.14) : une ligne par adresse.
    auto key = [](const ExportedSymbol& e) { return std::tie(e.name, e.address, e.ordinal); };
    std::sort(out.begin(), out.end(), [&](const auto& a, const auto& b) { return key(a) < key(b); });
    out.erase(std::unique(out.begin(), out.end(), [&](const auto& a, const auto& b) { return key(a) == key(b); }), out.end());
    return out;
}

uint64_t dumpElfImage(const Process& proc, const ModuleInfo& module, const std::string& path, std::string* error)
{
    auto fail = [error](const char* message) -> uint64_t {
        if (error) *error = message;
        return 0;
    };
    auto u16 = [](const uint8_t* p) { return static_cast<uint64_t>(p[0] | p[1] << 8); };
    auto u32 = [](const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return static_cast<uint64_t>(v); };
    auto u64 = [](const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; };
    uint8_t eh[64] = {};
    if (!proc.readExact(module.base, eh, sizeof eh) || std::memcmp(eh, "\x7f" "ELF", 4) != 0 || eh[5] != 1)
        return fail(T("Ce module ne commence pas par un en-tête ELF en mémoire."));
    const bool is64 = eh[4] == 2;
    const uint64_t type = u16(eh + 16);
    const uint64_t phoff = is64 ? u64(eh + 32) : u32(eh + 28);
    const uint64_t phentsize = u16(eh + (is64 ? 54 : 42)), phnum = u16(eh + (is64 ? 56 : 44));
    if (!phnum || phnum > 128 || phentsize != (is64 ? 56u : 32u) || phoff > 0x10000) return fail(T("En-têtes de programme ELF invalides."));
    std::vector<uint8_t> ph(phentsize * phnum);
    if (!proc.readExact(module.base + phoff, ph.data(), ph.size())) return fail(T("En-têtes de programme ELF illisibles."));
    struct Load { uint64_t offset, vaddr, filesz; };
    std::vector<Load> loads;
    uint64_t lo = ~0ull, hi = 0, fileSize = 0, dynOffset = 0, dynSize = 0;
    for (uint64_t i = 0; i < phnum; ++i) {
        const uint8_t* p = ph.data() + i * phentsize;
        if (u32(p) == 2) { // PT_DYNAMIC
            dynOffset = is64 ? u64(p + 8) : u32(p + 4);
            dynSize = is64 ? u64(p + 32) : u32(p + 16);
        }
        if (u32(p) != 1) continue; // PT_LOAD
        hi = std::max(hi, (is64 ? u64(p + 16) : u32(p + 8)) + (is64 ? u64(p + 40) : u32(p + 20)));
        const Load l = is64 ? Load{u64(p + 8), u64(p + 16), u64(p + 32)} : Load{u32(p + 4), u32(p + 8), u32(p + 16)};
        lo = std::min(lo, l.vaddr);
        fileSize = std::max(fileSize, l.offset + l.filesz);
        loads.push_back(l);
    }
    if (loads.empty() || fileSize > (1ull << 31)) return fail(T("En-têtes de programme ELF invalides."));
    const uint64_t bias = type == 3 ? module.base - (lo & ~0xFFFull) : 0;
    std::vector<uint8_t> out(fileSize, 0);
    for (const Load& l : loads) {
        // Page par page : une page absente (jamais touchée, libérée) reste à zéro.
        for (uint64_t done = 0; done < l.filesz;) {
            const uint64_t a = bias + l.vaddr + done;
            const uint64_t n = std::min(l.filesz - done, 0x1000 - (a & 0xFFF));
            proc.read(a, out.data() + l.offset + done, n);
            done += n;
        }
    }
    // Section .dynamic : le chargeur y a remplacé les adresses relatives par des adresses absolues (et rempli
    // DT_DEBUG) ; elles redeviennent relatives, sinon le fichier serait décalé deux fois une fois rechargé.
    if (bias && dynOffset + dynSize <= out.size()) {
        const uint64_t entry = is64 ? 16 : 8, word = entry / 2;
        for (uint64_t at = dynOffset; at + entry <= dynOffset + dynSize; at += entry) {
            uint64_t tag = 0, value = 0;
            std::memcpy(&tag, out.data() + at, word);
            std::memcpy(&value, out.data() + at + word, word);
            if (!tag) break;
            if (tag == 21) value = 0; // DT_DEBUG
            else if (value >= bias + (lo & ~0xFFFull) && value < bias + hi) value -= bias;
            else continue;
            std::memcpy(out.data() + at + word, &value, word);
        }
    }
    // Cases de la GOT des fonctions importées (liaison paresseuse) : le chargeur ajoute la base à leur contenu,
    // qui doit donc rester l'adresse relative de l'entrée de PLT. Une case non résolue y pointe encore (base
    // comprise) ; une case déjà résolue est recalculée d'après ses voisines (entrées de PLT régulières).
    if (bias && dynOffset + dynSize <= out.size()) {
        const uint64_t word = is64 ? 8 : 4;
        uint64_t jmprel = 0, pltrelsz = 0, pltrel = 0, pltgot = 0;
        for (uint64_t at = dynOffset; at + 2 * word <= dynOffset + dynSize; at += 2 * word) {
            uint64_t tag = 0, value = 0;
            std::memcpy(&tag, out.data() + at, word);
            std::memcpy(&value, out.data() + at + word, word);
            if (!tag) break;
            if (tag == 23) jmprel = value;
            if (tag == 2) pltrelsz = value;
            if (tag == 20) pltrel = value;
            if (tag == 3) pltgot = value;
        }
        auto fileOffset = [&loads](uint64_t vaddr, uint64_t size) -> std::optional<uint64_t> {
            for (const Load& l : loads)
                if (vaddr >= l.vaddr && vaddr + size <= l.vaddr + l.filesz) return l.offset + (vaddr - l.vaddr);
            return std::nullopt;
        };
        // GOT[1] et GOT[2] (module et résolveur, écrits par le chargeur) : à zéro comme dans le fichier d'origine ;
        // une valeur non nulle ferait croire au chargeur que le fichier est déjà lié (prelink).
        if (const auto got = pltgot ? fileOffset(pltgot, 3 * word) : std::nullopt) std::memset(out.data() + *got + word, 0, 2 * word);
        const uint64_t relSize = (pltrel == 7 ? 3 : 2) * word;
        const auto table = jmprel && pltrelsz ? fileOffset(jmprel, pltrelsz) : std::nullopt;
        if (table && (pltrel == 7 || pltrel == 17)) {
            std::vector<std::pair<uint64_t, uint64_t>> slots; // (décalage de la case dans le fichier, valeur relative ou 0)
            for (uint64_t i = 0; i < pltrelsz / relSize; ++i) {
                uint64_t target = 0, value = 0;
                std::memcpy(&target, out.data() + *table + i * relSize, word);
                const auto slot = fileOffset(target, word);
                if (!slot) {
                    slots.emplace_back(0, 0);
                    continue;
                }
                std::memcpy(&value, out.data() + *slot, word);
                const bool local = value >= bias + (lo & ~0xFFFull) && value < bias + hi;
                slots.emplace_back(*slot, local ? value - bias : 0);
            }
            // Pas entre deux entrées de PLT, d'après deux cases non résolues.
            int64_t step = 0;
            for (size_t i = 0, prev = SIZE_MAX; i < slots.size() && !step; ++i) {
                if (!slots[i].second) continue;
                if (prev != SIZE_MAX) step = (static_cast<int64_t>(slots[i].second) - static_cast<int64_t>(slots[prev].second)) / static_cast<int64_t>(i - prev);
                prev = i;
            }
            for (size_t i = 0; i < slots.size(); ++i) {
                if (!slots[i].first) continue;
                uint64_t value = slots[i].second;
                if (!value && step > 0)
                    for (size_t j = 0; j < slots.size() && !value; ++j)
                        if (slots[j].second) value = slots[j].second + static_cast<uint64_t>(step * (static_cast<int64_t>(i) - static_cast<int64_t>(j)));
                if (value) std::memcpy(out.data() + slots[i].first, &value, word);
            }
        }
    }
    // Table des sections : hors des segments chargés, donc absente. e_shoff, e_shnum, e_shstrndx à zéro.
    if (out.size() >= (is64 ? 64u : 52u)) {
        std::memset(out.data() + (is64 ? 40 : 32), 0, is64 ? 8 : 4);
        std::memset(out.data() + (is64 ? 60 : 48), 0, 4);
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f || !f.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size())))
        return fail(T("Impossible d'écrire le fichier."));
    return out.size();
}

} // namespace cm
