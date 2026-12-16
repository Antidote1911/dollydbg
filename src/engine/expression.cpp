#include "i18n.hpp"
#include "expression.hpp"

#include <memory>
#include <mutex>

#include "process.hpp"
#include "types.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <vector>

namespace cm {

namespace {

std::mutex g_resolverMtx;
std::shared_ptr<NameResolver> g_resolver;

std::shared_ptr<NameResolver> resolver()
{
    std::lock_guard lock(g_resolverMtx);
    return g_resolver;
}

} // namespace

void setNameResolver(NameResolver r)
{
    std::lock_guard lock(g_resolverMtx);
    g_resolver = r ? std::make_shared<NameResolver>(std::move(r)) : nullptr;
}

namespace {

// Adresse contenue dans un nom automatique de Ghidra (en minuscules) : dat_140255dc4, thunk_fun_00401000,
// s_hello_140012340… Ghidra écrit au moins 8 chiffres. « sub_ » reste le préfixe des fonctions de DollyDbg.
std::optional<uint64_t> ghidraAddress(const std::string& low)
{
    static constexpr std::string_view prefixes[] = {"dat_", "_dat_", "fun_", "thunk_fun_", "lab_", "ptr_", "unk_", "s_", "u_"};
    if (std::none_of(std::begin(prefixes), std::end(prefixes), [&](std::string_view p) { return low.starts_with(p); })) return std::nullopt;
    const std::string digits = low.substr(low.rfind('_') + 1);
    if (digits.size() < 8 || digits.size() > 16 || digits.find_first_not_of("0123456789abcdef") != std::string::npos) return std::nullopt;
    const auto v = parseInt(digits, true);
    return v ? std::optional<uint64_t>(static_cast<uint64_t>(*v)) : std::nullopt;
}

struct LinkedImage {
    uint64_t base = 0, size = 0;
};

// Base et taille de l'image telles que Ghidra les choisit, lues dans le fichier : en mémoire, le chargeur
// Windows remplace ImageBase par l'adresse réelle.
std::optional<LinkedImage> readLinkedImage(const std::string& path)
{
    std::ifstream f(std::filesystem::path(std::u8string(path.begin(), path.end())), std::ios::binary);
    auto read = [&f](uint64_t at, size_t size) -> std::optional<std::vector<uint8_t>> {
        std::vector<uint8_t> b(size);
        f.clear();
        if (!f.seekg(static_cast<std::streamoff>(at)) || !f.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(size)))
            return std::nullopt;
        return b;
    };
    auto num = [](const std::vector<uint8_t>& b, size_t at, size_t size) {
        uint64_t v = 0;
        for (size_t i = 0; i < size; ++i) v |= static_cast<uint64_t>(b[at + i]) << (8 * i);
        return v;
    };
    const auto head = read(0, 64);
    if (!head) return std::nullopt;
    if ((*head)[0] == 'M' && (*head)[1] == 'Z') {
        const auto nt = read(num(*head, 0x3C, 4), 24 + 60);
        if (!nt || num(*nt, 0, 4) != 0x4550) return std::nullopt;
        const uint64_t magic = num(*nt, 24, 2);
        if (magic != 0x10B && magic != 0x20B) return std::nullopt;
        return LinkedImage{magic == 0x20B ? num(*nt, 24 + 24, 8) : num(*nt, 24 + 28, 4), num(*nt, 24 + 56, 4)};
    }
    if (num(*head, 0, 4) != 0x464C457F || (*head)[5] != 1) return std::nullopt;
    const bool wide = (*head)[4] == 2;
    const uint64_t phoff = wide ? num(*head, 32, 8) : num(*head, 28, 4);
    const size_t entry = num(*head, wide ? 54 : 42, 2), count = num(*head, wide ? 56 : 44, 2);
    if (entry < (wide ? 56u : 32u)) return std::nullopt;
    const auto ph = read(phoff, entry * count);
    if (!ph) return std::nullopt;
    uint64_t low = std::numeric_limits<uint64_t>::max(), high = 0;
    for (size_t p = 0; p < ph->size(); p += entry) {
        if (num(*ph, p, 4) != 1) continue; // PT_LOAD
        const uint64_t address = wide ? num(*ph, p + 16, 8) : num(*ph, p + 8, 4);
        low = std::min<uint64_t>(low, address & ~0xFFFull);
        high = std::max(high, address + (wide ? num(*ph, p + 40, 8) : num(*ph, p + 20, 4)));
    }
    if (high <= low) return std::nullopt;
    // Image liée à 0 (PIE, bibliothèque) : Ghidra la place à 0x100000, ou 0x10000 en 32 bits.
    return LinkedImage{low ? low : wide ? 0x100000ull : 0x10000ull, high - low};
}

// Une table de triche réévalue ses adresses en continu : le fichier n'est relu que s'il a changé.
std::optional<LinkedImage> linkedImage(const std::string& path)
{
    struct Entry {
        std::filesystem::file_time_type time;
        std::optional<LinkedImage> image;
    };
    static std::mutex mtx;
    static std::unordered_map<std::string, Entry> cache;
    if (path.empty()) return std::nullopt;
    std::error_code ec;
    const auto time = std::filesystem::last_write_time(std::filesystem::path(std::u8string(path.begin(), path.end())), ec);
    if (ec) return std::nullopt;
    std::lock_guard lock(mtx);
    auto it = cache.find(path);
    if (it == cache.end() || it->second.time != time) it = cache.insert_or_assign(path, Entry{time, readLinkedImage(path)}).first;
    return it->second.image;
}

class Parser {
public:
    Parser(const Process* p, std::string_view s, const SymbolMap* extra, std::optional<uint64_t> near = {})
        : proc(p), src(s), extra(extra), near(near)
    {
    }

    std::optional<uint64_t> parse()
    {
        auto v = expr();
        skip();
        if (v && pos != src.size()) {
            fail(T("caractère inattendu '") + std::string(1, src[pos]) + "'");
            return std::nullopt;
        }
        return v;
    }
    std::string error;

private:
    const Process* proc;
    std::string_view src;
    const SymbolMap* extra;
    std::optional<uint64_t> near; // position affichée : son module passe avant le module principal
    size_t pos = 0;

    void fail(const std::string& e)
    {
        if (error.empty()) error = e;
    }
    // Avance après le groupe <…>, (…) ou {…} qui commence en pos, imbriqués entre eux. Faux s'il n'est pas fermé.
    bool skipGroup()
    {
        std::string closers;
        do {
            const char ch = src[pos++];
            if (ch == '<') closers.push_back('>');
            else if (ch == '(') closers.push_back(')');
            else if (ch == '{') closers.push_back('}');
            else if (ch == closers.back()) closers.pop_back();
            // « -> » d'un type de fonction (fn() -> u32) : pas un chevron fermant.
            else if (ch == '-' && pos < src.size() && src[pos] == '>') ++pos;
        } while (!closers.empty() && pos < src.size());
        return closers.empty();
    }
    void skip()
    {
        while (pos < src.size() && std::isspace(static_cast<unsigned char>(src[pos]))) ++pos;
    }
    bool eat(char c)
    {
        skip();
        if (pos < src.size() && src[pos] == c) {
            ++pos;
            return true;
        }
        return false;
    }

    std::optional<uint64_t> expr()
    {
        auto v = term();
        if (!v) return v;
        uint64_t acc = *v;
        for (;;) {
            if (eat('+')) {
                auto r = term();
                if (!r) return r;
                acc += *r;
            } else if (eat('-')) {
                auto r = term();
                if (!r) return r;
                acc -= *r;
            } else {
                break;
            }
        }
        return acc;
    }

    std::optional<uint64_t> term()
    {
        auto v = factor();
        if (!v) return v;
        uint64_t acc = *v;
        while (eat('*')) {
            auto r = factor();
            if (!r) return r;
            acc *= *r;
        }
        return acc;
    }

    std::optional<uint64_t> rebase(uint64_t address) const
    {
        if (!proc) return std::nullopt;
        for (const auto& m : {near ? proc->moduleAt(*near) : std::nullopt, proc->mainModule()}) {
            if (!m) continue;
            const auto image = linkedImage(m->path);
            if (image && address >= image->base && address - image->base < image->size) return m->base + (address - image->base);
        }
        return std::nullopt;
    }

    std::optional<uint64_t> lookup(const std::string& name)
    {
        std::string low = toLower(name);
        if (extra) {
            auto it = extra->find(low);
            if (it != extra->end()) return it->second;
        }
        if (proc) {
            if (auto s = proc->symbol(low)) return s;
            if (auto m = proc->findModule(name)) return m->base;
        }
        if (auto r = resolver())
            if (auto v = (*r)(name)) return v;
        if (auto g = ghidraAddress(low))
            if (auto v = rebase(*g)) return v;
        // Fonction sans symbole nommée par l'analyse : sub_<adresse en hexadécimal> (« sub_55C4341E47D0+190 »).
        if (low.size() > 4 && low.rfind("sub_", 0) == 0 && low.find_first_not_of("0123456789abcdef", 4) == std::string::npos)
            if (auto v = parseInt(low.substr(4), true)) return static_cast<uint64_t>(*v);
        return std::nullopt;
    }

    std::optional<uint64_t> factor()
    {
        skip();
        if (pos >= src.size()) {
            fail(T("expression incomplète"));
            return std::nullopt;
        }
        char c = src[pos];
        if (c == '-') {
            ++pos;
            auto v = factor();
            if (!v) return v;
            return 0 - *v;
        }
        if (c == '[') {
            ++pos;
            auto v = expr();
            if (!v) return v;
            if (!eat(']')) {
                fail("']' manquant");
                return std::nullopt;
            }
            if (!proc || !proc->isOpen()) {
                fail(T("aucun processus ouvert pour déréférencer"));
                return std::nullopt;
            }
            auto p = proc->readPointer(*v);
            if (!p) fail(T("pointeur illisible en ") + hexAddress(*v));
            return p;
        }
        if (c == '(') {
            ++pos;
            auto v = expr();
            if (!eat(')')) {
                fail("')' manquant");
                return std::nullopt;
            }
            return v;
        }
        if (c == '"' || c == '\'') {
            ++pos;
            size_t start = pos;
            while (pos < src.size() && src[pos] != c) ++pos;
            std::string name(src.substr(start, pos - start));
            if (pos < src.size()) ++pos;
            auto v = lookup(name);
            if (!v) fail(T("module ou symbole inconnu : ") + name);
            return v;
        }
        size_t start = pos;
        while (pos < src.size()) {
            char ch = src[pos];
            if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' || ch == '.' || ch == '#' || ch == '$' ||
                ch == '@' || ch == '!')
                ++pos;
            else if (ch == ':' && pos + 2 < src.size() && src[pos + 1] == ':' && pos > start)
                pos += 2; // chemin de fonction : Game::update
            else if (pos > start && pos + 1 < src.size() && std::isalnum(static_cast<unsigned char>(src[pos + 1])) &&
                     (ch == '/' || (ch == ':' && src.substr(start, pos - start).ends_with(".rs"))))
                ++pos; // fonction située dans son fichier source (rustsources.hpp) : egui/context.rs:2023
            else if (ch == '<' || ch == '{' || (ch == '(' && pos > start && src[pos - 1] != ':')) {
                // Nom complet démanglé, tel que l'affiche le panneau Fonctions : <chenille_neon::game::Game>::update,
                // <T as Trait>::f, Vec<u8>::push, f::{closure#0}, ns::f(int, char const*). Le groupe entre chevrons,
                // accolades ou parenthèses (imbriqués, espaces compris) fait partie du nom ; '<' et '{' n'ont pas
                // d'autre sens dans une expression, '(' seulement collée à un nom.
                const size_t open = pos;
                if (!skipGroup()) {
                    pos = open;
                    if (open == start) fail(T("chevron, parenthèse ou accolade non fermé"));
                    break;
                }
            } else
                break;
        }
        if (start == pos) {
            fail(T("caractère inattendu '") + std::string(1, c) + "'");
            return std::nullopt;
        }
        std::string tok(src.substr(start, pos - start));
        // Nom de module avec des tirets (chenille-neon+1234) : le plus long « a-b-c » qui désigne un
        // module ou un symbole l'emporte sur la soustraction.
        if (tok[0] != '#' && pos < src.size() && src[pos] == '-') {
            size_t end = pos, best = 0;
            auto isName = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' || ch == '.' || ch == '/' || ch == ':'; };
            while (end + 1 < src.size() && src[end] == '-' && isName(src[end + 1])) {
                ++end;
                while (end < src.size() && isName(src[end])) ++end;
                if (lookup(std::string(src.substr(start, end - start)))) best = end;
            }
            if (best) {
                pos = best;
                tok = std::string(src.substr(start, pos - start));
            }
        }
        // Préfixes explicites
        if (tok[0] == '#') {
            auto v = parseInt(tok.substr(1), false);
            if (!v) fail(T("nombre décimal invalide : ") + tok);
            return v ? std::optional<uint64_t>(static_cast<uint64_t>(*v)) : std::nullopt;
        }
        if (tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
            auto v = parseInt(tok, true);
            if (!v) fail(T("nombre hexadécimal invalide : ") + tok);
            return v ? std::optional<uint64_t>(static_cast<uint64_t>(*v)) : std::nullopt;
        }
        // Symbole / module d'abord (un module peut s'appeler "abc"), puis hexadécimal.
        if (auto v = lookup(tok)) return v;
        if (auto v = parseInt(tok, true)) return static_cast<uint64_t>(*v);
        if (ghidraAddress(toLower(tok))) fail(T("adresse Ghidra hors du module courant et du programme : ") + tok);
        fail(T("symbole inconnu : ") + tok);
        return std::nullopt;
    }
};

} // namespace

std::optional<uint64_t> evaluateAddress(const Process* proc, std::string_view expr, std::string* error,
                                        const SymbolMap* extra)
{
    Parser p(proc, expr, extra);
    auto v = p.parse();
    if (!v && error) *error = p.error.empty() ? "expression invalide" : p.error;
    return v;
}

std::optional<uint64_t> evaluateAddressNear(const Process& proc, std::string_view expr, uint64_t near, std::string* error)
{
    while (!expr.empty() && std::isspace(static_cast<unsigned char>(expr.front()))) expr.remove_prefix(1);
    auto evaluate = [&](std::string_view text) {
        Parser p(&proc, text, nullptr, near);
        auto v = p.parse();
        if (!v && error) *error = p.error.empty() ? "expression invalide" : p.error;
        return v;
    };
    if (expr.empty() || expr.front() != '+') return evaluate(expr);
    auto mod = proc.moduleAt(near);
    if (!mod) mod = proc.mainModule();
    if (!mod) {
        if (error) *error = T("module courant introuvable : écrivez module+décalage");
        return std::nullopt;
    }
    return evaluate(hexAddress(mod->base) + std::string(expr));
}

} // namespace cm
