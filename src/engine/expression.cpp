#include "i18n.hpp"
#include "expression.hpp"

#include <memory>
#include <mutex>

#include "process.hpp"
#include "types.hpp"

#include <cctype>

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

class Parser {
public:
    Parser(const Process* p, std::string_view s, const SymbolMap* extra) : proc(p), src(s), extra(extra) {}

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
    size_t pos = 0;

    void fail(const std::string& e)
    {
        if (error.empty()) error = e;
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
            else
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
            auto isName = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' || ch == '.'; };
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

} // namespace cm
