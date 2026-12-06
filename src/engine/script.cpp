#include "i18n.hpp"
#include "script.hpp"

#include "assembler.hpp"
#include "process.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>

namespace cm {

std::vector<uint64_t> aobScan(const Process& proc, const std::string& patternText, uint64_t start, uint64_t end,
                              size_t limit, bool executableOnly)
{
    std::vector<uint64_t> out;
    auto pat = parsePattern(patternText);
    if (!pat || !proc.isOpen()) return out;
    const size_t n = pat->size();
    long fi = -1;
    for (size_t i = 0; i < n; ++i)
        if (pat->mask[i] == 0xFF) {
            fi = static_cast<long>(i);
            break;
        }
    auto matchAt = [&](const uint8_t* p) {
        for (size_t i = 0; i < n; ++i)
            if ((p[i] & pat->mask[i]) != (pat->bytes[i] & pat->mask[i])) return false;
        return true;
    };
    constexpr uint64_t kPiece = 4ull << 20;
    std::vector<uint8_t> buf;
    for (auto& r : proc.regions()) {
        if (!r.readable) continue;
        if (executableOnly && !r.executable) continue;
        if (r.file.rfind("/dev/", 0) == 0) continue;
        uint64_t b = std::max(r.base, start), e = std::min(r.end(), end);
        for (uint64_t a = b; a < e; a += kPiece) {
            size_t len = static_cast<size_t>(std::min<uint64_t>(kPiece, e - a));
            buf.resize(len + n - 1);
            size_t got = proc.read(a, buf.data(), buf.size());
            if (got < n) continue;
            size_t last = std::min(len, got - n + 1);
            const uint8_t* d = buf.data();
            if (fi >= 0) {
                size_t off = 0;
                while (off < last) {
                    auto* hit = static_cast<const uint8_t*>(std::memchr(d + off + fi, pat->bytes[fi], last - off));
                    if (!hit) break;
                    size_t cand = static_cast<size_t>(hit - d) - fi;
                    if (cand >= last) break;
                    if (matchAt(d + cand)) {
                        out.push_back(a + cand);
                        if (out.size() >= limit) return out;
                    }
                    off = cand + 1;
                }
            } else {
                for (size_t off = 0; off < last; ++off)
                    if (matchAt(d + off)) {
                        out.push_back(a + off);
                        if (out.size() >= limit) return out;
                    }
            }
        }
    }
    return out;
}

namespace {

std::string stripComments(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    bool inBrace = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (inBrace) {
            if (c == '}') inBrace = false;
            else if (c == '\n') out.push_back('\n');
            continue;
        }
        if (c == '{') {
            inBrace = true;
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            out.push_back('\n');
            continue;
        }
        out.push_back(c);
    }
    return out;
}

std::vector<std::string> splitArgs(const std::string& s)
{
    std::vector<std::string> out;
    int depth = 0;
    std::string cur;
    for (char c : s) {
        if (c == '[' || c == '(') ++depth;
        if (c == ']' || c == ')') --depth;
        if (c == ',' && depth == 0) {
            out.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!trim(cur).empty() || !out.empty()) out.push_back(trim(cur));
    return out;
}

struct Write {
    uint64_t address;
    std::vector<uint8_t> bytes;
};

struct Plan {
    std::vector<Write> writes;
    std::vector<std::string> registerSyms, unregisterSyms;
    SymbolMap symbols;
    std::vector<ScriptAllocation> allocations; // réservées par cette exécution (activation)
    std::vector<std::string> deallocs;         // à libérer (désactivation)
};

// Exécute les lignes d'une section. Deux passes : la première mesure le code et place les
// étiquettes (les étiquettes encore inconnues valent l'adresse courante, et l'assembleur choisit des
// formes de taille fixe pour les symboles), la seconde produit les octets définitifs.
// dryRun : rien n'est réservé dans le processus (vérification).
bool buildPlan(Process& proc, const std::string& script, bool enable, const ScriptState& state, Plan& plan,
               std::string* error, bool dryRun)
{
    std::istringstream in(stripComments(script));
    std::string raw;
    int lineNo = 0;
    std::vector<std::pair<int, std::string>> enableLines, disableLines, *target = &enableLines;
    while (std::getline(in, raw)) {
        ++lineNo;
        std::string line = trim(raw);
        if (line.empty()) continue;
        if (iequals(line, "[ENABLE]")) {
            target = &enableLines;
            continue;
        }
        if (iequals(line, "[DISABLE]")) {
            target = &disableLines;
            continue;
        }
        target->emplace_back(lineNo, line);
    }
    const auto& lines = enable ? enableLines : disableLines;
    SymbolMap labels;                       // étiquettes définies
    SymbolMap aobFound;                     // résultats des recherches AOB (une seule fois)
    std::vector<std::string> declaredLabels; // label(nom)

    auto err = [&](int ln, const std::string& msg) {
        if (error) *error = T("Ligne ") + std::to_string(ln) + " : " + msg;
        return false;
    };

    for (int pass = 0; pass < 2; ++pass) {
        plan.writes.clear();
        plan.registerSyms.clear();
        plan.unregisterSyms.clear();
        plan.deallocs.clear();
        plan.symbols = state.symbols;
        for (auto& a : plan.allocations) plan.symbols[a.name] = a.address;
        for (auto& [k, v] : labels) plan.symbols[k] = v;
        declaredLabels.clear();
        uint64_t cur = 0;
        bool haveCur = false;

        auto eval = [&](int ln, const std::string& e, uint64_t& out) {
            std::string ee;
            auto v = evaluateAddress(&proc, e, &ee, &plan.symbols);
            if (!v) return err(ln, ee);
            out = *v;
            return true;
        };
        auto emit = [&](int ln, std::vector<uint8_t> bytes) {
            if (!haveCur) return err(ln, T("aucune adresse courante (écrivez « adresse: » avant)"));
            plan.writes.push_back({cur, bytes});
            cur += bytes.size();
            return true;
        };
        // Première passe : une étiquette pas encore rencontrée vaut l'adresse courante.
        auto placeholders = [&] {
            if (pass == 0)
                for (auto& l : declaredLabels)
                    if (!labels.count(l)) plan.symbols[l] = haveCur ? cur : 0;
        };

        for (auto& [ln, line] : lines) {
            if (line.back() == ':') {
                std::string name = trim(line.substr(0, line.size() - 1));
                std::string low = toLower(name);
                if (std::find(declaredLabels.begin(), declaredLabels.end(), low) != declaredLabels.end()) {
                    if (!haveCur) return err(ln, T("aucune adresse courante (écrivez « adresse: » avant)"));
                    if (pass == 0 && labels.count(low)) return err(ln, T("étiquette définie deux fois : ") + name);
                    if (pass == 1 && labels[low] != cur) return err(ln, T("taille de code instable entre les deux passes"));
                    labels[low] = cur;
                    plan.symbols[low] = cur;
                    continue;
                }
                placeholders();
                uint64_t a;
                if (!eval(ln, name, a)) return false;
                cur = a;
                haveCur = true;
                continue;
            }
            size_t paren = line.find('(');
            size_t space = line.find_first_of(" \t");
            size_t cut = std::min(paren, space);
            std::string cmd = toLower(trim(line.substr(0, cut)));
            std::string rest = cut == std::string::npos ? "" : trim(line.substr(cut));
            std::vector<std::string> args;
            if (!rest.empty() && rest.front() == '(') {
                auto close = rest.rfind(')');
                if (close == std::string::npos) return err(ln, T("')' manquante"));
                args = splitArgs(rest.substr(1, close - 1));
            }
            placeholders();

            if (cmd == "define") {
                if (args.size() != 2) return err(ln, "define(nom, valeur)");
                uint64_t v;
                if (!eval(ln, args[1], v)) return false;
                plan.symbols[toLower(args[0])] = v;
            } else if (cmd == "aobscan" || cmd == "aobscanmodule" || cmd == "aobscanregion") {
                uint64_t s = 0, e = ~0ull;
                std::string pattern;
                if (cmd == "aobscan") {
                    if (args.size() != 2) return err(ln, "aobscan(nom, motif)");
                    pattern = args[1];
                } else if (cmd == "aobscanmodule") {
                    if (args.size() != 3) return err(ln, "aobscanmodule(nom, module, motif)");
                    auto m = proc.findModule(args[1]);
                    if (!m) return err(ln, T("module introuvable : ") + args[1]);
                    s = m->base;
                    e = m->end();
                    pattern = args[2];
                } else {
                    if (args.size() != 4) return err(ln, "aobscanregion(nom, début, fin, motif)");
                    if (!eval(ln, args[1], s) || !eval(ln, args[2], e)) return false;
                    pattern = args[3];
                }
                if (!parsePattern(pattern)) return err(ln, T("motif invalide : ") + pattern);
                const std::string key = toLower(args[0]);
                if (!aobFound.count(key)) {
                    auto hits = aobScan(proc, pattern, s, e, 1);
                    if (hits.empty())
                        return err(ln, T("motif introuvable : ") + pattern + T(" (jeu mis à jour ou script déjà actif ?)"));
                    aobFound[key] = hits[0];
                }
                plan.symbols[key] = aobFound[key];
            } else if (cmd == "registersymbol") {
                for (auto& a : args) plan.registerSyms.push_back(a);
            } else if (cmd == "unregistersymbol") {
                for (auto& a : args) plan.unregisterSyms.push_back(a);
            } else if (cmd == "label") {
                if (args.empty()) return err(ln, "label(nom)");
                for (auto& a : args) {
                    std::string low = toLower(a);
                    declaredLabels.push_back(low);
                    if (pass == 0 && !labels.count(low)) plan.symbols[low] = haveCur ? cur : 0;
                }
            } else if (cmd == "fullaccess") {
                // sans effet
            } else if (cmd == "alloc" || cmd == "globalalloc") {
                if (args.size() < 2 || args.size() > 3) return err(ln, T("alloc(nom, taille[, près_de])"));
                if (!enable) return err(ln, T("alloc() n'a de sens que dans [ENABLE]"));
                const std::string name = toLower(args[0]);
                std::string sizeText = args[1];
                if (!sizeText.empty() && sizeText[0] == '$') sizeText.erase(0, 1);
                uint64_t size = 0, nearAddr = 0;
                if (!eval(ln, sizeText, size)) return false;
                if (size == 0 || size > (64ull << 20)) return err(ln, T("taille d'allocation invalide"));
                if (args.size() == 3 && !eval(ln, args[2], nearAddr)) return false;
                auto found = std::find_if(plan.allocations.begin(), plan.allocations.end(),
                                          [&](const ScriptAllocation& a) { return a.name == name; });
                if (found == plan.allocations.end()) {
                    if (pass == 1) return err(ln, T("alloc() inattendu"));
                    ScriptAllocation al{name, 0, size};
                    if (dryRun) {
                        // Vérification : une adresse plausible, sans rien réserver.
                        // Décalée de 256 Mio : à portée des sauts rel32, sans recouvrir le code visé.
                        al.address = (nearAddr ? nearAddr : (proc.modules().empty() ? 0ull : proc.modules().front().base)) +
                                     0x10000000ull;
                    } else {
                        auto a = proc.allocate(static_cast<size_t>(size), nearAddr);
                        if (!a) return err(ln, proc.lastError());
                        al.address = *a;
                    }
                    plan.allocations.push_back(al);
                    found = plan.allocations.end() - 1;
                }
                plan.symbols[name] = found->address;
            } else if (cmd == "dealloc") {
                for (auto& a : args) plan.deallocs.push_back(toLower(a));
            } else if (cmd == "db") {
                auto p = parsePattern(rest);
                if (!p) return err(ln, T("octets invalides : ") + rest);
                for (auto m : p->mask)
                    if (m != 0xFF) return err(ln, T("pas de joker dans db"));
                if (!emit(ln, p->bytes)) return false;
            } else if (cmd == "dw" || cmd == "dd" || cmd == "dq") {
                size_t size = cmd == "dw" ? 2 : cmd == "dd" ? 4 : 8;
                std::vector<uint8_t> bytes;
                for (auto& a : splitArgs(rest)) {
                    std::vector<uint8_t> v(size);
                    std::string t = a;
                    if (toLower(t).rfind("(float)", 0) == 0) {
                        auto d = parseDouble(t.substr(7));
                        if (!d || size != 4) return err(ln, "(float) attend dd et un nombre");
                        float f = static_cast<float>(*d);
                        std::memcpy(v.data(), &f, 4);
                    } else if (toLower(t).rfind("(double)", 0) == 0) {
                        auto d = parseDouble(t.substr(8));
                        if (!d || size != 8) return err(ln, "(double) attend dq et un nombre");
                        std::memcpy(v.data(), &*d, 8);
                    } else {
                        uint64_t x;
                        if (!eval(ln, t, x)) return false;
                        std::memcpy(v.data(), &x, size);
                    }
                    bytes.insert(bytes.end(), v.begin(), v.end());
                }
                if (!emit(ln, bytes)) return false;
            } else if (cmd == "nop" && (rest.empty() || parseInt(rest, true))) {
                size_t count = 1;
                if (!rest.empty()) {
                    auto c = parseInt(rest, true);
                    if (!c || *c <= 0 || *c > 4096) return err(ln, T("nombre de NOP invalide"));
                    count = static_cast<size_t>(*c);
                }
                if (!emit(ln, std::vector<uint8_t>(count, 0x90))) return false;
            } else if (cmd == "readmem") {
                if (args.size() != 2) return err(ln, "readmem(adresse, taille)");
                uint64_t a, n;
                if (!eval(ln, args[0], a) || !eval(ln, args[1], n)) return false;
                std::vector<uint8_t> b(static_cast<size_t>(n));
                if (!proc.readExact(a, b.data(), b.size())) return err(ln, T("lecture impossible en ") + hexAddress(a));
                if (!emit(ln, b)) return false;
            } else {
                // Instruction assembleur.
                if (!haveCur) return err(ln, T("aucune adresse courante (écrivez « adresse: » avant)"));
                std::string ae;
                AsmResolver resolve = [&](std::string_view text) -> std::optional<uint64_t> {
                    return evaluateAddress(&proc, text, nullptr, &plan.symbols);
                };
                auto bytes = assemble(line, cur, proc.codeIs64(cur), &ae, resolve);
                if (!bytes) return err(ln, ae);
                if (!emit(ln, *bytes)) return false;
            }
        }
        for (auto& l : declaredLabels)
            if (!labels.count(l)) return err(lines.empty() ? 0 : lines.back().first, T("étiquette jamais définie : ") + l);
    }
    return true;
}

} // namespace

bool PatchScript::check(Process& proc, const std::string& script, std::string* error)
{
    ScriptState st;
    Plan plan;
    return buildPlan(proc, script, true, st, plan, error, true);
}

std::vector<std::pair<uint64_t, size_t>> PatchScript::patchedRanges(Process& proc, const std::string& script,
                                                                    std::string* error)
{
    ScriptState st;
    Plan plan;
    std::vector<std::pair<uint64_t, size_t>> out;
    if (!buildPlan(proc, script, true, st, plan, error, true)) return out;
    for (auto& w : plan.writes) {
        const bool injected = std::any_of(plan.allocations.begin(), plan.allocations.end(), [&](const ScriptAllocation& a) {
            return w.address >= a.address && w.address < a.address + a.size;
        });
        if (injected || w.bytes.empty()) continue;
        // Écritures contiguës fusionnées (une ligne par instruction dans le script).
        if (!out.empty() && out.back().first + out.back().second == w.address) out.back().second += w.bytes.size();
        else out.emplace_back(w.address, w.bytes.size());
    }
    return out;
}

bool PatchScript::run(Process& proc, const std::string& script, bool enable, ScriptState& state, std::string* error)
{
    if (!proc.isOpen()) {
        if (error) *error = T("Aucun processus ouvert.");
        return false;
    }
    Plan plan;
    auto releaseNew = [&] {
        for (auto& a : plan.allocations) proc.release(a.address, static_cast<size_t>(a.size));
    };
    if (!buildPlan(proc, script, enable, state, plan, error, false)) {
        releaseNew();
        return false;
    }
    auto inAllocation = [&](uint64_t a) {
        for (auto& al : plan.allocations)
            if (a >= al.address && a < al.address + al.size) return true;
        return false;
    };

    if (enable) {
        // Le code injecté est écrit avant les sauts qui y mènent.
        std::stable_partition(plan.writes.begin(), plan.writes.end(),
                              [&](const Write& w) { return inAllocation(w.address); });
        std::vector<std::pair<uint64_t, std::vector<uint8_t>>> backup;
        for (auto& w : plan.writes) {
            std::vector<uint8_t> orig(w.bytes.size());
            if (!proc.readExact(w.address, orig.data(), orig.size())) {
                if (error) *error = T("Adresse illisible : ") + hexAddress(w.address);
                releaseNew();
                return false;
            }
            backup.emplace_back(w.address, std::move(orig));
        }
        for (size_t i = 0; i < plan.writes.size(); ++i) {
            if (!proc.write(plan.writes[i].address, plan.writes[i].bytes)) {
                // Annule les écritures déjà faites.
                for (size_t k = i; k-- > 0;) proc.write(backup[k].first, backup[k].second);
                if (error) *error = T("Écriture impossible en ") + hexAddress(plan.writes[i].address);
                releaseNew();
                return false;
            }
        }
        // Les octets d'origine du code injecté n'ont pas à être restaurés : la zone est libérée.
        backup.erase(std::remove_if(backup.begin(), backup.end(), [&](const auto& b) { return inAllocation(b.first); }),
                     backup.end());
        state.backup = std::move(backup);
        state.allocations = plan.allocations;
        state.enabled = true;
    } else {
        // Les sauts vers le code injecté sont retirés avant de libérer sa mémoire.
        const bool autoRestore = plan.writes.empty();
        if (autoRestore) {
            for (auto it = state.backup.rbegin(); it != state.backup.rend(); ++it) proc.write(it->first, it->second);
        } else {
            for (auto& w : plan.writes)
                if (!proc.write(w.address, w.bytes)) {
                    if (error) *error = T("Écriture impossible en ") + hexAddress(w.address);
                    return false;
                }
        }
        for (auto it = state.allocations.begin(); it != state.allocations.end();) {
            const bool asked = std::find(plan.deallocs.begin(), plan.deallocs.end(), it->name) != plan.deallocs.end();
            if (asked || autoRestore) {
                proc.release(it->address, static_cast<size_t>(it->size));
                it = state.allocations.erase(it);
            } else ++it;
        }
        state.backup.clear();
        state.enabled = false;
    }
    for (auto& s : plan.registerSyms) {
        auto it = plan.symbols.find(toLower(s));
        if (it != plan.symbols.end()) proc.registerSymbol(s, it->second);
    }
    for (auto& s : plan.unregisterSyms) proc.unregisterSymbol(s);
    state.symbols = enable ? plan.symbols : SymbolMap{};
    return true;
}

std::string PatchScript::templateScript(const std::string& address)
{
    return "[ENABLE]\n"
           "// Exemple : remplacer une instruction par des NOP\n"
           "// aobscanmodule(INJECT, game.exe, 29 83 ?? ?? 00 00)\n"
           "// INJECT:\n"
           "//   nop 6\n" +
           address +
           ":\n"
           "  db 90 90\n"
           "\n"
           "[DISABLE]\n"
           "// Laisser vide : les octets d'origine sont restaurés automatiquement.\n";
}

} // namespace cm
