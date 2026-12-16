#include "functionfinder.h"

#include "decompilerclient.h"
#include "learnedfunctions.h"
#include "process.hpp"
#include "symbols.hpp"

#include <QJsonArray>
#include <QMap>
#include <QStringList>

#include <algorithm>
#include <cstring>
#include <map>
#include <string_view>
#include <vector>

using namespace cm;

namespace {
constexpr uint64_t kPage = 4096;

struct PeHeader {
    bool valid = false, graphical = false;
    bool mingw = false; // compilé par GCC ou Clang avec MinGW-w64 : la bibliothèque n'est pas celle de Visual C++
};

// Message que MinGW-w64 met dans chaque programme.
bool hasMingwText(const Process& p, uint64_t base, uint32_t size)
{
    static constexpr std::string_view text = "Mingw-w64 runtime failure";
    std::string previous;
    std::vector<char> page(kPage);
    for (uint64_t at = 0; at < size; at += kPage) {
        if (!p.readExact(base + at, page.data(), page.size())) {
            previous.clear();
            continue;
        }
        previous.append(page.data(), page.size());
        if (previous.find(text) != std::string::npos) return true;
        previous.erase(0, previous.size() - text.size());
    }
    return false;
}

PeHeader peHeader(const Process& p, uint64_t base)
{
    uint8_t mz[0x40] = {}, nt[0x60] = {};
    uint32_t at = 0, size = 0;
    if (!p.readExact(base, mz, sizeof mz) || mz[0] != 'M' || mz[1] != 'Z') return {};
    std::memcpy(&at, mz + 0x3C, 4);
    if (!p.readExact(base + at, nt, sizeof nt) || std::memcmp(nt, "PE\0\0", 4) != 0) return {};
    std::memcpy(&size, nt + 24 + 56, 4); // SizeOfImage
    // L'éditeur de liens de GNU se dit en version 2. Celui de LLVM se dit comme celui de Microsoft, sans en laisser la
    // signature (« Rich ») avant l'en-tête.
    bool mingw = nt[24 + 2] == 2;
    if (std::string before(at > sizeof mz && at < kPage ? at : 0, '\0'); !mingw && p.readExact(base, before.data(), before.size()) && before.find("Rich") == std::string::npos)
        mingw = hasMingwText(p, base, size);
    return {true, nt[24 + 68] == 2, mingw}; // Subsystem
}

// « Visual Studio 2010 Release », « Visual Studio 2012 Debug »… : les années, triées.
QStringList years(const QString& libraries)
{
    QStringList out;
    for (const QString& l : libraries.split(QLatin1Char('\n'), Qt::SkipEmptyParts))
        if (const QString year = l.section(QLatin1Char(' '), 2, 2); !out.contains(year)) out << year;
    out.sort();
    return out;
}

// Trop d'années possibles n'apprennent rien.
QString runtimeName(const QStringList& years)
{
    return years.isEmpty() || years.size() > 3 ? QStringLiteral("Visual C++") : QStringLiteral("Visual C++ ") + years.join(QStringLiteral(", "));
}

// Nom lisible d'un symbole de la bibliothèque. En 32 bits, un nom C y porte un « _ » de plus que dans le source.
std::string readable(const std::string& raw, bool is64)
{
    std::string name = demangle(raw);
    if (!is64 && name == raw && name.size() > 1 && name.front() == '_') name.erase(0, 1);
    return name;
}

// Fonctions du module que celle-ci appelle, dans l'ordre du code.
std::map<uint64_t, AnalyzedFunction*> callsOf(ModuleAnalysis& a, const AnalyzedFunction& caller)
{
    std::map<uint64_t, AnalyzedFunction*> calls;
    for (const CodeRef& r : a.refs) {
        if ((r.kind != RefKind::Call && r.kind != RefKind::Jump) || !caller.contains(r.from) || caller.contains(r.to)) continue;
        const auto to = std::lower_bound(a.functions.begin(), a.functions.end(), r.to, [](const AnalyzedFunction& f, uint64_t at) { return f.start < at; });
        if (to != a.functions.end() && to->start == r.to) calls[r.from] = &*to;
    }
    return calls;
}

// Code de démarrage : il appelle aussi le code du programme.
bool startsProgram(const AnalyzedFunction& f)
{
    return f.name.starts_with("__scrt_common_main") || f.name.ends_with("tmainCRTStartup") || f.name.find("DllMainCRTStartup") != std::string::npos ||
           f.name.find("dllmain_dispatch") != std::string::npos;
}

// Fonction principale : la première sans nom que le code de démarrage de Visual C++ appelle après avoir initialisé le
// programme et préparé ses arguments. Ce code est reconnu, ou c'est ce que lance le point d'entrée (bibliothèque
// partagée, version plus récente que les empreintes) ; il reçoit alors son nom.
AnalyzedFunction* mainFunction(ModuleAnalysis& a, const PeHeader& pe)
{
    auto prepares = [](const std::string& name) {
        static constexpr std::string_view steps[] = {"_cinit", "_initterm", "__p___argc", "__p___argv", "__p___wargv", "_get_initial_", "_get_narrow_winmain", "_get_wide_winmain",
                                                     "_wincmdln", "_wwincmdln", "__scrt_get_show_window_mode"};
        return std::any_of(std::begin(steps), std::end(steps), [&](std::string_view s) { return name.starts_with(s); });
    };
    std::map<uint64_t, AnalyzedFunction*> calls;
    const auto startup = std::find_if(a.functions.begin(), a.functions.end(), [](const AnalyzedFunction& f) {
        return !f.library.empty() && (f.name.starts_with("__scrt_common_main") || f.name.ends_with("tmainCRTStartup"));
    });
    if (startup != a.functions.end()) {
        calls = callsOf(a, *startup);
    } else {
        const auto entry = std::find_if(a.functions.begin(), a.functions.end(), [](const AnalyzedFunction& f) { return f.name == "EntryPoint"; });
        if (entry == a.functions.end()) return nullptr;
        for (const auto& [from, to] : callsOf(a, *entry)) {
            if (to->named()) continue;
            auto next = callsOf(a, *to);
            if (std::none_of(next.begin(), next.end(), [](const auto& c) { return c.second->name.starts_with("_initterm"); })) continue;
            to->name = to->shortName = "__scrt_common_main_seh";
            to->library = runtimeName({}).toStdString();
            to->deduced = true;
            calls = std::move(next);
            break;
        }
    }
    AnalyzedFunction* found = nullptr;
    bool ready = false, wide = false;
    for (const auto& [from, to] : calls) {
        wide |= to->name.find("wide") != std::string::npos || to->name.find("wargv") != std::string::npos || to->name.find("wsetargv") != std::string::npos ||
                to->name.find("wwincmdln") != std::string::npos;
        if (prepares(to->name)) {
            ready = true;
            found = nullptr;
        } else if (ready && !found && !to->named()) {
            found = to;
        }
    }
    if (!found) return nullptr;
    found->name = found->shortName = std::string(wide ? "w" : "") + (pe.graphical ? "WinMain" : "main");
    found->deduced = true;
    return found;
}

// Même recherche pour MinGW-w64. Son code de démarrage appelle __main (les constructeurs), que GCC fait aussi appeler
// par la fonction principale : c'est donc celle, parmi les fonctions sans nom qu'il appelle, qui en appelle une autre.
AnalyzedFunction* mingwMainFunction(ModuleAnalysis& a)
{
    const auto entry = std::find_if(a.functions.begin(), a.functions.end(), [](const AnalyzedFunction& f) { return f.name == "EntryPoint"; });
    if (entry == a.functions.end()) return nullptr;
    for (const auto& [from, startup] : callsOf(a, *entry)) {
        if (startup->named()) continue;
        std::vector<AnalyzedFunction*> unknown;
        bool starts = false;
        for (const auto& [at, to] : callsOf(a, *startup)) {
            starts |= to->name.find("initterm") != std::string::npos || to->name.find("set_app_type") != std::string::npos;
            if (!to->named() && std::find(unknown.begin(), unknown.end(), to) == unknown.end()) unknown.push_back(to);
        }
        if (!starts) continue;
        AnalyzedFunction* found = nullptr;
        for (AnalyzedFunction* f : unknown) {
            const auto calls = callsOf(a, *f);
            if (std::none_of(calls.begin(), calls.end(), [&](const auto& c) { return c.second != f && std::find(unknown.begin(), unknown.end(), c.second) != unknown.end(); })) continue;
            if (found) return nullptr; // pas sûr
            found = f;
        }
        if (!found) return nullptr;
        startup->name = startup->shortName = "__tmainCRTStartup";
        startup->library = "MinGW-w64";
        startup->deduced = true;
        // WinMain est appelée par le main que MinGW-w64 fournit.
        found->name = found->shortName = "main";
        found->deduced = true;
        return found;
    }
    return nullptr;
}

// Fonctions de la bibliothèque que les empreintes n'ont pas reconnues : sans nom, et dont seule la bibliothèque se
// sert (elle n'appelle pas le code du programme, main excepté). Une fonction sans référence connue en fait partie
// entre deux autres, ou si elle appelle le démarrage interne de la bibliothèque (__scrt_…).
int attachToLibrary(ModuleAnalysis& a, const std::string& runtime, uint64_t main)
{
    auto& functions = a.functions;
    const size_t count = functions.size();
    auto holder = [&](uint64_t at) { // fonction qui contient l'adresse, sinon 'count'
        const auto next = std::upper_bound(functions.begin(), functions.end(), at, [](uint64_t x, const AnalyzedFunction& f) { return x < f.start; });
        return next != functions.begin() && std::prev(next)->contains(at) ? static_cast<size_t>(std::prev(next) - functions.begin()) : count;
    };
    std::vector<std::vector<size_t>> users(count);
    std::vector<char> reached(count); // référence venue d'ailleurs que d'une fonction
    for (const CodeRef& r : a.refs) {
        const size_t to = holder(r.to), from = holder(r.from);
        if (to == count || functions[to].start != r.to || from == to) continue;
        if (from == count) reached[to] = 1;
        else users[to].push_back(from);
    }
    // Le point d'entrée n'appelle que le démarrage de la bibliothèque ; il garde son nom.
    // Sans fonction principale connue, ce que le démarrage appelle peut être le programme.
    auto library = [&](size_t i) { return (!functions[i].library.empty() && (main || !startsProgram(functions[i]))) || (main && functions[i].name == "EntryPoint"); };
    int added = 0;
    for (size_t i = 0; i < count; ++i)
        if (functions[i].name.starts_with("__scrt_"))
            for (const size_t user : users[i])
                if (!functions[user].named() && functions[user].library.empty()) {
                    functions[user].library = runtime;
                    ++added;
                }
    for (AnalyzedFunction& f : functions) // nommées par leur début (functionstarts.hpp) : __alloca_probe, __SEH_epilog4
        if (f.deduced && f.library.empty() && f.start != main && f.name != "EntryPoint") {
            f.library = runtime;
            ++added;
        }
    for (bool again = true; again;) {
        again = false;
        for (size_t i = 0; i < count; ++i) {
            AnalyzedFunction& f = functions[i];
            if (f.named() || library(i) || reached[i] || !std::all_of(users[i].begin(), users[i].end(), library)) continue;
            if (users[i].empty() && !(i && i + 1 < count && library(i - 1) && library(i + 1))) continue;
            f.library = runtime;
            ++added;
            again = true;
        }
    }
    return added;
}
void nameMingwRuntime(ModuleAnalysis& analysis, LibraryFunctions& out)
{
    const AnalyzedFunction* f = mingwMainFunction(analysis);
    if (!f) return;
    out.mainStart = f->start;
    out.runtime = QStringLiteral("MinGW-w64");
    out.count = 1 + attachToLibrary(analysis, out.runtime.toStdString(), out.mainStart);
}

// Fonctions de Visual C++ reconnues par le moteur.
void nameRuntime(ModuleAnalysis& analysis, const PeHeader& pe, bool is64, const QJsonArray& names, LibraryFunctions& out)
{
    QMap<QString, int> votes; // année → fonctions
    std::vector<std::pair<AnalyzedFunction*, QStringList>> recognized;
    for (const QJsonValue& v : names) {
        const QJsonArray n = v.toArray();
        const auto start = static_cast<uint64_t>(n.at(0).toInteger());
        const auto f = std::lower_bound(analysis.functions.begin(), analysis.functions.end(), start, [](const AnalyzedFunction& x, uint64_t at) { return x.start < at; });
        if (f == analysis.functions.end() || f->start != start || f->named()) continue;
        for (const QString& raw : n.at(1).toString().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) { // plusieurs : code identique
            const std::string name = readable(raw.toStdString(), is64), brief = shortSymbolName(name);
            f->name += (f->name.empty() ? "" : " / ") + name;
            f->shortName += (f->shortName.empty() ? "" : "/") + brief;
        }
        const QStringList found = years(n.at(2).toString());
        f->library = runtimeName(found).toStdString();
        f->deduced = true;
        recognized.emplace_back(&*f, found);
    }
    // Quelques noms isolés dans un gros module : la bibliothèque n'y est pas, sinon elle serait reconnue en nombre. Un nom
    // n'y est sûr que si la fonction n'appelle rien d'inconnu.
    if (recognized.size() * 100 < analysis.functions.size()) {
        std::vector<std::pair<uint64_t, uint64_t>> calls; // par origine
        for (const CodeRef& r : analysis.refs)
            if (r.kind == RefKind::Call) calls.emplace_back(r.from, r.to);
        std::sort(calls.begin(), calls.end());
        std::erase_if(recognized, [&](const auto& match) {
            AnalyzedFunction& f = *match.first;
            for (auto c = std::lower_bound(calls.begin(), calls.end(), std::make_pair(f.start, uint64_t(0))); c != calls.end() && f.contains(c->first); ++c)
                if (const AnalyzedFunction* to = analysis.functionAt(c->second); !to || !to->named()) {
                    f.name.clear();
                    f.shortName.clear();
                    f.library.clear();
                    f.deduced = false;
                    return true;
                }
            return false;
        });
    }
    for (const auto& [f, found] : recognized)
        for (const QString& year : found) ++votes[year];
    if (const AnalyzedFunction* f = mainFunction(analysis, pe)) out.mainStart = f->start;
    if (!recognized.empty() || out.mainStart) {
        const QStringList common = recognized.empty() ? QStringList() : votes.keys(*std::max_element(votes.cbegin(), votes.cend()));
        out.runtime = runtimeName(common);
        for (auto& [f, found] : recognized) // même version pour toutes, si elle est possible
            if (std::any_of(common.begin(), common.end(), [&](const QString& year) { return found.contains(year); })) f->library = out.runtime.toStdString();
        out.count = static_cast<int>(std::count_if(analysis.functions.begin(), analysis.functions.end(), [](const AnalyzedFunction& f) { return !f.library.empty(); }));
        out.count += attachToLibrary(analysis, out.runtime.toStdString(), out.mainStart);
    }
}

// Noms appris par l'utilisateur, pour les fonctions restées sans nom.
void nameLearned(ModuleAnalysis& analysis, const QList<LearnedBase>& bases, const QJsonArray& names, LibraryFunctions& out)
{
    QStringList used;
    for (const QJsonValue& v : names) {
        const QJsonArray n = v.toArray();
        const auto start = static_cast<uint64_t>(n.at(0).toInteger());
        const auto f = std::lower_bound(analysis.functions.begin(), analysis.functions.end(), start, [](const AnalyzedFunction& x, uint64_t at) { return x.start < at; });
        const qsizetype from = n.at(2).toInt();
        if (f == analysis.functions.end() || f->start != start || f->named() || from < 0 || from >= bases.size()) continue;
        for (const QString& name : n.at(1).toString().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
            f->name += (f->name.empty() ? "" : " / ") + name.toStdString();
            f->shortName += (f->shortName.empty() ? "" : "/") + shortSymbolName(name.toStdString());
        }
        f->learned = bases[from].name.toStdString();
        f->library = bases[from].library ? f->learned : std::string();
        f->deduced = true;
        ++out.learned;
        if (!used.contains(bases[from].name)) used << bases[from].name;
    }
    out.bases = used.join(QStringLiteral(", "));
}
} // namespace

QJsonObject engineQuestion(const Process& process, const ModuleAnalysis& analysis)
{
    QJsonArray functions, tables;
    for (const AnalyzedFunction& f : analysis.functions)
        if (!f.name.ends_with("@plt")) functions.append(QJsonArray{static_cast<qint64>(f.start), f.named() ? 0 : 1});
    for (const JumpTable& t : analysis.jumpTables) {
        QJsonArray targets;
        for (const uint64_t to : t.targets) targets.append(static_cast<qint64>(to));
        tables.append(QJsonArray{static_cast<qint64>(t.jump), targets});
    }
    return {{"functions", functions}, {"bits", process.codeIs64(analysis.module.base) ? 64 : 32}, {"tables", tables},
            {"image", QJsonArray{static_cast<qint64>(analysis.module.base), static_cast<qint64>(analysis.module.end())}}};
}

QJsonObject askEngine(const Process& process, const ModuleAnalysis& analysis, const QJsonObject& asked, const std::atomic<bool>& cancel)
{
    const uint64_t base = analysis.module.base, end = analysis.module.end();
    DecompilerClient engine([&](const QJsonObject& question) -> QJsonObject {
        QJsonArray pages;
        const auto at = static_cast<uint64_t>(question.value("at").toInteger()), size = static_cast<uint64_t>(question.value("size").toInteger());
        if (cancel || size > (1u << 20)) return {};
        for (uint64_t p = at; p < at + size; p += kPage) {
            QByteArray bytes(static_cast<qsizetype>(kPage), '\0');
            const bool there = p >= base && p < end && process.read(p, bytes.data(), kPage) == kPage;
            pages.append(there ? QString::fromLatin1(bytes.toBase64()) : QString());
        }
        return {{"pages", pages}};
    });
    return engine.ask(asked);
}

LibraryFunctions nameLibraryFunctions(const Process& process, ModuleAnalysis& analysis, const std::atomic<bool>& cancel)
{
    LibraryFunctions out;
    if (std::all_of(analysis.functions.begin(), analysis.functions.end(), [](const AnalyzedFunction& f) { return f.named(); })) return out;
    const PeHeader pe = peHeader(process, analysis.module.base);
    const bool is64 = process.codeIs64(analysis.module.base);
    QList<LearnedBase> bases = learnedfunctions::all();
    bases.removeIf([&](const LearnedBase& b) { return (b.bits == 64) != is64; });
    const bool visual = pe.valid && !pe.mingw;
    if (pe.mingw) nameMingwRuntime(analysis, out);
    if (!visual && bases.isEmpty()) return out;
    QJsonObject question = engineQuestion(process, analysis);
    QJsonArray files;
    for (const LearnedBase& b : bases) files.append(b.path);
    question["bases"] = files;
    question["windows"] = visual;
    const QJsonObject answer = askEngine(process, analysis, question, cancel);
    out.error = answer.value("error").toString();
    if (visual) nameRuntime(analysis, pe, is64, answer.value("names").toArray(), out);
    nameLearned(analysis, bases, answer.value("learned").toArray(), out);
    return out;
}
