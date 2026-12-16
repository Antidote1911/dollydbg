#include "rustsources.hpp"

#include "process.hpp"
#include "symbols.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

namespace cm {
namespace {
constexpr std::string_view kStandard[] = {"std", "core", "alloc", "proc_macro", "test", "panic_unwind", "panic_abort", "unwind", "stdarch", "portable-simd",
                                          "backtrace"};

constexpr size_t kNeighbours = 256; // fonctions
constexpr uint64_t kSmallMain = 128; // octets : le main du C ne fait que lancer celui du programme

bool isStandard(std::string_view crate) { return std::find(std::begin(kStandard), std::end(kStandard), crate) != std::end(kStandard); }

// « egui-0.31.1 » : nom et version. Sans numéro de version, tout est le nom.
std::pair<std::string, std::string> crateVersion(std::string_view dir)
{
    for (size_t i = dir.find('-'); i != std::string_view::npos; i = dir.find('-', i + 1)) {
        size_t digits = i + 1;
        while (digits < dir.size() && std::isdigit(static_cast<unsigned char>(dir[digits]))) ++digits;
        if (digits > i + 1 && digits < dir.size() && dir[digits] == '.') return {std::string(dir.substr(0, i)), std::string(dir.substr(i + 1))};
    }
    return {std::string(dir), {}};
}

// « src/app.rs » → « app.rs », « crates/moteur/src/lib.rs » → « crates/moteur/lib.rs ».
std::string withoutSrc(std::string_view path)
{
    if (path.starts_with("src/")) return std::string(path.substr(4));
    std::string out(path);
    if (const size_t at = out.find("/src/"); at != std::string::npos) out.erase(at, 4);
    return out;
}

// Données du module, lues une fois.
class Data {
public:
    Data(const Process& process, const ModuleInfo& module)
    {
        for (const MemoryRegion& r : process.regions()) {
            const uint64_t from = std::max(r.base, module.base), to = std::min(r.end(), module.end());
            if (from >= to || !r.readable || r.executable || to - from > (1u << 30)) continue;
            std::vector<uint8_t> bytes(to - from);
            bytes.resize(process.read(from, bytes.data(), bytes.size()));
            if (!bytes.empty()) parts_.emplace(from, std::move(bytes));
        }
    }
    const uint8_t* at(uint64_t address, size_t size) const
    {
        auto it = parts_.upper_bound(address);
        if (it == parts_.begin()) return nullptr;
        --it;
        const uint64_t offset = address - it->first;
        return offset <= it->second.size() && size <= it->second.size() - offset ? it->second.data() + offset : nullptr;
    }

private:
    std::map<uint64_t, std::vector<uint8_t>> parts_;
};

// core::panic::Location : fichier (adresse, longueur), ligne, colonne.
struct Location {
    std::string_view path;
    uint32_t line = 0;
};

std::optional<Location> locationAt(const Data& data, uint64_t address, size_t pointer)
{
    if (address % pointer) return std::nullopt;
    const uint8_t* p = data.at(address, 2 * pointer + 8);
    if (!p) return std::nullopt;
    uint64_t text = 0, length = 0;
    uint32_t line = 0, column = 0;
    std::memcpy(&text, p, pointer);
    std::memcpy(&length, p + pointer, pointer);
    std::memcpy(&line, p + 2 * pointer, 4);
    std::memcpy(&column, p + 2 * pointer + 4, 4);
    if (length < 4 || length > 1024 || !line || line > 1000000 || !column || column > 10000) return std::nullopt;
    const auto* s = reinterpret_cast<const char*>(data.at(text, length));
    if (!s) return std::nullopt;
    std::string_view path(s, length);
    if (path.back() == '\0') path.remove_suffix(1); // compté dans la longueur par les versions récentes
    if (!path.ends_with(".rs")) return std::nullopt;
    for (const char c : path)
        if (static_cast<unsigned char>(c) < 0x20) return std::nullopt;
    return Location{path, line};
}

// « <alloc::vec::Vec<T> as …>::from_iter » → alloc ; vide pour une fonction C ou « <T as …> ».
std::string_view crateOf(std::string_view name)
{
    for (bool again = true; again;) {
        again = false;
        while (!name.empty() && std::strchr("<&*[( ", name.front())) name.remove_prefix(1), again = true;
        for (const std::string_view word : {"mut ", "dyn ", "const "})
            if (name.starts_with(word)) name.remove_prefix(word.size()), again = true;
    }
    size_t n = 0;
    while (n < name.size() && (std::isalnum(static_cast<unsigned char>(name[n])) || name[n] == '_')) ++n;
    return name.substr(n).starts_with("::") ? name.substr(0, n) : std::string_view();
}

// Lignes d'un fichier source auxquelles une fonction se réfère.
struct Place {
    std::string file;
    double weight = 0;
    uint32_t first = 0, last = 0;
    size_t users = ~size_t(0); // fonctions qui se réfèrent à ces lignes
    // Une ligne citée par beaucoup de fonctions est celle d'une petite fonction recopiée dans chacune : elle ne dit pas
    // où l'on est. Les lignes retenues sont les plus rares.
    void add(uint32_t line, size_t shared)
    {
        weight += 1.0 / static_cast<double>(shared);
        if (shared > users) return;
        if (shared < users) first = last = line, users = shared;
        first = std::min(first, line);
        last = std::max(last, line);
    }
};
} // namespace

RustSource rustSource(std::string_view written)
{
    std::string path(written);
    std::replace(path.begin(), path.end(), '\\', '/');
    const std::string_view p = path;
    auto library = [](std::string_view rest) -> RustSource { // « egui-0.31.1/src/context.rs »
        const size_t slash = rest.find('/');
        if (slash == std::string_view::npos) return {};
        const auto [name, version] = crateVersion(rest.substr(0, slash));
        return {RustSource::Library, version.empty() ? name : name + " " + version, name + "/" + withoutSrc(rest.substr(slash + 1))};
    };
    if (const size_t at = p.find("/registry/"); at != std::string_view::npos) {
        // « registry/src/index.crates.io-6f17d22bba15001f/… », ou « registry/25cdd57fae9f0462/… » (dépendances de std).
        const size_t index = p.find('/', at + (p.substr(at + 10).starts_with("src/") ? 14 : 10));
        return index == std::string_view::npos ? RustSource{} : library(p.substr(index + 1));
    }
    if (const size_t at = p.find("/git/checkouts/"); at != std::string_view::npos) { // « dépôt-empreinte/révision/… »
        const std::string_view rest = p.substr(at + 15);
        const size_t slash = rest.find('/'), next = slash == std::string_view::npos ? slash : rest.find('/', slash + 1);
        if (next == std::string_view::npos) return {};
        const std::string name(rest.substr(0, std::min(rest.rfind('-', slash), slash)));
        return {RustSource::Library, name, name + "/" + withoutSrc(rest.substr(next + 1))};
    }
    for (const std::string_view mark : {"/rust/deps/", "/vendor/"})
        if (const size_t at = p.find(mark); at != std::string_view::npos) return library(p.substr(at + mark.size()));
    if (p.starts_with("vendor/")) return library(p.substr(7));
    for (size_t at = p.find("library/"); at != std::string_view::npos; at = p.find("library/", at + 1)) {
        if (at && p[at - 1] != '/') continue;
        const std::string_view rest = p.substr(at + 8);
        if (isStandard(rest.substr(0, rest.find('/')))) return {RustSource::Library, "Rust std", withoutSrc(rest)};
    }
    // Code écrit par le script de construction d'une bibliothèque ou du programme : on ne sait pas duquel.
    if (p.find("/build/") != std::string_view::npos && p.find("/out/") != std::string_view::npos) return {};
    if (p.starts_with("/rustc/")) return {RustSource::Library, "Rust std", std::string(p.substr(p.find_last_of('/') + 1))};
    const bool absolute = p.starts_with('/') || (p.size() > 2 && p[1] == ':');
    if (!absolute) return {RustSource::Program, {}, withoutSrc(p)};
    // Bibliothèque du programme rangée ailleurs sur le disque : « …/moteur/src/lib.rs » → « moteur/lib.rs ».
    const size_t src = p.rfind("/src/");
    const size_t from = p.find_last_of('/', (src == std::string_view::npos ? p.find_last_of('/') : src) - 1);
    return {RustSource::Program, {}, withoutSrc(from == std::string_view::npos ? p : p.substr(from + 1))};
}

RustFunctions locateRustFunctions(const Process& process, ModuleAnalysis& a)
{
    RustFunctions out;
    auto& functions = a.functions;
    const size_t count = functions.size(), none = count;
    const size_t pointer = process.codeIs64(a.module.base) ? 8 : 4;
    auto holder = [&](uint64_t at) {
        const auto next = std::upper_bound(functions.begin(), functions.end(), at, [](uint64_t x, const AnalyzedFunction& f) { return x < f.start; });
        return next != functions.begin() && std::prev(next)->contains(at) ? static_cast<size_t>(std::prev(next) - functions.begin()) : none;
    };

    // Emplacements auxquels chaque fonction se réfère. Les fonctions intégrées à une autre (inline) y laissent les leurs.
    const Data data(process, a.module);
    struct Origin {
        std::map<std::string, Place> program;                        // par fichier
        std::map<std::string, std::map<std::string, Place>> library; // par bibliothèque, puis par fichier
    };
    std::unordered_map<size_t, Origin> origins;
    std::unordered_map<std::string_view, RustSource> sources;
    for (auto r = a.refs.begin(); r != a.refs.end();) { // triées par destination
        const uint64_t to = r->to;
        std::set<size_t> users;
        const auto location = locationAt(data, to, pointer);
        for (; r != a.refs.end() && r->to == to; ++r)
            if (location && r->kind == RefKind::Address)
                if (const size_t f = holder(r->from); f != none) users.insert(f);
        if (users.empty()) continue;
        auto [source, added] = sources.try_emplace(location->path);
        if (added) source->second = rustSource(location->path);
        const RustSource& s = source->second;
        if (s.kind == RustSource::Unknown) continue;
        for (const size_t f : users) {
            Place& place = s.kind == RustSource::Program ? origins[f].program[s.file] : origins[f].library[s.library][s.file];
            place.file = s.file;
            place.add(location->line, users.size());
        }
    }
    if (sources.size() < 2) return out;

    auto most = [](const std::map<std::string, Place>& places) {
        return std::max_element(places.begin(), places.end(), [](const auto& x, const auto& y) { return x.second.weight < y.second.weight; })->second;
    };
    std::vector<char> program(count); // fonction du programme
    std::map<std::string, std::string, std::less<>> crates; // bibliothèques présentes : nom dans les symboles → nom et version
    for (auto& [index, o] : origins) {
        AnalyzedFunction& f = functions[index];
        for (const auto& [name, files] : o.library)
            if (name != "Rust std") {
                std::string crate = name.substr(0, name.find(' '));
                std::replace(crate.begin(), crate.end(), '-', '_');
                crates.emplace(crate, name);
            }
        Place place;
        if (!o.program.empty()) {
            place = most(o.program);
            program[index] = 1;
            ++out.located;
        } else {
            // La bibliothèque standard s'intègre partout : une autre, si elle est là, l'emporte.
            double best = -1;
            for (const auto& [name, files] : o.library) {
                double weight = 0;
                for (const auto& [file, p] : files) weight += p.weight;
                if (name == "Rust std") weight = 0;
                if (weight <= best) continue;
                best = weight;
                f.library = name;
                place = most(files);
            }
        }
        f.source = place.file + ":" + std::to_string(place.first) + (place.last > place.first ? "-" + std::to_string(place.last) : "");
        if (f.named()) continue;
        f.name = place.file + ":" + std::to_string(place.first);
        f.shortName = f.name.substr(program[index] ? f.name.find_last_of('/') + 1 : 0);
        f.deduced = true;
    }

    // main du programme : la première fonction dont celle du C prend l'adresse, pour la donner à std::rt::lang_start.
    const auto start = std::find_if(functions.begin(), functions.end(), [](const AnalyzedFunction& f) { return f.name == "main"; });
    if (start != functions.end() && start->size <= kSmallMain) {
        uint64_t from = ~0ull;
        for (const CodeRef& r : a.refs)
            if (r.kind == RefKind::Address && start->contains(r.from) && r.from < from) {
                const size_t f = holder(r.to);
                if (f != none && functions[f].start == r.to) from = r.from, out.mainStart = r.to;
            }
        if (out.mainStart) {
            AnalyzedFunction& f = functions[holder(out.mainStart)];
            program[holder(out.mainStart)] = 1;
            if (!f.named() || (f.deduced && f.learned.empty())) {
                f.name = f.shortName = "rust_main";
                f.library.clear();
                f.deduced = true;
            }
        }
    }

    // Programme avec ses symboles : la crate de chaque fonction est dans son nom. Celles du programme sont celles de ses
    // fonctions déjà situées.
    auto symbolic = [](const AnalyzedFunction& f) { return f.named() && (!f.deduced || !f.learned.empty()); };
    std::map<std::string_view, std::pair<int, int>> votes; // crate → fonctions situées dans le programme, ailleurs
    for (const auto& [index, o] : origins)
        if (const auto crate = crateOf(functions[index].name); symbolic(functions[index]) && !crate.empty()) ++(program[index] ? votes[crate].first : votes[crate].second);
    std::set<std::string, std::less<>> own;
    for (const auto& [crate, v] : votes)
        if (v.first > v.second && !isStandard(crate) && !crates.contains(crate)) own.emplace(crate);
    if (out.mainStart)
        if (const auto& f = functions[holder(out.mainStart)]; symbolic(f) && !isStandard(crateOf(f.name))) own.emplace(crateOf(f.name));
    own.erase("");
    for (size_t i = 0; i < count; ++i) {
        AnalyzedFunction& f = functions[i];
        if (program[i] || !symbolic(f)) continue;
        const std::string_view crate = crateOf(f.name);
        if (crate.empty()) continue;
        if (own.contains(crate)) {
            program[i] = 1;
            f.library.clear();
        } else if (const auto known = crates.find(crate); known != crates.end()) f.library = known->second;
        else f.library = isStandard(crate) ? "Rust std" : std::string(crate);
    }

    // L'éditeur de liens range les fonctions par crate : celles du programme forment quelques blocs. Loin d'eux, tout est de
    // bibliothèque. Auprès d'eux, rien n'est sûr : une fonction du programme peut ne contenir que du code intégré venu d'ailleurs.
    std::vector<size_t> distance(count, count); // rangs jusqu'à la fonction du programme la plus proche
    for (size_t i = 0, last = none; i < count; ++i) {
        if (program[i]) last = i;
        if (last != none) distance[i] = i - last;
    }
    for (size_t i = count, last = none; i-- > 0;) {
        if (program[i]) last = i;
        if (last != none) distance[i] = std::min(distance[i], last - i);
    }
    if (std::find(program.begin(), program.end(), 1) != program.end())
        for (size_t i = 0; i < count; ++i) {
            AnalyzedFunction& f = functions[i];
            if (distance[i] <= kNeighbours) {
                if (f.deduced && !f.source.empty()) f.library.clear();
            } else if (f.library.empty() && f.name != "main" && f.name != "_start" && f.name != "EntryPoint" && !f.name.ends_with("@plt")) {
                f.library = "Rust";
            }
        }
    for (const AnalyzedFunction& f : functions) out.library += !f.library.empty();
    return out;
}

} // namespace cm
