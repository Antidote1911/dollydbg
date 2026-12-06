#include "i18n.hpp"
#include "pointerscan.hpp"

#include "process.hpp"
#include "scanner.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>
#include <sstream>
#include <unordered_map>

namespace cm {

namespace {

std::string shortHex(uint64_t v)
{
    std::string s = hexAddress(v);
    size_t nz = s.find_first_not_of('0');
    return nz == std::string::npos ? "0" : s.substr(nz);
}

std::string signedHex(int64_t o)
{
    return o >= 0 ? "+" + shortHex(static_cast<uint64_t>(o)) : "-" + shortHex(static_cast<uint64_t>(-o));
}

struct PEntry {
    uint64_t value;
    uint64_t address;
};

} // namespace

std::string PointerPath::toExpression() const
{
    std::string e = "[\"" + module + "\"+" + shortHex(moduleOffset) + "]";
    for (size_t i = 0; i < offsets.size(); ++i) {
        if (i + 1 < offsets.size())
            e = "[" + e + signedHex(offsets[i]) + "]";
        else
            e += signedHex(offsets[i]);
    }
    return e;
}

std::string PointerPath::toString() const
{
    std::string s = module + "+" + shortHex(moduleOffset);
    for (auto o : offsets) s += " -> " + (o < 0 ? "-" + shortHex(static_cast<uint64_t>(-o)) : shortHex(static_cast<uint64_t>(o)));
    return s;
}

std::optional<PointerPath> PointerPath::fromString(const std::string& s)
{
    std::vector<std::string> parts;
    size_t pos = 0;
    while (true) {
        size_t n = s.find("->", pos);
        parts.push_back(trim(s.substr(pos, n == std::string::npos ? std::string::npos : n - pos)));
        if (n == std::string::npos) break;
        pos = n + 2;
    }
    if (parts.size() < 2) return std::nullopt;
    PointerPath p;
    auto plus = parts[0].rfind('+');
    if (plus == std::string::npos) return std::nullopt;
    p.module = trim(parts[0].substr(0, plus));
    auto off = parseInt(parts[0].substr(plus + 1), true);
    if (!off) return std::nullopt;
    p.moduleOffset = static_cast<uint64_t>(*off);
    for (size_t i = 1; i < parts.size(); ++i) {
        auto o = parseInt(parts[i], true);
        if (!o) return std::nullopt;
        p.offsets.push_back(*o);
    }
    return p;
}

std::optional<uint64_t> PointerScanner::resolve(const Process& proc, const PointerPath& path)
{
    auto mod = proc.findModule(path.module);
    if (!mod) return std::nullopt;
    uint64_t addr = mod->base + path.moduleOffset;
    for (size_t i = 0; i < path.offsets.size(); ++i) {
        auto p = proc.readPointer(addr);
        if (!p) return std::nullopt;
        addr = *p + static_cast<uint64_t>(path.offsets[i]);
    }
    return addr;
}

std::vector<PointerPath> PointerScanner::filter(const Process& proc, const std::vector<PointerPath>& paths,
                                                uint64_t newTarget)
{
    std::vector<PointerPath> out;
    for (auto& p : paths) {
        auto a = resolve(proc, p);
        if (a && *a == newTarget) out.push_back(p);
    }
    return out;
}

std::vector<PointerPath> PointerScanner::scan(Process& proc, const PointerScanParams& p, std::string* error)
{
    progress = 0;
    cancel = false;
    found = 0;
    std::vector<PointerPath> results;
    if (!proc.isOpen()) {
        if (error) *error = "Aucun processus ouvert.";
        return results;
    }
    const size_t ps = proc.pointerSize();

    // 1) Plages lisibles (pour valider les valeurs candidates).
    auto regions = proc.regions();
    std::vector<std::pair<uint64_t, uint64_t>> readable;
    for (auto& r : regions)
        if (r.readable) {
            if (!readable.empty() && readable.back().second == r.base)
                readable.back().second = r.end();
            else
                readable.emplace_back(r.base, r.end());
        }
    auto isValid = [&](uint64_t v) {
        auto it = std::upper_bound(readable.begin(), readable.end(), v,
                                   [](uint64_t a, const std::pair<uint64_t, uint64_t>& r) { return a < r.first; });
        if (it == readable.begin()) return false;
        --it;
        return v < it->second;
    };

    // 2) Modules servant de bases statiques.
    std::vector<ModuleInfo> mods;
    for (auto& m : proc.modules(true)) {
        if (p.baseModules.empty()) {
            mods.push_back(m);
            continue;
        }
        for (auto& n : p.baseModules)
            if (iequals(n, m.name)) mods.push_back(m);
    }
    std::sort(mods.begin(), mods.end(), [](auto& a, auto& b) { return a.base < b.base; });
    auto staticModule = [&](uint64_t a) -> const ModuleInfo* {
        auto it = std::upper_bound(mods.begin(), mods.end(), a, [](uint64_t x, const ModuleInfo& m) { return x < m.base; });
        if (it == mods.begin()) return nullptr;
        --it;
        return a < it->end() ? &*it : nullptr;
    };

    // 3) Carte des pointeurs : toutes les valeurs alignées pointant vers de la mémoire valide.
    struct Chunk {
        uint64_t base, size;
    };
    std::vector<Chunk> chunks;
    for (auto& r : regions) {
        if (!r.readable || !r.writable) continue;
        if (r.file.rfind("/dev/", 0) == 0 && r.file.rfind("/dev/shm", 0) != 0) continue;
        for (uint64_t a = r.base; a < r.end(); a += (16ull << 20))
            chunks.push_back({a, std::min<uint64_t>(16ull << 20, r.end() - a)});
    }
    std::vector<PEntry> map;
    std::mutex mapMutex;
    std::atomic<size_t> doneChunks{0};
    parallelFor(chunks.size(), [&](size_t i) {
        if (cancel) return;
        std::vector<uint8_t> buf(chunks[i].size);
        size_t got = proc.read(chunks[i].base, buf.data(), buf.size());
        std::vector<PEntry> local;
        for (size_t off = 0; off + ps <= got; off += ps) {
            uint64_t v = 0;
            std::memcpy(&v, buf.data() + off, ps);
            if (v < 0x10000 || !isValid(v)) continue;
            local.push_back({v, chunks[i].base + off});
        }
        {
            std::lock_guard lock(mapMutex);
            map.insert(map.end(), local.begin(), local.end());
        }
        progress = 0.3 * static_cast<double>(++doneChunks) / static_cast<double>(std::max<size_t>(chunks.size(), 1));
    });
    if (cancel) {
        if (error) *error = T("Scan annulé.");
        return results;
    }
    std::sort(map.begin(), map.end(), [](const PEntry& a, const PEntry& b) { return a.value < b.value; });
    mapSize = map.size();

    // 4) Recherche en profondeur depuis la cible vers les bases statiques.
    struct Ctx {
        std::vector<PointerPath> res;
        std::unordered_map<uint64_t, int> dead;
        std::vector<int64_t> offs;
    };
    auto range = [&](uint64_t target) {
        uint64_t lo = target > static_cast<uint64_t>(p.maxOffset) ? target - static_cast<uint64_t>(p.maxOffset) : 0;
        auto first = std::lower_bound(map.begin(), map.end(), lo, [](const PEntry& e, uint64_t v) { return e.value < v; });
        auto last = std::upper_bound(map.begin(), map.end(), target, [](uint64_t v, const PEntry& e) { return v < e.value; });
        return std::make_pair(first, last);
    };
    auto emit = [&](Ctx& c, const ModuleInfo* m, uint64_t addr) {
        PointerPath path;
        path.module = m->name;
        path.moduleOffset = addr - m->base;
        path.offsets.assign(c.offs.rbegin(), c.offs.rend());
        c.res.push_back(std::move(path));
        ++found;
    };
    std::function<bool(Ctx&, uint64_t, int)> explore = [&](Ctx& c, uint64_t target, int depth) -> bool {
        if (cancel || found >= p.maxResults) return false;
        auto d = c.dead.find(target);
        if (d != c.dead.end() && d->second >= depth) return false;
        bool any = false;
        auto [first, last] = range(target);
        for (auto e = last; e != first;) {
            --e;
            int64_t off = static_cast<int64_t>(target - e->value);
            if (p.alignedOffsets && (off % 4)) continue;
            c.offs.push_back(off);
            if (auto m = staticModule(e->address)) {
                emit(c, m, e->address);
                any = true;
            } else if (depth > 1 && explore(c, e->address, depth - 1)) {
                any = true;
            }
            c.offs.pop_back();
            if (cancel || found >= p.maxResults) break;
        }
        if (!any) {
            int& v = c.dead[target];
            v = std::max(v, depth);
        }
        return any;
    };

    auto [first, last] = range(p.target);
    std::vector<PEntry> candidates(first, last);
    std::reverse(candidates.begin(), candidates.end());
    std::mutex resMutex;
    std::atomic<size_t> doneCand{0};
    parallelFor(candidates.size(), [&](size_t i) {
        if (cancel || found >= p.maxResults) return;
        Ctx c;
        const auto& e = candidates[i];
        int64_t off = static_cast<int64_t>(p.target - e.value);
        if (!(p.alignedOffsets && (off % 4))) {
            c.offs.push_back(off);
            if (auto m = staticModule(e.address))
                emit(c, m, e.address);
            else if (p.maxLevel > 1)
                explore(c, e.address, p.maxLevel - 1);
        }
        {
            std::lock_guard lock(resMutex);
            for (auto& r : c.res) results.push_back(std::move(r));
        }
        progress = 0.3 + 0.7 * static_cast<double>(++doneCand) / static_cast<double>(candidates.size());
    });
    std::sort(results.begin(), results.end(), [](const PointerPath& a, const PointerPath& b) {
        if (a.offsets.size() != b.offsets.size()) return a.offsets.size() < b.offsets.size();
        if (a.module != b.module) return a.module < b.module;
        if (a.moduleOffset != b.moduleOffset) return a.moduleOffset < b.moduleOffset;
        return a.offsets < b.offsets;
    });
    if (results.size() > p.maxResults) results.resize(p.maxResults);
    progress = 1.0;
    return results;
}

} // namespace cm
