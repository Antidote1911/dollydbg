// Partie commune (multiplateforme) de Process.
#include "process_impl.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <algorithm>

namespace cm {

Process::Process() : d(std::make_unique<Impl>()) {}

size_t Process::read(uint64_t address, void* buffer, size_t size) const
{
    size_t n = readRaw(address, buffer, size);
    if (n && d->opened)
        if (auto* hooks = debugHooksFor(d->pid)) hooks->maskRead(address, buffer, n);
    return n;
}

bool Process::write(uint64_t address, const void* buffer, size_t size)
{
    if (d->opened && size)
        if (auto* hooks = debugHooksFor(d->pid)) return hooks->writeThrough(address, buffer, size);
    return writeRaw(address, buffer, size);
}
Process::~Process() { close(); }

bool Process::isOpen() const { return d->opened; }
uint32_t Process::pid() const { return d->pid; }
const std::string& Process::name() const { return d->name; }
const std::string& Process::path() const { return d->path; }
bool Process::is64Bit() const { return d->is64; }

int Process::addressDigits() const { return d->is64 || d->wineWow ? 12 : 8; }

bool Process::codeIs64(uint64_t address) const
{
    if (!d->wineWow) return d->is64;
    auto m = moduleAt(address);
    if (!m) return false; // mémoire allouée par le programme : son code est en 32 bits
    {
        std::lock_guard lock(d->mtx);
        if (auto it = d->codeModeCache.find(m->base); it != d->codeModeCache.end()) return it->second;
    }
    bool is64 = false;
    uint8_t h[4] = {};
    if (read(m->base, h, 4) == 4) {
        if (h[0] == 0x7F && h[1] == 'E' && h[2] == 'L' && h[3] == 'F') is64 = true; // bibliothèque Linux de Wine
        else if (h[0] == 'M' && h[1] == 'Z') {
            uint8_t b[4] = {}, mach[2] = {};
            if (read(m->base + 0x3C, b, 4) == 4) {
                const uint32_t lfanew = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
                if (read(m->base + lfanew + 4, mach, 2) == 2) is64 = (mach[0] | mach[1] << 8) == 0x8664;
            }
        }
    }
    std::lock_guard lock(d->mtx);
    d->codeModeCache[m->base] = is64;
    return is64;
}
bool Process::isSuspended() const { return d->suspended; }
std::string Process::lastError() const
{
    std::lock_guard lock(d->errMtx);
    return d->lastError;
}

std::vector<uint64_t> allocationCandidates(const std::vector<MemoryRegion>& regions, uint64_t size, uint64_t nearAddress,
                                           uint64_t granularity, uint64_t lowest, uint64_t highest)
{
    std::vector<std::pair<uint64_t, uint64_t>> used;
    for (auto& r : regions) used.emplace_back(r.base, r.end());
    std::sort(used.begin(), used.end());
    const uint64_t g = granularity;
    auto up = [g](uint64_t v) { return (v + g - 1) / g * g; };
    auto down = [g](uint64_t v) { return v / g * g; };
    const uint64_t reach = 0x7FF00000ull; // marge sous 2 Gio pour le code et les données
    std::vector<uint64_t> out;
    uint64_t prev = lowest;
    for (size_t i = 0; i <= used.size(); ++i) {
        const uint64_t gapStart = up(std::max(prev, lowest));
        const uint64_t gapEnd = i < used.size() ? std::min(used[i].first, highest) : highest;
        if (i < used.size()) prev = std::max(prev, used[i].second);
        if (gapEnd <= gapStart || gapEnd - gapStart < size) continue;
        // Point du trou le plus proche de 'nearAddress'.
        uint64_t cand;
        if (nearAddress <= gapStart) cand = gapStart;
        else if (nearAddress >= gapEnd - size) cand = down(gapEnd - size);
        else cand = up(nearAddress);
        if (cand < gapStart || cand + size > gapEnd) continue;
        if (nearAddress && (cand > nearAddress ? cand - nearAddress : nearAddress - cand) > reach) continue;
        out.push_back(cand);
    }
    std::sort(out.begin(), out.end(), [nearAddress](uint64_t a, uint64_t b) {
        return (a > nearAddress ? a - nearAddress : nearAddress - a) < (b > nearAddress ? b - nearAddress : nearAddress - b);
    });
    if (out.size() > 64) out.resize(64);
    return out;
}

std::optional<uint64_t> Process::readPointer(uint64_t address) const
{
    if (is64Bit()) return readValue<uint64_t>(address);
    auto v = readValue<uint32_t>(address);
    if (!v) return std::nullopt;
    return *v;
}

std::vector<ModuleInfo> Process::modules(bool forceRefresh) const
{
    std::lock_guard lock(d->mtx);
    auto now = std::chrono::steady_clock::now();
    if (forceRefresh || d->modCache.empty() || now - d->modTime > std::chrono::seconds(1)) {
        d->modCache = platformModules();
        std::sort(d->modCache.begin(), d->modCache.end(),
                  [](const ModuleInfo& a, const ModuleInfo& b) { return a.base < b.base; });
        d->modTime = now;
    }
    return d->modCache;
}

std::optional<ModuleInfo> Process::findModule(std::string_view name) const
{
    for (auto& m : modules())
        if (iequals(m.name, name)) return m;
    return std::nullopt;
}

std::optional<ModuleInfo> Process::mainModule() const
{
    if (auto m = findModule(name() + ".mem")) return m;
    return findModule(name());
}

std::optional<ModuleInfo> Process::moduleAt(uint64_t address) const
{
    auto mods = modules();
    auto it = std::upper_bound(mods.begin(), mods.end(), address,
                               [](uint64_t a, const ModuleInfo& m) { return a < m.base; });
    if (it == mods.begin()) return std::nullopt;
    --it;
    if (address >= it->base && address < it->end()) return *it;
    return std::nullopt;
}

std::string Process::describeAddress(uint64_t address) const
{
    if (auto m = moduleAt(address)) {
        std::string off = hexAddress(address - m->base);
        size_t nz = off.find_first_not_of('0');
        off.erase(0, nz == std::string::npos ? off.size() - 1 : nz);
        return m->name + "+" + off;
    }
    return hexAddress(address);
}

void Process::registerSymbol(const std::string& name, uint64_t address)
{
    std::lock_guard lock(d->mtx);
    d->symbols[toLower(name)] = address;
}

void Process::unregisterSymbol(const std::string& name)
{
    std::lock_guard lock(d->mtx);
    d->symbols.erase(toLower(name));
}

std::optional<uint64_t> Process::symbol(const std::string& name) const
{
    std::lock_guard lock(d->mtx);
    auto it = d->symbols.find(toLower(name));
    if (it == d->symbols.end()) return std::nullopt;
    return it->second;
}

std::optional<uint32_t> Process::findByName(std::string_view name)
{
    for (auto& p : enumerate())
        if (iequals(p.name, name)) return p.pid;
    // Linux tronque "comm" à 15 caractères : on tolère un préfixe.
    if (name.size() > 15) {
        for (auto& p : enumerate())
            if (p.name.size() == 15 && iequals(p.name, name.substr(0, 15))) return p.pid;
    }
    return std::nullopt;
}

} // namespace cm
