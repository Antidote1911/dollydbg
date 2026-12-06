#include "speedhack.hpp"

#include "i18n.hpp"
#include "process.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <vector>

#ifndef _WIN32
#include <elf.h>
#include <unistd.h>
#endif

namespace cm {

namespace {
constexpr const char* kLibName = "libcmspeed.so";

std::optional<ModuleInfo> speedModule(const Process& proc)
{
    for (auto& m : proc.modules(true))
        if (m.name == kLibName) return m;
    return std::nullopt;
}
} // namespace

std::optional<uint64_t> findElfExport(const std::string& path, uint64_t base, std::string_view name)
{
#ifdef _WIN32
    (void)path, (void)base, (void)name;
    return std::nullopt;
#else
    std::ifstream f(path, std::ios::binary);
    if (!f) return std::nullopt;
    std::vector<char> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (file.size() < sizeof(Elf64_Ehdr) || std::memcmp(file.data(), ELFMAG, SELFMAG) != 0 || file[EI_CLASS] != ELFCLASS64)
        return std::nullopt;
    Elf64_Ehdr eh;
    std::memcpy(&eh, file.data(), sizeof eh);
    auto at = [&](uint64_t off, size_t n) { return off + n <= file.size(); };
    // Décalage de chargement : base du module moins l'adresse du premier segment PT_LOAD.
    uint64_t firstLoad = UINT64_MAX;
    for (int i = 0; i < eh.e_phnum; ++i) {
        const uint64_t off = eh.e_phoff + static_cast<uint64_t>(i) * eh.e_phentsize;
        if (!at(off, sizeof(Elf64_Phdr))) return std::nullopt;
        Elf64_Phdr ph;
        std::memcpy(&ph, file.data() + off, sizeof ph);
        if (ph.p_type == PT_LOAD) firstLoad = std::min<uint64_t>(firstLoad, ph.p_vaddr & ~0xFFFull);
    }
    if (firstLoad == UINT64_MAX) return std::nullopt;
    std::vector<Elf64_Shdr> sh(eh.e_shnum);
    for (int i = 0; i < eh.e_shnum; ++i) {
        const uint64_t off = eh.e_shoff + static_cast<uint64_t>(i) * eh.e_shentsize;
        if (!at(off, sizeof(Elf64_Shdr))) return std::nullopt;
        std::memcpy(&sh[static_cast<size_t>(i)], file.data() + off, sizeof(Elf64_Shdr));
    }
    for (auto& s : sh) {
        if (s.sh_type != SHT_DYNSYM || s.sh_link >= sh.size() || s.sh_entsize != sizeof(Elf64_Sym)) continue;
        const auto& str = sh[s.sh_link];
        for (uint64_t o = 0; o + sizeof(Elf64_Sym) <= s.sh_size; o += sizeof(Elf64_Sym)) {
            if (!at(s.sh_offset + o, sizeof(Elf64_Sym))) break;
            Elf64_Sym sym;
            std::memcpy(&sym, file.data() + s.sh_offset + o, sizeof sym);
            if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0 || sym.st_name >= str.sh_size) continue;
            const char* n = file.data() + str.sh_offset + sym.st_name;
            const size_t maxLen = static_cast<size_t>(str.sh_size - sym.st_name);
            if (strnlen(n, maxLen) == name.size() && std::memcmp(n, name.data(), name.size()) == 0)
                return base - firstLoad + sym.st_value;
        }
    }
    return std::nullopt;
#endif
}

std::string speedhackLibraryPath()
{
#ifdef _WIN32
    return {};
#else
    std::error_code ec;
    const auto exeDir = std::filesystem::read_symlink("/proc/self/exe", ec).parent_path();
    for (auto p : {exeDir / kLibName, exeDir / "../lib/dollydebug" / kLibName, std::filesystem::path("/usr/lib/dollydebug") / kLibName})
        if (std::filesystem::exists(p, ec)) return std::filesystem::weakly_canonical(p, ec).string();
    return {};
#endif
}

bool speedhackLoaded(const Process& proc) { return proc.isOpen() && speedModule(proc).has_value(); }

bool speedhackInject(Process& proc, std::string* error)
{
    auto fail = [&](const std::string& e) {
        if (error) *error = e;
        return false;
    };
#ifdef _WIN32
    (void)proc;
    return fail(T("Le speedhack n'est disponible que sous Linux pour l'instant."));
#else
    if (!proc.isOpen()) return fail(T("Aucun processus ouvert."));
    if (speedhackLoaded(proc)) return true;
    if (!proc.is64Bit()) return fail(T("Speedhack : jeux Linux 64 bits uniquement (pas les jeux 32 bits ni Wine)."));
    const std::string lib = speedhackLibraryPath();
    if (lib.empty()) return fail(T("Bibliothèque libcmspeed.so introuvable à côté de Dollydebug."));
    // dlopen de la libc du jeu (glibc ≥ 2.34 l'exporte ; avant, __libc_dlopen_mode).
    std::optional<uint64_t> dl;
    bool libcMode = false;
    for (auto& m : proc.modules(true)) {
        if (m.name.rfind("libc.so", 0) != 0 && m.name.rfind("libc-", 0) != 0) continue;
        dl = findElfExport(m.path, m.base, "dlopen");
        if (!dl) {
            dl = findElfExport(m.path, m.base, "__libc_dlopen_mode");
            libcMode = dl.has_value();
        }
        if (dl) break;
    }
    if (!dl) return fail(T("Fonction dlopen introuvable dans le jeu (jeu lié statiquement, ou pas un jeu Linux natif)."));
    auto mem = proc.allocate(4096);
    if (!mem) return fail(proc.lastError());
    std::vector<uint8_t> path(lib.begin(), lib.end());
    path.push_back(0);
    if (!proc.writeRaw(*mem, path.data(), path.size())) {
        proc.release(*mem, 4096);
        return fail(T("Écriture impossible dans le jeu."));
    }
    constexpr uint64_t kRtldNow = 2;
    std::string err;
    auto handle = proc.callFunction(*dl, {*mem, libcMode ? kRtldNow | 0x80000000ull : kRtldNow, 0, 0, 0, 0}, &err);
    proc.release(*mem, 4096);
    if (!handle) return fail(T("Chargement du speedhack impossible : ") + err);
    if (*handle == 0) return fail(T("dlopen a refusé libcmspeed.so (bibliothèque illisible pour le jeu ?)."));
    if (!speedhackLoaded(proc)) return fail(T("Chargement du speedhack impossible : ") + lib);
    return true;
#endif
}

namespace {
std::optional<uint64_t> speedVariable(const Process& proc, const char* name)
{
    auto m = speedModule(proc);
    if (!m) return std::nullopt;
    return findElfExport(m->path, m->base, name);
}
} // namespace

bool speedhackSet(Process& proc, double speed, std::string* error)
{
    if (!(speed > 0.0 && speed <= 1000.0)) {
        if (error) *error = T("Vitesse invalide.");
        return false;
    }
    if (!speedhackLoaded(proc) && !speedhackInject(proc, error)) return false;
    auto var = speedVariable(proc, "cmspeed_speed");
    if (!var) {
        if (error) *error = T("Variable cmspeed_speed introuvable.");
        return false;
    }
    if (auto hooked = speedVariable(proc, "cmspeed_hooked")) {
        int32_t n = 0;
        if (proc.read(*hooked, &n, 4) == 4 && n == 0) {
            if (error) *error = T("Le speedhack est chargé mais n'a pu détourner aucune fonction de temps.");
            return false;
        }
    }
    if (!proc.write(*var, &speed, sizeof speed)) {
        if (error) *error = proc.lastError();
        return false;
    }
    return true;
}

std::optional<double> speedhackGet(const Process& proc)
{
    auto var = speedVariable(proc, "cmspeed_speed");
    if (!var) return std::nullopt;
    double v = 0;
    if (proc.read(*var, &v, sizeof v) != sizeof v) return std::nullopt;
    return v;
}

} // namespace cm
