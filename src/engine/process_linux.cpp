// Implémentation Linux de Process : /proc, process_vm_readv/writev, /proc/pid/mem.
#ifndef _WIN32

#include "i18n.hpp"
#include "process_impl.hpp"
#include "watcher.hpp"
#include "types.hpp"

#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>

namespace cm {

namespace {

std::string readFileStr(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

std::string readLink(const std::string& path)
{
    char buf[4096];
    ssize_t n = ::readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = 0;
    std::string s(buf);
    const std::string del = " (deleted)";
    if (s.size() > del.size() && s.compare(s.size() - del.size(), del.size(), del) == 0)
        s.resize(s.size() - del.size());
    return s;
}

std::string baseName(const std::string& p)
{
    auto pos = p.find_last_of("/\\");
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

// Nom "humain" du processus ; pour Wine/Proton on utilise argv[0] (le .exe Windows).
void processName(uint32_t pid, std::string& name, std::string& path)
{
    std::string dir = "/proc/" + std::to_string(pid);
    path = readLink(dir + "/exe");
    std::string exeBase = baseName(path);
    std::string cmd = readFileStr(dir + "/cmdline");
    std::string argv0 = cmd.substr(0, cmd.find('\0'));
    if (!exeBase.empty() && exeBase.rfind("wine", 0) != 0) {
        name = exeBase;
        return;
    }
    if (!argv0.empty()) {
        name = baseName(argv0);
        if (!exeBase.empty() && exeBase.rfind("wine", 0) == 0) path = argv0;
        return;
    }
    name = trim(readFileStr(dir + "/comm"));
}

struct MapLine {
    uint64_t start = 0, end = 0;
    uint64_t fileOffset = 0;
    char perms[5] = {};
    std::string path;
};

std::vector<MapLine> readMaps(uint32_t pid)
{
    std::vector<MapLine> out;
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(f, line)) {
        MapLine m;
        unsigned long long s = 0, e = 0, offset = 0;
        char perms[5] = {};
        int pathPos = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %4s %llx %*s %*s %n", &s, &e, perms, &offset, &pathPos) < 4) continue;
        m.fileOffset = offset;
        m.start = s;
        m.end = e;
        std::memcpy(m.perms, perms, 5);
        if (pathPos > 0 && static_cast<size_t>(pathPos) < line.size()) m.path = trim(line.substr(pathPos));
        out.push_back(std::move(m));
    }
    return out;
}

} // namespace

std::string permissionHint()
{
    return T("Accès refusé à la mémoire du processus.\n"
           "Solutions :\n"
           "  • lancer DollyDbg avec sudo ;\n"
           "  • ou donner la capacité : sudo setcap cap_sys_ptrace=eip ./dollydbg ;\n"
           "  • ou autoriser ptrace : echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope ;\n"
           "  • ou lancer le jeu depuis DollyDbg (Fichier > Lancer un programme).");
}

std::vector<ProcessInfo> Process::enumerate()
{
    std::vector<ProcessInfo> out;
    DIR* dir = ::opendir("/proc");
    if (!dir) return out;
    while (auto* ent = ::readdir(dir)) {
        char* endp = nullptr;
        unsigned long pid = std::strtoul(ent->d_name, &endp, 10);
        if (!endp || *endp || pid == 0) continue;
        ProcessInfo pi;
        pi.pid = static_cast<uint32_t>(pid);
        processName(pi.pid, pi.name, pi.path);
        if (pi.name.empty()) continue;
        out.push_back(std::move(pi));
    }
    ::closedir(dir);
    return out;
}

namespace {
// /proc/pid/mem désigne la mémoire du programme au moment de l'ouverture : après un execve (script qui lance
// le vrai programme, wine…), il faut le rouvrir.
bool reopenMem(int& memfd, uint32_t pid)
{
    if (memfd >= 0) ::close(memfd);
    const std::string path = "/proc/" + std::to_string(pid) + "/mem";
    memfd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (memfd < 0) memfd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    return memfd >= 0;
}

} // namespace

std::optional<bool> linuxElfIs64(uint32_t pid)
{
    std::ifstream f("/proc/" + std::to_string(pid) + "/exe", std::ios::binary);
    char hdr[EI_NIDENT]{};
    if (!f.read(hdr, sizeof(hdr)) || std::memcmp(hdr, ELFMAG, SELFMAG) != 0) return std::nullopt;
    if (hdr[EI_CLASS] == ELFCLASS32) return false;
    if (hdr[EI_CLASS] == ELFCLASS64) return true;
    return std::nullopt;
}

bool Process::open(uint32_t pid)
{
    close();
    std::string dir = "/proc/" + std::to_string(pid);
    if (::access(dir.c_str(), F_OK) != 0) {
        d->setError(T("Processus introuvable."));
        return false;
    }
    d->pid = pid;
    processName(pid, d->name, d->path);
    d->memfd = ::open((dir + "/mem").c_str(), O_RDWR | O_CLOEXEC);
    if (d->memfd < 0) d->memfd = ::open((dir + "/mem").c_str(), O_RDONLY | O_CLOEXEC);

    // Architecture : classe ELF de l'exécutable.
    d->is64 = linuxElfIs64(pid).value_or(true);
    d->wineWow = false;
    d->codeModeCache.clear();
    d->opened = true;

    // Test d'accès réel.
    bool ok = false;
    for (auto& r : regions()) {
        uint8_t b;
        if (r.readable && read(r.base, &b, 1) == 1) {
            ok = true;
            break;
        }
    }
    if (!ok) {
        d->opened = false;
        if (d->memfd >= 0) ::close(d->memfd);
        d->memfd = -1;
        d->setError(permissionHint());
        return false;
    }

    d->identityFd = ::open((dir + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
    detectWineBitness();
    return true;
}

bool Process::refreshIdentity(const std::function<void()>& beforeChange)
{
    if (!d->opened) return false;
    std::string name, path;
    processName(d->pid, name, path);
    // Processus en train de mourir (SIGKILL) : sa mémoire est déjà libérée, /proc/PID/exe et cmdline sont
    // vides alors qu'il n'est pas encore zombie. Ce n'est pas un execve, qui donne toujours un exécutable.
    if (name.empty() || path.empty()) return false;
    if (name == d->name && path == d->path) {
        // Une lecture non vide de l'ancien /proc/PID/mem renvoie EOF si son espace
        // d'adressage a disparu. Une adresse non mappée dans l'image vivante renvoie EIO.
        char probe;
        if (d->identityFd < 0 || ::pread(d->identityFd, &probe, 1, 0) != 0) return false;
    }
    // Mémoire de l'ancien programme disparue : execve, ou fin en cours (aucune projection alors).
    if (!isAlive() || readMaps(d->pid).empty()) return false;
    if (beforeChange) beforeChange();
    d->name = name;
    d->path = path;
    reopenMem(d->memfd, d->pid);
    if (d->identityFd >= 0) ::close(d->identityFd);
    d->identityFd = ::open(("/proc/" + std::to_string(d->pid) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
    d->is64 = linuxElfIs64(d->pid).value_or(true);
    d->wineWow = false;
    {
        std::lock_guard lock(d->mtx);
        d->codeModeCache.clear();
        d->symbols.clear();
    }
    modules(true);
    detectWineBitness();
    return true;
}

void Process::detectWineBitness()
{
    // Jeu Windows sous Wine : regarde l'en-tête PE du .exe principal (32 ou 64 bits).
    if (d->name.size() > 4 && iequals(std::string_view(d->name).substr(d->name.size() - 4), ".exe")) {
        if (auto m = findModule(d->name)) {
            auto lfanew = readValue<uint32_t>(m->base + 0x3C);
            if (lfanew) {
                auto machine = readValue<uint16_t>(m->base + *lfanew + 4);
                if (machine && *machine == 0x14c) {
                    d->is64 = false;
                    d->wineWow = true; // processus Linux 64 bits (nouveau WoW64)
                }
                if (machine && *machine == 0x8664) d->is64 = true;
            }
        }
    }
}

void Process::close()
{
    if (d->suspended) resume();
    if (d->memfd >= 0) ::close(d->memfd);
    d->memfd = -1;
    if (d->identityFd >= 0) ::close(d->identityFd);
    d->identityFd = -1;
    d->opened = false;
    d->pid = 0;
    std::lock_guard lock(d->mtx);
    d->modCache.clear();
    d->symbols.clear();
}

bool Process::isAlive() const
{
    if (!d->opened) return false;
    std::string stat = readFileStr("/proc/" + std::to_string(d->pid) + "/stat");
    if (stat.empty()) return false;
    auto p = stat.rfind(')');
    if (p != std::string::npos && p + 2 < stat.size() && (stat[p + 2] == 'Z' || stat[p + 2] == 'X')) return false;
    return true;
}


size_t Process::readRaw(uint64_t address, void* buffer, size_t size) const
{
    if (!d->opened || size == 0) return 0;
    iovec local{buffer, size};
    iovec remote{reinterpret_cast<void*>(address), size};
    ssize_t n = ::process_vm_readv(static_cast<pid_t>(d->pid), &local, 1, &remote, 1, 0);
    if (n > 0) return static_cast<size_t>(n);
    if (n < 0 && errno == EFAULT) return 0;
    if (d->memfd >= 0) {
        ssize_t r = ::pread(d->memfd, buffer, size, static_cast<off_t>(address));
        if (r > 0) return static_cast<size_t>(r);
        if (r == 0 && reopenMem(d->memfd, d->pid)) { // fin de fichier : ancienne mémoire, avant un execve
            r = ::pread(d->memfd, buffer, size, static_cast<off_t>(address));
            if (r > 0) return static_cast<size_t>(r);
        }
    }
    return 0;
}

namespace {
std::optional<uint64_t> remoteSyscall(pid_t pid, long nr, const std::array<uint64_t, 6>& args, std::string* error);
} // namespace

bool Process::writeRaw(uint64_t address, const void* buffer, size_t size)
{
    if (!d->opened || size == 0) return false;
    iovec local{const_cast<void*>(buffer), size};
    iovec remote{reinterpret_cast<void*>(address), size};
    ssize_t n = ::process_vm_writev(static_cast<pid_t>(d->pid), &local, 1, &remote, 1, 0);
    if (n == static_cast<ssize_t>(size)) return true;
    // Pages en lecture seule (code) : /proc/pid/mem force l'écriture.
    if (d->memfd >= 0) {
        ssize_t r = ::pwrite(d->memfd, buffer, size, static_cast<off_t>(address));
        if (r == static_cast<ssize_t>(size)) return true;
        if (r <= 0 && reopenMem(d->memfd, d->pid)) { // ancienne mémoire, avant un execve
            r = ::pwrite(d->memfd, buffer, size, static_cast<off_t>(address));
            if (r == static_cast<ssize_t>(size)) return true;
        }
    }
    const int err = errno;
    // Projection partagée sans droit d'écriture (code décompressé par UPX dans un memfd). Débogueur attaché :
    // c'est lui qui s'en charge, depuis son propre fil (seul le traceur peut utiliser ptrace).
    if (!debugHooksFor(d->pid) &&
        ptraceutil::writeShared(d->pid, address, buffer, size, [this](long nr, const std::array<uint64_t, 6>& args) {
            std::string ignored;
            return remoteSyscall(static_cast<pid_t>(d->pid), nr, args, &ignored);
        }))
        return true;
    d->setError(std::string(T("Écriture impossible : ")) + std::strerror(err));
    return false;
}

std::optional<uint64_t> Process::codeFileOffset(uint64_t address, const std::string& path) const
{
    for (const auto& map : readMaps(d->pid))
        if (map.start <= address && address < map.end && map.perms[2] == 'x' && map.path == path)
            return map.fileOffset + (address - map.start);
    return std::nullopt;
}

std::vector<MemoryRegion> Process::regions() const
{
    std::vector<MemoryRegion> out;
    if (!d->pid) return out;
    for (auto& m : readMaps(d->pid)) {
        if (m.path == "[vvar]" || m.path == "[vsyscall]" || m.path == "[vvar_vclock]") continue;
        MemoryRegion r;
        r.base = m.start;
        r.size = m.end - m.start;
        r.readable = m.perms[0] == 'r';
        r.writable = m.perms[1] == 'w';
        r.executable = m.perms[2] == 'x';
        r.shared = m.perms[3] == 's';
        r.file = m.path;
        r.image = !m.path.empty() && m.path[0] == '/';
        out.push_back(std::move(r));
    }
    return out;
}

namespace {

// Images ELF sans fichier : un programme décompressé en mémoire (UPX…) laisse son en-tête ELF d'origine au
// début d'une zone anonyme ou memfd. Chacune devient un module « <processus>.mem », étendu à ses segments
// PT_LOAD ; les modules qu'elle recouvre (la zone memfd du code) sont retirés.
void addMemoryImages(uint32_t pid, const std::string& procName, const std::vector<MapLine>& maps, std::vector<ModuleInfo>& mods)
{
    auto peek = [pid](uint64_t address, void* buffer, size_t size) {
        iovec local{buffer, size}, remote{reinterpret_cast<void*>(address), size};
        return ::process_vm_readv(static_cast<pid_t>(pid), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
    };
    auto u16 = [](const uint8_t* p) { return static_cast<uint64_t>(p[0] | p[1] << 8); };
    auto u32 = [](const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return static_cast<uint64_t>(v); };
    auto u64 = [](const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; };
    int count = 0;
    for (auto& m : maps) {
        if (m.perms[0] != 'r' || !(m.path.empty() || m.path.rfind("/memfd:", 0) == 0)) continue;
        uint8_t eh[64];
        if (!peek(m.start, eh, sizeof eh) || std::memcmp(eh, "\x7f" "ELF", 4) != 0 || eh[5] != 1) continue;
        const bool is64 = eh[4] == 2;
        const uint64_t type = u16(eh + 16);
        const uint64_t phoff = is64 ? u64(eh + 32) : u32(eh + 28);
        const uint64_t phentsize = u16(eh + (is64 ? 54 : 42)), phnum = u16(eh + (is64 ? 56 : 44));
        if ((type != 2 && type != 3) || !phnum || phnum > 64 || phentsize != (is64 ? 56u : 32u) || phoff > 0x1000) continue;
        std::vector<uint8_t> ph(phentsize * phnum);
        if (!peek(m.start + phoff, ph.data(), ph.size())) continue;
        uint64_t lo = ~0ull, hi = 0;
        for (uint64_t i = 0; i < phnum; ++i) {
            const uint8_t* p = ph.data() + i * phentsize;
            if (u32(p) != 1) continue; // PT_LOAD
            const uint64_t vaddr = is64 ? u64(p + 16) : u32(p + 8), memsz = is64 ? u64(p + 40) : u32(p + 20);
            lo = std::min(lo, vaddr);
            hi = std::max(hi, vaddr + memsz);
        }
        if (hi <= lo) continue;
        lo &= ~0xFFFull;
        const uint64_t bias = type == 3 ? m.start - lo : 0;
        if (bias + lo != m.start) continue; // l'en-tête n'est pas au début de l'image
        const uint64_t end = (bias + hi + 0xFFF) & ~0xFFFull;
        bool mapped = false, clash = false;
        for (auto& o : maps) mapped = mapped || (o.start < end && o.end >= end);
        for (auto& o : mods) clash = clash || (o.base < end && o.end() > m.start && !(o.base >= m.start && o.end() <= end));
        if (!mapped || clash) continue;
        mods.erase(std::remove_if(mods.begin(), mods.end(), [&](const ModuleInfo& o) { return o.base >= m.start && o.end() <= end; }),
                   mods.end());
        ModuleInfo mi;
        mi.name = procName + (count++ ? ".mem" + std::to_string(count) : ".mem");
        mi.base = m.start;
        mi.size = end - m.start;
        mods.push_back(std::move(mi));
    }
}

// Images PE sous Wine : quand les sections ne sont pas alignées sur des pages (FileAlignment 0x200, exe sans
// relocations, fréquent avec Delphi), Wine les copie dans une mémoire anonyme ; seule la première page reste
// rattachée au fichier dans /proc/PID/maps. Le module est alors étendu à SizeOfImage, si la suite de l'image
// est couverte par des zones contiguës (anonymes ou du même fichier) et ne chevauche aucun autre module.
void extendPeImages(uint32_t pid, const std::vector<MapLine>& maps, std::vector<ModuleInfo>& mods)
{
    auto peek = [pid](uint64_t address, void* buffer, size_t size) {
        iovec local{buffer, size}, remote{reinterpret_cast<void*>(address), size};
        return ::process_vm_readv(static_cast<pid_t>(pid), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
    };
    for (auto& mi : mods) {
        uint8_t mz[0x40];
        if (!peek(mi.base, mz, sizeof mz) || mz[0] != 'M' || mz[1] != 'Z') continue;
        uint32_t lfanew = 0, sizeOfImage = 0, sig = 0;
        std::memcpy(&lfanew, mz + 0x3C, 4);
        if (lfanew > 0x1000 || !peek(mi.base + lfanew, &sig, 4) || sig != 0x4550) continue;
        // SizeOfImage : à 56 octets du début de l'en-tête optionnel (24 octets après la signature), PE32 et PE32+.
        if (!peek(mi.base + lfanew + 24 + 56, &sizeOfImage, 4) || sizeOfImage <= mi.size || sizeOfImage > (1u << 31)) continue;
        const uint64_t target = (mi.base + sizeOfImage + 0xFFF) & ~0xFFFull;
        uint64_t covered = mi.end();
        for (const auto& m : maps) {
            if (covered >= target) break;
            if (m.end <= covered) continue;
            if (m.start != covered || !(m.path.empty() || m.path == mi.path)) break;
            covered = m.end;
        }
        if (covered < target) continue;
        const bool clash = std::any_of(mods.begin(), mods.end(), [&](const ModuleInfo& o) { return &o != &mi && o.base > mi.base && o.base < target; });
        if (!clash) mi.size = target - mi.base;
    }
}

} // namespace

std::vector<ModuleInfo> Process::platformModules() const
{
    std::vector<ModuleInfo> mods;
    if (!d->pid) return mods;
    std::unordered_map<std::string, size_t> index;
    long last = -1, lastFile = -1;
    bool lastWritable = false;
    const std::vector<MapLine> maps = readMaps(d->pid);
    for (auto& m : maps) {
        bool isFile = !m.path.empty() && m.path[0] == '/' && m.path.rfind("/dev/", 0) != 0;
        if (isFile) {
            auto it = index.find(m.path);
            if (it != index.end() && static_cast<long>(it->second) != lastFile) {
                // Même fichier projeté une seconde fois, plus loin, après un autre fichier (Wine projette ses .nls
                // plusieurs fois) : l'étendre engloberait les modules entre les deux. Les segments d'une même
                // image ne sont jamais séparés par un autre fichier ; cette projection n'est pas rattachée.
                last = -1;
                lastWritable = false;
                continue;
            }
            if (it == index.end() && m.fileOffset == 0 && m.perms[0] == 'r') {
                // Fichier de données projeté (ld.so.cache du chargeur, locale-archive, polices…) : pas une
                // image ELF ni PE, donc pas un module.
                char magic[4] = {};
                iovec local{magic, sizeof magic}, remote{reinterpret_cast<void*>(m.start), sizeof magic};
                if (::process_vm_readv(static_cast<pid_t>(d->pid), &local, 1, &remote, 1, 0) == sizeof magic &&
                    std::memcmp(magic, "\x7f" "ELF", 4) != 0 && std::memcmp(magic, "MZ", 2) != 0) {
                    last = -1;
                    lastWritable = false;
                    continue;
                }
            }
            lastFile = static_cast<long>(it == index.end() ? mods.size() : it->second);
            if (it == index.end()) {
                ModuleInfo mi;
                mi.path = m.path;
                mi.name = baseName(m.path);
                mi.base = m.start;
                mi.size = m.end - m.start;
                index[m.path] = mods.size();
                last = static_cast<long>(mods.size());
                mods.push_back(std::move(mi));
            } else {
                auto& mi = mods[it->second];
                if (m.end > mi.end()) mi.size = m.end - mi.base;
                last = static_cast<long>(it->second);
            }
        } else if (m.path.empty() && last >= 0 && lastWritable && mods[last].end() == m.start && m.perms[0] == 'r' &&
                   m.perms[1] == 'w') {
            // .bss anonyme qui suit directement les données du module : fait partie de ses données statiques.
            // Une seule zone : sous Wine, les réservations anonymes contiguës s'enchaînent sur des Mio.
            mods[last].size = m.end - mods[last].base;
            last = -1;
        } else {
            last = -1;
        }
        lastWritable = isFile && m.perms[1] == 'w';
    }
    extendPeImages(d->pid, maps, mods);
    addMemoryImages(d->pid, d->name, maps, mods);
    return mods;
}

namespace ptraceutil {

namespace {
// Wine (11 et suivants) fait détourner par le noyau les appels système du code Windows : le thread reçoit SIGSYS au lieu
// d'exécuter l'appel. Suspendu le temps des nôtres (noyau 6.4 et suivants ; avant, sans effet).
class DispatchPause {
public:
    explicit DispatchPause(pid_t tid) : tid_(tid)
    {
        on_ = ::ptrace(kGet, tid_, reinterpret_cast<void*>(sizeof config_), &config_) == 0 && config_.mode != 0;
        if (on_) set(tid_, Config{});
    }
    ~DispatchPause()
    {
        if (on_) set(tid_, config_);
    }
    DispatchPause(const DispatchPause&) = delete;
    DispatchPause& operator=(const DispatchPause&) = delete;
    void copyTo(pid_t other) const // un processus cloné démarre sans ce réglage
    {
        if (on_) set(other, config_);
    }

private:
    static constexpr auto kSet = static_cast<__ptrace_request>(0x4210), kGet = static_cast<__ptrace_request>(0x4211);
    struct Config {
        uint64_t mode = 0, selector = 0, offset = 0, length = 0;
    };
    static void set(pid_t tid, Config config) { ::ptrace(kSet, tid, reinterpret_cast<void*>(sizeof config), &config); }
    pid_t tid_;
    Config config_;
    bool on_ = false;
};
} // namespace

uint64_t findSyscallGadget(uint32_t pid, const std::vector<std::pair<uint64_t, uint64_t>>& avoid)
{
    std::vector<uint8_t> buf;
    for (auto& m : readMaps(pid)) {
        if (m.perms[0] != 'r' || m.perms[2] != 'x' || m.path == "[vsyscall]") continue;
        if (std::any_of(avoid.begin(), avoid.end(), [&](const auto& z) { return z.first < m.end && z.second > m.start; })) continue;
        buf.resize(static_cast<size_t>(std::min<uint64_t>(m.end - m.start, 1 << 20)));
        iovec local{buf.data(), buf.size()}, remote{reinterpret_cast<void*>(m.start), buf.size()};
        ssize_t n = ::process_vm_readv(static_cast<pid_t>(pid), &local, 1, &remote, 1, 0);
        for (ssize_t i = 0; i + 1 < n; ++i)
            if (buf[static_cast<size_t>(i)] == 0x0F && buf[static_cast<size_t>(i) + 1] == 0x05)
                return m.start + static_cast<uint64_t>(i);
    }
    return 0;
}

std::optional<uint64_t> syscallOnStoppedThread(pid_t tid, uint64_t gadget, long nr, const std::array<uint64_t, 6>& args,
                                               long* pending)
{
    user_regs_struct saved{}, r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &saved) != 0) return std::nullopt;
    const DispatchPause direct(tid);
    r = saved;
    r.rip = gadget;
    r.cs = 0x33;    // mode 64 bits, même si le thread exécutait du code 32 bits (Wine WoW64)
    r.orig_rax = static_cast<unsigned long long>(-1); // pas de relance d'un appel système interrompu
    r.rax = static_cast<unsigned long long>(nr);
    r.rdi = args[0];
    r.rsi = args[1];
    r.rdx = args[2];
    r.r10 = args[3];
    r.r8 = args[4];
    r.r9 = args[5];
    std::optional<uint64_t> result;
    int st = 0;
    if (::ptrace(PTRACE_SETREGS, tid, nullptr, &r) == 0 && ::ptrace(PTRACE_SINGLESTEP, tid, nullptr, nullptr) == 0) {
        for (;;) {
            if (::waitpid(tid, &st, __WALL) != tid || !WIFSTOPPED(st)) break;
            user_regs_struct after{};
            ::ptrace(PTRACE_GETREGS, tid, nullptr, &after);
            if (WSTOPSIG(st) == SIGTRAP && after.rip == gadget + 2) {
                result = after.rax;
                break;
            }
            // L'instruction syscall n'est plus exécutable : chaque nouvel essai échouerait de la même façon.
            siginfo_t si{};
            if (WSTOPSIG(st) == SIGSEGV && after.rip == gadget && ::ptrace(PTRACE_GETSIGINFO, tid, nullptr, &si) == 0 &&
                si.si_code > 0 && reinterpret_cast<uint64_t>(si.si_addr) == gadget)
                break;
            if (WSTOPSIG(st) != SIGTRAP && (st >> 16) == 0) *pending = WSTOPSIG(st);
            if (after.rip != gadget || ::ptrace(PTRACE_SINGLESTEP, tid, nullptr, nullptr) != 0) break;
        }
    }
    ::ptrace(PTRACE_SETREGS, tid, nullptr, &saved);
    return result;
}

int forkStoppedThread(pid_t tid, uint64_t gadget, int exitSignal, long* pending)
{
    constexpr long kClone = 56;
    user_regs_struct saved{}, r{};
    if (::ptrace(PTRACE_GETREGS, tid, nullptr, &saved) != 0) return 0;
    const DispatchPause direct(tid);
    r = saved;
    r.rip = gadget;
    r.cs = 0x33;
    r.orig_rax = static_cast<unsigned long long>(-1);
    r.rax = kClone;
    r.rdi = static_cast<unsigned long long>(exitSignal);
    r.rsi = r.rdx = r.r10 = r.r8 = 0;
    unsigned long child = 0;
    bool exited = false; // sorti de l'appel système
    if (::ptrace(PTRACE_SETREGS, tid, nullptr, &r) == 0 && ::ptrace(PTRACE_SINGLESTEP, tid, nullptr, nullptr) == 0) {
        int st = 0;
        for (int tries = 0; tries < 100 && !exited; ++tries) {
            if (::waitpid(tid, &st, __WALL) != tid || !WIFSTOPPED(st)) break;
            const int ev = st >> 16;
            if (ev == PTRACE_EVENT_CLONE || ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK) ::ptrace(PTRACE_GETEVENTMSG, tid, nullptr, &child);
            else {
                user_regs_struct after{};
                ::ptrace(PTRACE_GETREGS, tid, nullptr, &after);
                exited = ev == 0 && WSTOPSIG(st) == SIGTRAP && after.rip == gadget + 2;
                if (!exited && ev == 0 && WSTOPSIG(st) != SIGTRAP) *pending = WSTOPSIG(st);
            }
            if (!exited && ::ptrace(PTRACE_SINGLESTEP, tid, nullptr, nullptr) != 0) break;
        }
    }
    saved.orig_rax = exited ? saved.orig_rax : static_cast<unsigned long long>(-1);
    ::ptrace(PTRACE_SETREGS, tid, nullptr, &saved);
    if (!child) return 0;
    int st = 0;
    const pid_t c = static_cast<pid_t>(child);
    if (::waitpid(c, &st, __WALL) != c || !WIFSTOPPED(st)) return 0; // son arrêt initial
    saved.orig_rax = static_cast<unsigned long long>(-1);
    ::ptrace(PTRACE_SETREGS, c, nullptr, &saved);
    direct.copyTo(c);
    return c;
}

bool writeShared(uint32_t pid, uint64_t address, const void* buffer, size_t size, const RemoteSyscall& syscall)
{
    if (!size || address + size < address) return false;
    const uint64_t lo = address & ~0xFFFull, hi = (address + size + 0xFFF) & ~0xFFFull;
    for (const auto& m : readMaps(pid)) {
        if (address < m.start || address >= m.end) continue;
        if (address + size > m.end || m.perms[3] != 's' || m.perms[1] == 'w') return false;
        const uint64_t prot = (m.perms[0] == 'r' ? 1 : 0) | (m.perms[2] == 'x' ? 4 : 0); // PROT_READ, PROT_EXEC
        constexpr long kMprotect = 10;
        auto r = syscall(kMprotect, {lo, hi - lo, prot | 2 /* PROT_WRITE */, 0, 0, 0});
        if (!r || *r != 0) return false; // memfd scellé, fichier ouvert en lecture seule…
        iovec local{const_cast<void*>(buffer), size}, remote{reinterpret_cast<void*>(address), size};
        const bool ok = ::process_vm_writev(static_cast<pid_t>(pid), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(size);
        syscall(kMprotect, {lo, hi - lo, prot, 0, 0, 0});
        return ok;
    }
    return false;
}

} // namespace ptraceutil

namespace {

// Exécute un appel système dans le processus (thread principal) : ses registres sont sauvegardés,
// rip pointe sur une instruction « syscall » existante, un pas unique l'exécute, puis tout est
// restauré. Le thread reprend ensuite normalement (un appel système interrompu est relancé).
std::optional<uint64_t> remoteSyscall(pid_t pid, long nr, const std::array<uint64_t, 6>& args, std::string* error)
{
    const uint64_t gadget = ptraceutil::findSyscallGadget(static_cast<uint32_t>(pid));
    if (!gadget) {
        *error = T("aucune instruction syscall trouvée dans le processus");
        return std::nullopt;
    }
    if (::ptrace(PTRACE_SEIZE, pid, nullptr, nullptr) != 0) {
        *error = std::string(T("ptrace impossible : ")) + std::strerror(errno) +
                 T(" (une surveillance « Qu'est-ce qui écrit » est-elle active ?)");
        return std::nullopt;
    }
    int st = 0;
    long pending = 0; // signal reçu pendant l'opération, renvoyé au détachement
    ::ptrace(PTRACE_INTERRUPT, pid, nullptr, nullptr);
    for (;;) {
        if (::waitpid(pid, &st, __WALL) != pid || !WIFSTOPPED(st)) {
            *error = T("le processus ne s'est pas arrêté");
            ::ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            return std::nullopt;
        }
        if ((st >> 16) == PTRACE_EVENT_STOP) break;
        pending = WSTOPSIG(st);
        ::ptrace(PTRACE_CONT, pid, nullptr, nullptr); // l'arrêt demandé arrive ensuite
    }
    auto result = ptraceutil::syscallOnStoppedThread(pid, gadget, nr, args, &pending);
    ::ptrace(PTRACE_DETACH, pid, nullptr, reinterpret_cast<void*>(pending));
    if (!result) *error = T("échec de l'appel système dans le processus");
    return result;
}

// Débogueur attaché : c'est lui qui trace le processus, l'appel passe par lui.
std::optional<uint64_t> syscallIn(uint32_t pid, long nr, const std::array<uint64_t, 6>& args, std::string* error)
{
    if (auto* hooks = debugHooksFor(pid)) return hooks->remoteSyscall(nr, args, error);
    return remoteSyscall(static_cast<pid_t>(pid), nr, args, error);
}

} // namespace

std::optional<uint64_t> Process::allocate(size_t size, uint64_t nearAddress)
{
    if (!d->opened || size == 0) return std::nullopt;
    if (!linuxElfIs64(d->pid).value_or(false)) {
        d->setError(T("Allocation impossible : processus Linux 32 bits non pris en charge."));
        return std::nullopt;
    }
    const uint64_t len = (size + 0xFFF) & ~0xFFFull;
    std::vector<MemoryRegion> used;
    for (auto& m : readMaps(d->pid)) {
        MemoryRegion r;
        r.base = m.start;
        r.size = m.end - m.start;
        used.push_back(r);
    }
    const uint64_t highest = d->is64 ? 0x7FFFFFFF0000ull : 0xFFFF0000ull;
    auto candidates = nearAddress ? allocationCandidates(used, len, nearAddress, 0x10000, 0x10000, highest) : std::vector<uint64_t>{};
    candidates.push_back(0); // en dernier recours : n'importe où
    constexpr long kMmap = 9;
    constexpr uint64_t kProt = 7;          // PROT_READ | PROT_WRITE | PROT_EXEC
    constexpr uint64_t kFlags = 0x22;      // MAP_PRIVATE | MAP_ANONYMOUS
    constexpr uint64_t kNoReplace = 0x100000; // MAP_FIXED_NOREPLACE
    std::string err;
    for (uint64_t c : candidates) {
        uint64_t flags = kFlags | (c ? kNoReplace : 0) | (!c && !d->is64 ? 0x40 /* MAP_32BIT */ : 0);
        auto r = syscallIn(d->pid, kMmap, {c, len, kProt, flags, ~0ull, 0}, &err);
        if (!r) break; // ptrace refusé : inutile d'essayer d'autres adresses
        if (static_cast<int64_t>(*r) < 0 && static_cast<int64_t>(*r) > -4096) continue;
        if (c && *r != c) { // noyau ancien sans MAP_FIXED_NOREPLACE : adresse prise comme simple indice
            if ((*r > nearAddress ? *r - nearAddress : nearAddress - *r) > 0x7FF00000ull) {
                syscallIn(d->pid, 11, {*r, len, 0, 0, 0, 0}, &err);
                continue;
            }
        }
        return *r;
    }
    d->setError(err.empty() ? std::string(T("Allocation impossible dans le processus.")) : err);
    return std::nullopt;
}

std::optional<uint64_t> Process::callFunction(uint64_t function, const std::array<uint64_t, 6>& args,
                                              std::string* error)
{
    auto fail = [&](const std::string& e) -> std::optional<uint64_t> {
        if (error) *error = e;
        return std::nullopt;
    };
    if (!d->opened) return fail(T("Aucun processus ouvert."));
    if (!d->is64) return fail(T("Appel de fonction à distance : jeux 64 bits uniquement."));
    if (debugHooksFor(d->pid)) return fail(T("Détachez d'abord le débogueur intégré."));
    const pid_t pid = static_cast<pid_t>(d->pid);
    if (::ptrace(PTRACE_SEIZE, pid, nullptr, nullptr) != 0)
        return fail(std::string(T("ptrace impossible : ")) + std::strerror(errno) +
                    T(" (une surveillance « Qu'est-ce qui écrit » est-elle active ?)"));
    int st = 0;
    long pending = 0;
    ::ptrace(PTRACE_INTERRUPT, pid, nullptr, nullptr);
    for (;;) {
        if (::waitpid(pid, &st, __WALL) != pid || !WIFSTOPPED(st)) {
            ::ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
            return fail(T("le processus ne s'est pas arrêté"));
        }
        if ((st >> 16) == PTRACE_EVENT_STOP) break;
        pending = WSTOPSIG(st);
        ::ptrace(PTRACE_CONT, pid, nullptr, nullptr);
    }
    user_regs_struct saved{}, r{};
    ::ptrace(PTRACE_GETREGS, pid, nullptr, &saved);
    r = saved;
    // Pile : sous la zone rouge, alignée sur 16 ; adresse de retour 0 (le retour provoque un SIGSEGV attendu).
    uint64_t sp = ((saved.rsp - 0x800) & ~0xFull) - 8;
    ::ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(sp), nullptr);
    r.rsp = sp;
    r.rip = function;
    r.rax = 0;
    r.orig_rax = static_cast<unsigned long long>(-1); // pas de relance d'un appel système interrompu
    r.rdi = args[0];
    r.rsi = args[1];
    r.rdx = args[2];
    r.rcx = args[3];
    r.r8 = args[4];
    r.r9 = args[5];
    std::optional<uint64_t> result;
    std::string err = T("la fonction n'est pas revenue");
    if (::ptrace(PTRACE_SETREGS, pid, nullptr, &r) == 0 && ::ptrace(PTRACE_CONT, pid, nullptr, nullptr) == 0) {
        for (int tries = 0; tries < 1000;) {
            const pid_t w = ::waitpid(pid, &st, __WALL | WNOHANG);
            if (w == 0) {
                ::usleep(10000);
                ++tries;
                continue;
            }
            if (w != pid || !WIFSTOPPED(st)) {
                err = T("le processus s'est terminé pendant l'appel");
                break;
            }
            const int sig = WSTOPSIG(st), ev = st >> 16;
            user_regs_struct now{};
            ::ptrace(PTRACE_GETREGS, pid, nullptr, &now);
            if (ev == 0 && sig == SIGSEGV && now.rip == 0) {
                result = now.rax;
                break;
            }
            if (ev == 0 && sig == SIGSEGV) {
                err = T("la fonction a planté (SIGSEGV)");
                break;
            }
            if (ev == 0 && sig != SIGSTOP && sig != SIGTRAP) pending = sig; // remis au détachement
            ::ptrace(PTRACE_CONT, pid, nullptr, nullptr);
        }
    }
    if (!result) {
        // Pas revenue à temps : on l'interrompt avant de restaurer les registres.
        ::ptrace(PTRACE_INTERRUPT, pid, nullptr, nullptr);
        for (int i = 0; i < 100 && ::waitpid(pid, &st, __WALL | WNOHANG) == 0; ++i) ::usleep(10000);
    }
    ::ptrace(PTRACE_SETREGS, pid, nullptr, &saved);
    ::ptrace(PTRACE_DETACH, pid, nullptr, reinterpret_cast<void*>(pending));
    if (!result) return fail(err);
    return result;
}

bool Process::release(uint64_t address, size_t size)
{
    if (!d->opened || !address) return false;
    std::string err;
    const uint64_t len = (size + 0xFFF) & ~0xFFFull;
    auto r = syscallIn(d->pid, 11 /* munmap */, {address, len, 0, 0, 0, 0}, &err);
    if (!r || *r != 0) {
        d->setError(err.empty() ? std::string(T("Libération impossible.")) : err);
        return false;
    }
    return true;
}

bool Process::suspend()
{
    if (!d->opened) return false;
    if (::kill(static_cast<pid_t>(d->pid), SIGSTOP) != 0) return false;
    d->suspended = true;
    return true;
}

bool Process::resume()
{
    if (!d->pid) return false;
    if (::kill(static_cast<pid_t>(d->pid), SIGCONT) != 0) return false;
    d->suspended = false;
    return true;
}

} // namespace cm

#endif
