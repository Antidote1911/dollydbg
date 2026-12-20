#include "lab.hpp"

#include "debugger.hpp"
#include "disasm.hpp"
#include "i18n.hpp"
#include "process_impl.hpp"
#include "syscalls.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <unordered_map>

#ifndef _WIN32
#include <cerrno>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <linux/audit.h>
#include <sstream>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace cm {

#ifdef _WIN32

std::unique_ptr<Lab> Lab::create(DebugSession& session, std::string* error)
{
    session.forkStopped(error);
    return nullptr;
}
Lab::~Lab() = default;
bool Lab::prepare(std::string*) { return false; }
LabOutcome Lab::run(const LabRun&) { return {}; }
bool Lab::read(uint64_t, void*, size_t) const { return false; }
bool Lab::readStep(uint64_t, void*, size_t) const { return false; }
std::optional<std::array<uint8_t, 16>> Lab::vectorStep(int) const { return std::nullopt; }

#else

namespace {

constexpr size_t kStack = 1 << 20;
constexpr size_t kArena = 0x1000 + 2 * Lab::kBuffer + kStack;

bool readMemory(pid_t pid, uint64_t address, void* out, size_t n)
{
    iovec local{out, n}, remote{reinterpret_cast<void*>(address), n};
    return ::process_vm_readv(pid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

// Registre général par famille (ordre de registerValue).
unsigned long long* generalRegister(user_regs_struct& r, uint8_t family)
{
    unsigned long long* const all[] = {&r.rax, &r.rbx, &r.rcx, &r.rdx, &r.rsi, &r.rdi, &r.rbp, &r.rsp,
                                       &r.r8,  &r.r9,  &r.r10, &r.r11, &r.r12, &r.r13, &r.r14, &r.r15};
    return family < 16 ? all[family] : nullptr;
}

bool writeMemory(pid_t pid, uint64_t address, const void* data, size_t n)
{
    if (!n) return true;
    iovec local{const_cast<void*>(data), n}, remote{reinterpret_cast<void*>(address), n};
    if (::process_vm_writev(pid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n)) return true;
    // Code ou données constantes : ptrace écrit malgré les droits (dans la copie privée du double).
    const auto* bytes = static_cast<const uint8_t*>(data);
    for (uint64_t word = address & ~7ull; word < address + n; word += 8) {
        errno = 0;
        long v = ::ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void*>(word), nullptr);
        if (errno) return false;
        for (uint64_t i = 0; i < 8; ++i)
            if (word + i >= address && word + i < address + n) reinterpret_cast<uint8_t*>(&v)[i] = bytes[word + i - address];
        if (::ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void*>(word), reinterpret_cast<void*>(v)) != 0) return false;
    }
    return true;
}

// Appels système sans effet hors du double : mémoire privée, horloges, identité.
bool harmless64(long nr, uint64_t mapFlags)
{
    switch (nr) {
    case SYS_brk:
    case SYS_munmap:
    case SYS_mprotect:
    case SYS_mremap:
    case SYS_madvise:
    case SYS_rt_sigprocmask:
    case SYS_sched_yield:
    case SYS_getpid:
    case SYS_gettid:
    case SYS_getuid:
    case SYS_geteuid:
    case SYS_clock_gettime:
    case SYS_gettimeofday:
    case SYS_time:
    case SYS_getrandom:
    case SYS_futex: return true;
    // Une projection de fichier partagée écrirait dans le fichier.
    case SYS_mmap: return (mapFlags & MAP_PRIVATE) != 0;
    default: return false;
    }
}

// Les mêmes, numérotés pour i386.
bool harmless32(long nr, uint64_t mapFlags)
{
    switch (nr) {
    case 45:  // brk
    case 91:  // munmap
    case 125: // mprotect
    case 163: // mremap
    case 219: // madvise
    case 175: // rt_sigprocmask
    case 158: // sched_yield
    case 20:  // getpid
    case 224: // gettid
    case 24:  // getuid
    case 49:  // geteuid
    case 199: // getuid32
    case 201: // geteuid32
    case 265: // clock_gettime
    case 403: // clock_gettime64
    case 78:  // gettimeofday
    case 13:  // time
    case 355: // getrandom
    case 240: // futex
    case 422: // futex_time64
        return true;
    case 192: return (mapFlags & MAP_PRIVATE) != 0; // mmap2
    default: return false;
    }
}

// Appel système sur le point d'être exécuté. Le mode du code ne suffit pas : « int 0x80 » depuis du code 64 bits
// numérote comme i386.
struct Entering {
    long nr = -1;
    bool i386 = false, harmless = false;
};
Entering entering(pid_t pid, const user_regs_struct& r)
{
    Entering e{static_cast<long>(r.orig_rax), r.cs == 0x23, false};
    uint64_t mapFlags = e.i386 ? r.rsi : r.r10;
    __ptrace_syscall_info info{};
    if (::ptrace(PTRACE_GET_SYSCALL_INFO, pid, reinterpret_cast<void*>(sizeof info), &info) > 0 && info.op == PTRACE_SYSCALL_INFO_ENTRY) {
        e.nr = static_cast<long>(info.entry.nr);
        e.i386 = info.arch == AUDIT_ARCH_I386;
        mapFlags = info.entry.args[3];
    }
    e.harmless = e.i386 ? harmless32(e.nr, mapFlags) : harmless64(e.nr, mapFlags);
    return e;
}

CpuRegisters toRegisters(const user_regs_struct& r)
{
    return CpuRegisters{r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10,
                        r.r11, r.r12, r.r13, r.r14, r.r15, r.rip, r.eflags, r.cs, r.fs_base, r.gs_base};
}

// Place pour 'size' octets dans l'espace d'un programme 32 bits (0 : aucune), au milieu de la plus grande zone libre.
// Wine réserve d'avance les 4 Gio, sans accès : une grande zone réservée convient aussi, et son milieu est loin des
// prochaines allocations. MAP_32BIT ne suffirait pas, il ne cherche que sous 2 Gio.
uint64_t roomBelow4G(pid_t pid, uint64_t size)
{
    constexpr uint64_t kTop = 0xFFFF0000, kReserve = 64 << 20;
    uint64_t best = 0, room = 0, end = 0x10000; // fin de la zone précédente
    auto consider = [&](uint64_t from, uint64_t to, uint64_t least) {
        to = std::min(to, kTop);
        if (to < from + least || to - from <= room) return;
        room = to - from;
        best = (from + (room - size) / 2) & ~0xFFFull;
    };
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long b = 0, e = 0, inode = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %4s %*s %*s %llu", &b, &e, perms, &inode) != 4) continue;
        consider(end, b, size);
        if (!std::strcmp(perms, "---p") && !inode) consider(b, e, kReserve);
        end = std::max<uint64_t>(end, e);
    }
    consider(end, kTop, size);
    return best;
}

// Pages modifiées par le double 'pid' : celles que la copie sur écriture lui a données en propre, comparées au modèle.
void changedPages(pid_t pid, pid_t model, const LabRun& run, const std::vector<uint64_t>& traps, uint64_t callStackTop, LabOutcome& out)
{
    constexpr uint64_t kPage = 4096, kLargest = 16ull << 30; // au-delà : réserve presque vide, trop longue à parcourir
    constexpr uint64_t kPresent = 1ull << 63, kSwapped = 1ull << 62, kExclusive = 1ull << 56;
    constexpr size_t kMost = 4096;
    const int map = ::open(("/proc/" + std::to_string(pid) + "/pagemap").c_str(), O_RDONLY | O_CLOEXEC);
    if (map < 0) {
        out.pagesCut = true;
        return;
    }
    // Zone « rseq » du thread : le noyau y écrit le numéro du processeur, le programme n'y est pour rien.
    struct {
        uint64_t address;
        uint32_t size, signature, flags, pad;
    } rseq{};
    constexpr int kGetRseq = 0x420F; // PTRACE_GET_RSEQ_CONFIGURATION, absent des anciens en-têtes
    if (::ptrace(static_cast<__ptrace_request>(kGetRseq), model, reinterpret_cast<void*>(sizeof rseq), &rseq) <= 0) rseq = {};
    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    std::vector<uint64_t> entries(4096);
    while (std::getline(maps, line)) {
        unsigned long long b = 0, e = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %4s", &b, &e, perms) != 3) continue;
        out.mapped.push_back({b, e});
        if (out.pages.size() >= kMost || perms[1] != 'w' || perms[3] != 'p') continue;
        // Lors d'un appel isolé, toute la pile de l'appel est jetable, arguments et adresse de retour compris.
        const uint64_t sp = callStackTop ? callStackTop : out.registers[7];
        if (sp >= b && sp < e) {
            out.freedBegin = b;
            out.freedEnd = sp;
        }
        if (e - b > kLargest) {
            out.pagesCut = true;
            continue;
        }
        for (uint64_t at = b; at < e && out.pages.size() < kMost;) {
            const size_t want = std::min<uint64_t>(entries.size(), (e - at) / kPage);
            const ssize_t got = ::pread(map, entries.data(), want * 8, static_cast<off_t>(at / kPage * 8));
            if (got < 8) break;
            const size_t n = static_cast<size_t>(got) / 8;
            for (size_t i = 0; i < n && out.pages.size() < kMost; ++i) {
                if (!(entries[i] & kSwapped) && (entries[i] & (kPresent | kExclusive)) != (kPresent | kExclusive)) continue;
                LabPage page{at + i * kPage, std::vector<uint8_t>(kPage), std::vector<uint8_t>(kPage)};
                if (!readMemory(pid, page.address, page.after.data(), kPage)) continue;
                // Zone allouée pendant l'essai : absente du modèle, elle naît remplie de zéros.
                if (!readMemory(model, page.address, page.before.data(), kPage)) std::fill(page.before.begin(), page.before.end(), uint8_t(0));
                auto overlay = [&](uint64_t a, uint8_t v) {
                    if (a >= page.address && a < page.address + kPage) page.before[a - page.address] = v;
                };
                // Un texte peut occuper plusieurs pages. Ne parcourir que sa partie sur cette page.
                for (const auto& w : run.writes) {
                    const uint64_t start = std::max(w.address, page.address);
                    const size_t src = start - w.address, dst = start - page.address;
                    if (src < w.bytes.size() && dst < kPage)
                        std::copy_n(w.bytes.begin() + src, std::min(w.bytes.size() - src, page.before.size() - dst), page.before.begin() + dst);
                }
                for (const uint64_t t : traps) overlay(t, 0xCC);
                for (uint64_t k = 0; rseq.address && k < rseq.size; ++k)
                    if (const uint64_t own = rseq.address + k; own >= page.address && own < page.address + kPage) page.before[own - page.address] = page.after[own - page.address];
                if (page.before != page.after) out.pages.push_back(std::move(page));
            }
            at += n * kPage;
        }
    }
    ::close(map);
    if (out.pages.size() >= kMost) out.pagesCut = true;
}

void killDouble(pid_t pid)
{
    ::kill(pid, SIGKILL);
    int st = 0;
    while (::waitpid(pid, &st, __WALL) == pid && WIFSTOPPED(st)) {}
}

} // namespace

std::unique_ptr<Lab> Lab::create(DebugSession& session, std::string* error)
{
    const uint64_t id = session.sessionId();
    const uint32_t pid = session.forkStopped(error);
    if (!pid) return nullptr;
    auto lab = std::unique_ptr<Lab>(new Lab(session, pid));
    lab->sessionId_ = id;
    if (!lab->prepare(error)) return nullptr;
    return lab;
}

Lab::~Lab()
{
    if (pid_)
        session_.onTracer([this] {
            if (session_.sessionId() == sessionId_) session_.dropFork(pid_);
        });
}

bool Lab::prepare(std::string* error)
{
    bool ok = false;
    session_.onTracer([&] {
        const pid_t pid = static_cast<pid_t>(pid_);
        user_regs_struct regs{};
        if (::ptrace(PTRACE_GETREGS, pid, nullptr, &regs) != 0) return;
        is64_ = regs.cs == 0x33;
        gadget_ = ptraceutil::findSyscallGadget(pid_);
        if (!gadget_) return;
        auto call = [&](long nr, std::array<uint64_t, 6> args) -> std::optional<uint64_t> {
            long pending = 0;
            const auto r = ptraceutil::syscallOnStoppedThread(pid, gadget_, nr, args, &pending);
            return r && *r < static_cast<uint64_t>(-4096) ? r : std::nullopt;
        };
        const uint64_t low = is64_ ? 0 : roomBelow4G(pid, kArena), fixed = low ? MAP_FIXED : 0;
        if (!is64_ && !low) return;
        const auto arena = call(SYS_mmap, {low, kArena, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | fixed, ~0ull, 0});
        if (!arena) return;
        arena_ = *arena;
        // Les doubles du modèle meurent par milliers : ignorer SIGCHLD évite d'accumuler des zombies.
        const uint64_t ignore[4] = {1 /* SIG_IGN */, 0, 0, 0};
        if (!writeMemory(pid, output(), ignore, sizeof ignore) || !call(SYS_rt_sigaction, {SIGCHLD, output(), 0, 8, 0, 0})) return;
        const uint64_t zero[4] = {};
        writeMemory(pid, output(), zero, sizeof zero);
        // Les zones partagées ne sont pas copiées par le clonage : un double y écrirait pour de bon.
        std::ifstream maps("/proc/" + std::to_string(pid_) + "/maps");
        std::string line;
        while (std::getline(maps, line)) {
            unsigned long long b = 0, e = 0;
            char perms[5] = {};
            if (std::sscanf(line.c_str(), "%llx-%llx %4s", &b, &e, perms) != 3 || perms[3] != 's' || perms[1] != 'w') continue;
            const uint64_t prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[2] == 'x' ? PROT_EXEC : 0);
            if (!call(SYS_mprotect, {b, e - b, prot, 0, 0, 0})) return;
            shared_.push_back({b, e});
        }
        if (!call(SYS_mprotect, {arena_, 0x1000, PROT_NONE, 0, 0, 0})) return;
        ok = true;
    });
    if (!ok && error) *error = T("Impossible de préparer le double du programme.");
    return ok;
}

bool Lab::read(uint64_t address, void* out, size_t n) const { return readMemory(static_cast<pid_t>(pid_), address, out, n); }
bool Lab::readStep(uint64_t address, void* out, size_t n) const { return running_ && readMemory(static_cast<pid_t>(running_), address, out, n); }
std::optional<std::array<uint8_t, 16>> Lab::vectorStep(int index) const
{
    user_fpregs_struct f{};
    if (!running_ || index < 0 || index > 15 || ::ptrace(PTRACE_GETFPREGS, static_cast<pid_t>(running_), nullptr, &f) != 0) return std::nullopt;
    std::array<uint8_t, 16> out;
    std::memcpy(out.data(), reinterpret_cast<const uint8_t*>(f.xmm_space) + index * 16, 16);
    return out;
}

LabOutcome Lab::run(const LabRun& run)
{
    LabOutcome out;
    if (session_.sessionId() != sessionId_) return out;
    ++runs_;
    session_.onTracer([&] {
        if (session_.sessionId() != sessionId_) return; // fermée entre-temps : le modèle est mort avec elle
        using Clock = std::chrono::steady_clock;
        long pending = 0;
        const pid_t c = ptraceutil::forkStoppedThread(static_cast<pid_t>(pid_), gadget_, SIGCHLD, &pending);
        if (!c) return;
        struct Kill {
            pid_t pid;
            uint32_t& running;
            ~Kill()
            {
                running = 0;
                killDouble(pid);
            }
        } const cleanup{c, running_};
        running_ = static_cast<uint32_t>(c);

        user_regs_struct r{};
        if (::ptrace(PTRACE_GETREGS, c, nullptr, &r) != 0) return;
        for (const auto& w : run.writes)
            if (!writeMemory(c, w.address, w.bytes.data(), w.bytes.size())) return;
        uint64_t stop = run.until;
        const uint64_t other = run.call ? 0 : run.orUntil;
        std::vector<uint64_t> traps; // int3 posés à l'arrivée
        auto trap = [&](uint64_t at) {
            const uint8_t int3 = 0xCC;
            if (!at || !writeMemory(c, at, &int3, 1)) return false;
            traps.push_back(at);
            return true;
        };
        const size_t word = is64_ ? 8 : 4;
        uint64_t callStackTop = 0;
        if (run.call) {
            const auto& args = run.call->args;
            const bool win = run.call->abi == LabAbi::Windows;
            // Pile à part pour Linux ; sous Windows, __chkstk la compare aux limites du thread : la vraie sert.
            uint64_t sp = win ? (r.rsp - 0x2000) & ~0xFull : arena_ + kArena - 0x100;
            callStackTop = sp;
            unsigned long long* const sysv[] = {&r.rdi, &r.rsi, &r.rdx, &r.rcx, &r.r8, &r.r9};
            unsigned long long* const ms[] = {&r.rcx, &r.rdx, &r.r8, &r.r9};
            std::vector<uint8_t> known; // 32 bits : registres que la fonction lit d'emblée
            if (!is64_ && !stackOnly_) {
                auto [it, fresh] = registerArguments_.try_emplace(run.call->function);
                if (fresh) it->second = labRegisterArguments(*this, run.call->function);
                known = it->second;
            }
            const size_t inRegs = !is64_ ? known.size() : win ? 4 : 6;
            r.rax = 0; // fonctions à nombre variable d'arguments : aucun registre vectoriel
            std::vector<uint64_t> frame{arena_}; // adresse de retour : la page inaccessible
            if (win && is64_) frame.resize(5);   // et les 32 octets réservés aux arguments
            for (size_t i = 0; i < std::max(args.size(), inRegs); ++i) {
                const uint64_t v = i < args.size() ? args[i] : 0;
                if (i < inRegs) *(!is64_ ? generalRegister(r, known[i]) : win ? ms[i] : sysv[i]) = is64_ ? v : static_cast<uint32_t>(v);
                else frame.push_back(v);
            }
            sp = ((sp - frame.size() * word) & ~0xFull) - word; // alignée sur 16 avant l'appel
            std::vector<uint8_t> raw(frame.size() * word);
            for (size_t i = 0; i < frame.size(); ++i) std::memcpy(raw.data() + i * word, &frame[i], word);
            if (!writeMemory(c, sp, raw.data(), raw.size())) return;
            r.rsp = sp;
            r.rip = run.call->function;
            r.eflags &= ~0x500ull; // sens direct, pas de pas à pas
            stop = arena_;
        } else {
            if (!stop) return;
            for (const auto& [family, value] : run.registers)
                if (auto* reg = generalRegister(r, family)) *reg = is64_ ? value : static_cast<uint32_t>(value);
            if (!run.onStep) {
                if (!trap(stop)) return;
                trap(other);
            }
        }
        r.orig_rax = ~0ull;
        ::ptrace(PTRACE_SETREGS, c, nullptr, &r);

        bool stepping = static_cast<bool>(run.onStep), inCall = false;
        const auto start = Clock::now();
        const auto limit = start + std::chrono::milliseconds(stepping ? run.limits.traceMilliseconds : run.limits.milliseconds);
        if (stepping && !run.onStep(toRegisters(r))) stepping = false;
        uint64_t resumeAt = 0; // appel exécuté d'un trait : son adresse de retour…
        uint64_t resumeSp = 0;
        uint8_t resumeByte = 0; // … et l'octet que l'int3 y remplace
        bool armed = !run.onStep || run.call; // int3 posé à l'arrivée (inutile si la page de retour est inaccessible)
        for (;;) {
            if (!stepping && !armed && !resumeAt) {
                trap(stop);
                trap(other);
                armed = true;
            }
            if (::ptrace(stepping ? PTRACE_SYSEMU_SINGLESTEP : PTRACE_SYSCALL, c, nullptr, nullptr) != 0) return;
            int st = 0;
            pid_t w = 0;
            if (stepping) {
                w = ::waitpid(c, &st, __WALL);
                if (++out.steps > run.limits.steps || ((out.steps & 255) == 0 && Clock::now() > limit)) {
                    out.end = LabEnd::Timeout;
                    break;
                }
            } else {
                for (int spins = 0; (w = ::waitpid(c, &st, __WALL | WNOHANG)) == 0; ++spins) {
                    if (Clock::now() > limit) break;
                    if (spins > 200) ::usleep(50);
                }
                if (w == 0) {
                    out.end = LabEnd::Timeout;
                    if (run.changes) changedPages(c, static_cast<pid_t>(pid_), run, traps, callStackTop, out);
                    return;
                }
            }
            if (w != c || !WIFSTOPPED(st)) return;
            if (::ptrace(PTRACE_GETREGS, c, nullptr, &r) != 0) return;
            const int sig = WSTOPSIG(st);
            if (sig == (SIGTRAP | 0x80)) {
                if (inCall) { // sortie d'un appel permis
                    inCall = false;
                    continue;
                }
                if (const Entering e = entering(c, r); !e.harmless) {
                    out.end = LabEnd::Blocked;
                    out.syscall = e.nr;
                    out.syscallName = e.i386 ? syscallNameI386(e.nr) : syscallName(e.nr);
                    out.fault = r.rip - 2;
                    break;
                }
                if (!stepping) {
                    inCall = true;
                    continue;
                }
                // SYSEMU l'a sauté : le refaire pour de bon.
                r.rip -= 2;
                r.rax = r.orig_rax;
                r.orig_rax = ~0ull;
                ::ptrace(PTRACE_SETREGS, c, nullptr, &r);
                if (::ptrace(PTRACE_SINGLESTEP, c, nullptr, nullptr) != 0 || ::waitpid(c, &st, __WALL) != c || !WIFSTOPPED(st)) return;
                ::ptrace(PTRACE_GETREGS, c, nullptr, &r);
                if (!run.onStep(toRegisters(r))) stepping = false;
                continue;
            }
            if (resumeAt && sig == SIGTRAP && r.rip == resumeAt + 1) {
                writeMemory(c, resumeAt, &resumeByte, 1);
                r.rip = resumeAt;
                r.orig_rax = ~0ull;
                ::ptrace(PTRACE_SETREGS, c, nullptr, &r);
                if (r.rsp < resumeSp) { // retour d'un appel récursif plus profond : franchir l'instruction, puis réarmer
                    if (::ptrace(PTRACE_SINGLESTEP, c, nullptr, nullptr) != 0 || ::waitpid(c, &st, __WALL) != c || !WIFSTOPPED(st)) return;
                    const uint8_t int3 = 0xCC;
                    writeMemory(c, resumeAt, &int3, 1);
                    continue;
                }
                resumeAt = 0;
                stepping = true;
                if (!run.call && (r.rip == stop || (other && r.rip == other))) {
                    out.end = LabEnd::Returned;
                    break;
                }
                if (!run.onStep(toRegisters(r))) stepping = false;
                continue;
            }
            const uint64_t here = run.call || stepping ? r.rip : sig == SIGTRAP ? r.rip - 1 : 0; // l'int3 est déjà franchi
            if (here && (here == stop || (other && here == other))) {
                r.rip = here;
                out.end = LabEnd::Returned;
                break;
            }
            if (sig != SIGTRAP || !stepping) {
                siginfo_t si{};
                ::ptrace(PTRACE_GETSIGINFO, c, nullptr, &si);
                out.end = LabEnd::Crashed;
                out.signal = sig;
                out.fault = sig == SIGSEGV || sig == SIGBUS ? reinterpret_cast<uint64_t>(si.si_addr) : r.rip;
                for (const auto& [b, e] : shared_)
                    if (sig == SIGSEGV && out.fault >= b && out.fault < e) out.end = LabEnd::Shared;
                break;
            }
            if (run.stepEnd && (r.rip < run.stepBegin || r.rip >= run.stepEnd)) {
                uint64_t back = 0;
                if (readMemory(c, r.rsp, &back, r.cs == 0x33 ? 8 : 4) && back >= run.stepBegin && back < run.stepEnd && readMemory(c, back, &resumeByte, 1)) {
                    const uint8_t int3 = 0xCC;
                    if (!writeMemory(c, back, &int3, 1)) return;
                    resumeAt = back;
                    resumeSp = r.rsp + (r.cs == 0x33 ? 8 : 4);
                    stepping = false;
                }
                continue;
            }
            if (!run.onStep(toRegisters(r))) stepping = false;
        }
        out.result = is64_ ? r.rax : static_cast<uint32_t>(r.rax);
        out.pc = r.rip;
        for (uint8_t f = 0; f < 16; ++f) out.registers[f] = is64_ ? *generalRegister(r, f) : static_cast<uint32_t>(*generalRegister(r, f));
        if (run.changes) changedPages(c, static_cast<pid_t>(pid_), run, traps, callStackTop, out);
        for (const auto& [address, size] : run.read) {
            out.memory.emplace_back(size);
            if (!readMemory(c, address, out.memory.back().data(), size)) out.memory.back().clear();
        }
        if (run.readResult && out.end == LabEnd::Returned) {
            out.resultMemory.resize(run.readResult);
            if (!readMemory(c, out.result, out.resultMemory.data(), run.readResult)) out.resultMemory.clear();
        }
    });
    return out;
}

#endif

// ====================================================================== arguments en registres (32 bits)

namespace {

// Registres (bits des familles) lus avant d'être écrits, sur tous les chemins depuis 'start' où 'fresh' ne l'est pas encore.
uint64_t readFirst(const Lab& lab, uint64_t start, uint64_t fresh, int depth)
{
    constexpr uint64_t kVolatile = 1 << 0 | 1 << 2 | 1 << 3; // eax, ecx, edx : perdus après un appel
    uint64_t found = 0;
    std::vector<std::pair<uint64_t, uint64_t>> paths{{start, fresh}};
    std::map<uint64_t, uint64_t> seen; // adresse : registres pas encore écrits lors des passages précédents
    for (int budget = 600; !paths.empty() && budget > 0;) {
        auto [at, left] = paths.back();
        paths.pop_back();
        while ((left &= ~found) && budget-- > 0) {
            uint64_t& before = seen[at];
            if (!(left & ~before)) break;
            before |= left;
            uint8_t code[15];
            size_t n = sizeof code;
            while (n && !lab.read(at, code, n)) --n;
            const auto list = disassemble(code, n, at, false, 1);
            if (list.empty()) break;
            const Instruction& ins = list[0];
            const RegAccess access = registerAccess(code, n, at, false);
            const auto comma = ins.operands.find(", ");
            const std::string first = ins.operands.substr(0, comma), second = comma == std::string::npos ? "" : ins.operands.substr(comma + 2);
            // Résultat indépendant de l'ancienne valeur : sbb r, r ; or r, -1 ; and r, 0.
            const bool constant = access.clears || (ins.mnemonic == "sbb" && first == second) ||
                                  (!ins.mem.present && ins.imm && ((ins.mnemonic == "or" && static_cast<int32_t>(*ins.imm) == -1) || (ins.mnemonic == "and" && !*ins.imm)));
            // « push ecx » : sauvegarde, ou place pour une variable locale (Visual C++).
            const bool saved = ins.mnemonic == "push" && !ins.mem.present;
            if (!constant && !saved) found |= access.read & left;
            left &= ~access.written;
            if (ins.isRet || (ins.isJump && !ins.target)) break;
            if (ins.isCall) {
                if (ins.target && depth > 0 && *ins.target != ins.end()) found |= readFirst(lab, *ins.target, left & kVolatile, depth - 1);
                left &= ~kVolatile;
            }
            if (ins.isJump) {
                if (ins.conditional) paths.push_back({ins.end(), left});
                at = *ins.target;
            } else {
                at = ins.end();
            }
        }
    }
    return found & fresh;
}

} // namespace

std::vector<uint8_t> labRegisterArguments(const Lab& lab, uint64_t function)
{
    if (lab.is64()) return {};
    constexpr uint8_t kEax = 0, kEcx = 2, kEdx = 3;
    const uint64_t read = readFirst(lab, function, 1u << kEax | 1u << kEcx | 1u << kEdx, 3);
    auto has = [&](uint8_t family) { return (read >> family & 1) != 0; };
    if (has(kEax)) return has(kEcx) ? std::vector{kEax, kEdx, kEcx} : has(kEdx) ? std::vector{kEax, kEdx} : std::vector{kEax};
    if (has(kEdx)) return {kEcx, kEdx};
    if (has(kEcx)) return {kEcx};
    return {};
}

// ====================================================================== quelle fonction transforme ceci en cela ?

namespace {

using Arguments = std::vector<std::pair<LabArg, uint64_t>>;

LabRun makeCall(const Lab& lab, uint64_t function, const Arguments& args, const LabValue& in, LabAbi abi)
{
    LabRun run;
    run.call = LabCall{function, {}, abi};
    for (const auto& [kind, value] : args)
        run.call->args.push_back(kind == LabArg::Input ? (in.number ? in.value : lab.input())
                                 : kind == LabArg::Length ? in.bytes.size()
                                 : kind == LabArg::Output ? lab.output()
                                                          : value);
    if (!in.number) run.writes.push_back({lab.input(), in.bytes});
    return run;
}

std::optional<LabMatch::Where> matches(Lab& lab, LabRun run, const LabExample& ex)
{
    using Where = LabMatch::Where;
    const size_t n = ex.out.bytes.size();
    if (!ex.out.number) {
        run.read = {{lab.output(), n}};
        if (!ex.in.number && ex.in.bytes != ex.out.bytes) run.read.push_back({lab.input(), n});
        run.readResult = n;
    }
    const LabOutcome o = lab.run(run);
    if (o.end != LabEnd::Returned) return std::nullopt;
    if (ex.out.number) {
        const uint64_t want = ex.out.value;
        const bool wide = want >> 32 && want >> 31 != 0x1FFFFFFFFull; // ni 32 bits, ni négatif sur 32 bits
        if (wide ? o.result == want : static_cast<uint32_t>(o.result) == static_cast<uint32_t>(want)) return Where::Result;
        if (want > 0xFFFF && !wide) {
            const uint32_t v = static_cast<uint32_t>(o.result);
            if ((v >> 24 | (v >> 8 & 0xFF00) | (v << 8 & 0xFF0000) | v << 24) == static_cast<uint32_t>(want)) return Where::ResultSwapped;
        }
        return std::nullopt;
    }
    if (o.memory[0] == ex.out.bytes) return Where::Output;
    if (o.memory.size() > 1 && o.memory[1] == ex.out.bytes) return Where::InPlace;
    if (o.resultMemory == ex.out.bytes) return Where::Pointed;
    return std::nullopt;
}

} // namespace

std::vector<LabMatch> labFindFunctions(Lab& lab, const std::vector<uint64_t>& functions, const std::vector<LabExample>& examples,
                                       const std::vector<uint64_t>& extra, LabAbi abi, const LabProgress& progress,
                                       const std::function<void(const LabMatch&)>& found)
{
    std::vector<LabMatch> out;
    if (examples.empty() || (!examples[0].out.number && examples[0].out.bytes.empty())) return out;
    using A = LabArg;
    const std::pair<LabArg, uint64_t> in{A::Input, 0}, len{A::Length, 0}, dst{A::Output, 0};
    auto k = [](uint64_t v) { return std::pair<LabArg, uint64_t>{A::Constant, v}; };
    // Un argument en trop est ignoré par la fonction : (entrée, longueur, sortie) couvre aussi (entrée) et (entrée, longueur).
    std::vector<Arguments> orders;
    if (examples[0].in.number) {
        orders = {{in, dst}, {dst, in}};
        for (uint64_t e : extra) {
            orders.push_back({in, k(e), dst});
            orders.push_back({k(e), in, dst});
        }
    } else {
        orders = {{in, len, dst, len}, {in, dst, len}, {dst, in, len}, {dst, len, in, len}, {len, in, dst}};
        for (uint64_t seed : {uint64_t(0), ~uint64_t(0), uint64_t(1)}) orders.push_back({k(seed), in, len, dst});
        orders.push_back({in, k(0), len});
        for (uint64_t e : extra) {
            orders.push_back({k(e), in, len, dst});
            orders.push_back({in, len, k(e), dst});
            orders.push_back({in, k(e), len, dst});
            orders.push_back({dst, in, len, k(e)});
        }
    }
    std::set<uint64_t> done;
    const double total = double(functions.size()) * double(orders.size());
    size_t count = 0;
    for (const auto& order : orders)
        for (uint64_t f : functions) {
            if (progress && (count++ & 15) == 0 && !progress(double(count) / total)) return out;
            if (done.count(f)) continue;
            const auto where = matches(lab, makeCall(lab, f, order, examples[0].in, abi), examples[0]);
            if (!where) continue;
            bool good = true;
            for (size_t i = 1; i < examples.size() && good; ++i)
                good = matches(lab, makeCall(lab, f, order, examples[i].in, abi), examples[i]) == where;
            if (!good) continue;
            // Même résultat pour une entrée toute différente : coïncidence (constante, 0, adresse renvoyée telle quelle).
            LabExample other = examples[0];
            other.in.value ^= 0x5A;
            for (auto& b : other.in.bytes) b ^= 0x15;
            if (matches(lab, makeCall(lab, f, order, other.in, abi), other)) continue;
            LabMatch m{f, order, {}, *where};
            for (size_t i = 0; i < order.size(); ++i) {
                if (order[i].first == A::Input) {
                    m.used.push_back(true);
                    continue;
                }
                // Utile si une valeur absurde à sa place change le résultat.
                auto run = makeCall(lab, f, order, examples[0].in, abi);
                run.call->args[i] = order[i].first == A::Constant ? order[i].second + 0x1357 : order[i].first == A::Length ? examples[0].in.bytes.size() / 2 : 3;
                m.used.push_back(matches(lab, run, examples[0]) != where);
            }
            while (!m.used.empty() && !m.used.back()) {
                m.used.pop_back();
                m.args.pop_back();
            }
            done.insert(f);
            if (found) found(m);
            out.push_back(std::move(m));
        }
    return out;
}

// ====================================================================== deux appels

std::optional<LabCallComparison> labCompareCalls(Lab& lab, LabRun a, LabRun b, const LabProgress& progress)
{
    if (!a.call || !b.call || a.call->function != b.call->function) return std::nullopt;
    LabCallComparison result;
    result.paths.function = a.call->function;
    // On garde le détail de A seulement. Dès que les chemins se séparent, la comparaison instruction par
    // instruction s'arrête, mais on continue à relever le chemin de B jusqu'au retour.
    struct Step {
        CpuRegisters regs;
        uint64_t store = 0, value = 0;
        bool written = false;
    };
    std::vector<Step> reference;
    std::unordered_map<uint64_t, Instruction> code;
    auto decode = [&](const CpuRegisters& regs) -> const Instruction& {
        const uint64_t at = regs.rip;
        auto [it, fresh] = code.try_emplace(at);
        if (fresh) {
            uint8_t bytes[15];
            size_t n = sizeof bytes;
            while (n && !lab.read(at, bytes, n)) --n;
            if (n)
                if (auto list = disassemble(bytes, n, at, regs.cs != 0x23, 1); !list.empty()) it->second = std::move(list.front());
        }
        return it->second;
    };
    auto effect = [&](const Step& prevA, const Step& prevB, const CpuRegisters& nowA, const CpuRegisters& nowB) {
        if (result.effectAt) return;
        if (prevA.written && prevB.written && (prevA.store != prevB.store || prevA.value != prevB.value)) {
            result.effectAt = prevA.regs.rip;
            result.effectA = prevA.store != prevB.store ? prevA.store : prevA.value;
            result.effectB = prevA.store != prevB.store ? prevB.store : prevB.value;
            return;
        }
        for (uint8_t f = 0; f <= 16; ++f) {
            if (!lab.is64() && f >= 8 && f < 16) continue;
            auto value = [f](const CpuRegisters& r) { return f == 16 ? r.rflags & uint64_t(0x8D5) : registerValue(r, f); }; // CF PF AF ZF SF OF
            const uint64_t x = value(nowA), y = value(nowB);
            if (x == y || (x == value(prevA.regs) && y == value(prevB.regs))) continue;
            result.effectAt = prevA.regs.rip;
            result.effectRegister = f;
            result.effectA = x;
            result.effectB = y;
            return;
        }
    };
    constexpr size_t limit = 50000;
    for (size_t side = 0; side < 2; ++side) {
        if (progress && !progress(side * 0.5)) return std::nullopt;
        auto& run = side ? b : a;
        auto& count = result.paths.steps[side];
        const uint8_t mask = side ? 2 : 1;
        Step previous;
        bool cancelled = false;
        run.onStep = [&](const CpuRegisters& r) {
            if (progress && count % 256 == 0) cancelled = !progress((side + double(count) / limit) * 0.5);
            if (count == limit || cancelled) {
                result.paths.truncated = true;
                return false; // terminer l'appel sans trace
            }
            result.paths.instructions[r.rip] |= mask;
            if (count) result.paths.edges[{previous.regs.rip, r.rip}] |= mask;
            if (count && !result.branchAt && !result.effectAt) {
                const auto& ins = decode(previous.regs);
                if (ins.mem.write && ins.mem.size && ins.mem.size <= 8)
                    if (const auto dest = effectiveAddress(ins, previous.regs, previous.regs.cs != 0x23)) {
                        previous.store = *dest;
                        previous.written = lab.readStep(*dest, &previous.value, ins.mem.size);
                    }
            }
            if (!side) {
                if (count) reference.back() = previous;
                reference.push_back({r});
            } else if (count && count < reference.size() && !result.branchAt) {
                const auto& before = reference[count - 1];
                const auto& now = reference[count].regs;
                effect(before, previous, now, r);
                if (now.rip != r.rip) {
                    result.branchAt = before.regs.rip;
                    result.goesA = now.rip;
                    result.goesB = r.rip;
                }
            }
            previous = {r};
            ++count;
            return true;
        };
        auto& out = side ? result.b : result.a;
        out = lab.run(run);
        if (cancelled || out.end == LabEnd::Lost) return std::nullopt;
        if (out.end != LabEnd::Returned) result.paths.truncated = true;
    }
    if (!result.branchAt && result.paths.steps[0] != result.paths.steps[1]) result.paths.truncated = true;
    return result;
}

// ====================================================================== et si… ?

std::optional<LabWhatIf> labWhatIf(Lab& lab, const LabRun& run, uint64_t begin, uint64_t end, const LabProgress& progress)
{
    LabWhatIf w;
    LabRun same = run;
    same.writes.clear();
    same.registers.clear();
    w.without = lab.run(same);
    if (w.without.end == LabEnd::Lost) return std::nullopt;
    if (run.writes.empty() && run.registers.empty()) return w;
    if (progress && !progress(0.25)) return std::nullopt;
    w.with = lab.run(run);
    if (w.with.end == LabEnd::Lost || (progress && !progress(0.5))) return std::nullopt;

    // Pas à pas dans la fonction, les appels d'un trait : où les deux chemins se séparent.
    std::vector<uint64_t> path;
    same.changes = false;
    same.read.clear();
    same.stepBegin = begin;
    same.stepEnd = end;
    same.onStep = [&](const CpuRegisters& r) {
        path.push_back(r.rip);
        return true;
    };
    // L'adresse d'arrivée n'est pas annoncée par onStep : elle compte aussi dans le chemin.
    if (const LabOutcome o = lab.run(same); o.end == LabEnd::Returned) path.push_back(o.pc);
    if (progress && !progress(0.75)) return std::nullopt;
    size_t k = 0;
    auto parted = [&](uint64_t to) {
        if (!k || k >= path.size()) return;
        w.branchAt = path[k - 1];
        w.goesWithout = path[k];
        w.goesWith = to;
    };
    same.writes = run.writes;
    same.registers = run.registers;
    same.onStep = [&](const CpuRegisters& r) {
        if (k < path.size() && r.rip == path[k]) return ++k, true;
        parted(r.rip);
        return false;
    };
    if (const LabOutcome o = lab.run(same); !w.branchAt && o.end == LabEnd::Returned && k < path.size() && o.pc != path[k]) parted(o.pc);
    return w;
}

std::vector<LabDifference> labDifferences(const LabOutcome& without, const LabOutcome& with, size_t limit)
{
    std::vector<LabDifference> out;
    auto freed = [](const LabOutcome& o, uint64_t a) { return a >= o.freedBegin && a < o.freedEnd; };
    uint64_t last = 0; // dernier octet différent
    auto a = without.pages.begin(), b = with.pages.begin();
    while (a != without.pages.end() || b != with.pages.end()) {
        const bool hasA = a != without.pages.end() && (b == with.pages.end() || a->address <= b->address);
        const bool hasB = b != with.pages.end() && (a == without.pages.end() || b->address <= a->address);
        const uint64_t base = hasA ? a->address : b->address;
        const size_t n = hasA ? a->after.size() : b->after.size();
        for (size_t i = 0; i < n; ++i) {
            // Intact dans les deux essais : égal, ou changé à la demande de l'utilisateur.
            if ((!hasA || a->before[i] == a->after[i]) && (!hasB || b->before[i] == b->after[i])) continue;
            const uint8_t x = hasA ? a->after[i] : b->before[i], y = hasB ? b->after[i] : a->before[i];
            const uint64_t at = base + i;
            if (x == y || freed(without, at) || freed(with, at)) continue;
            if (out.empty() || at - last > 4 || (last < base && at - last > 1) || at - out.back().address >= 64) {
                if (out.size() >= limit) return out;
                out.push_back({at, {}, {}});
            } else {
                for (uint64_t g = last + 1; g < at; ++g) { // octets égaux entre deux différences
                    out.back().without.push_back(hasA ? a->after[g - base] : b->before[g - base]);
                    out.back().with.push_back(hasB ? b->after[g - base] : a->before[g - base]);
                }
            }
            out.back().without.push_back(x);
            out.back().with.push_back(y);
            last = at;
        }
        if (hasA) ++a;
        if (hasB) ++b;
    }
    return out;
}

std::vector<LabText> labTexts(const LabOutcome& outcome, size_t limit)
{
    constexpr size_t kShortest = 4;
    std::vector<LabText> out;
    for (size_t first = 0; first < outcome.pages.size();) {
        // Pages voisines : un texte peut les enjamber.
        std::vector<uint8_t> before, after;
        size_t next = first;
        const uint64_t base = outcome.pages[first].address;
        for (; next < outcome.pages.size() && outcome.pages[next].address == base + after.size(); ++next) {
            before.insert(before.end(), outcome.pages[next].before.begin(), outcome.pages[next].before.end());
            after.insert(after.end(), outcome.pages[next].after.begin(), outcome.pages[next].after.end());
        }
        first = next;
        const size_t n = after.size();
        // Écrit pendant l'essai : la moitié des octets au moins ont changé, les zéros d'un texte large mis à part. Sinon, c'est
        // un reste de l'ancienne pile, entamé par une écriture voisine.
        auto changed = [&](size_t from, size_t to, size_t step) {
            size_t now = 0, letters = 0;
            for (size_t k = from; k < to; k += step) {
                const uint8_t c = after[k];
                now += before[k] != c;
                letters += (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c >= 0x80;
            }
            return now * 2 * step >= to - from && letters >= 3;
        };
        // Longueur du caractère imprimable à cet endroit, 0 sinon : ASCII, lettres accentuées, ponctuation typographique.
        auto narrow = [&](size_t i) -> size_t {
            const uint8_t c = after[i];
            if ((c >= 0x20 && c < 0x7F) || c == '\t' || c == '\n') return 1;
            if (c >= 0xC3 && c <= 0xDF && i + 1 < n && (after[i + 1] & 0xC0) == 0x80) return 2;
            if (c == 0xE2 && i + 2 < n && after[i + 1] >= 0x80 && after[i + 1] <= 0x82 && (after[i + 2] & 0xC0) == 0x80) return 3;
            return 0;
        };
        // Registres vectoriels rangés dans la pile par le chargeur au premier appel d'une fonction importée (XSAVEC) : de vieux
        // textes y traînent. En-tête à l'octet 512 : composantes présentes, puis les mêmes avec le bit 63, puis des zéros.
        std::vector<std::pair<size_t, size_t>> saved;
        for (size_t h = 512; h + 64 <= n; h += 64) {
            uint64_t head[8];
            std::memcpy(head, after.data() + h, sizeof head);
            const uint64_t parts = head[1] & ~(1ull << 63);
            if (!(head[1] >> 63) || !parts || parts >> 20 || (head[0] & ~parts) || std::any_of(head + 2, head + 8, [](uint64_t v) { return v != 0; })) continue;
            size_t end = h + 64;
            for (const auto& [bit, size] : {std::pair<int, size_t>{2, 256}, {3, 64}, {4, 64}, {5, 64}, {6, 512}, {7, 1024}, {9, 64}, {17, 64}, {18, 8192}})
                if (parts >> bit & 1) end += size;
            saved.push_back({h - 512, end});
        }
        auto noise = [&](size_t from, size_t to) {
            for (const auto& [b, e] : saved)
                if (from >= b && from < e) return true;
            // Texte qui tient dans un mot aligné : une adresse valide, plutôt.
            for (const size_t word : {size_t(8), size_t(4)}) {
                const size_t at = from / word * word;
                if (to > at + word || at + word > n) continue;
                uint64_t v = 0;
                std::memcpy(&v, after.data() + at, word);
                for (const auto& [b, e] : outcome.mapped)
                    if (v >= b && v < e) return true;
            }
            return false;
        };
        std::vector<LabText> found;
        for (size_t i = 0; i < n;) {
            size_t j = i, characters = 0, ascii = 0;
            while (j < n) {
                const size_t k = narrow(j);
                if (!k) break;
                ascii += k == 1;
                j += k;
                ++characters;
            }
            // Très court et sans zéro final : plutôt un morceau de pointeur.
            if (characters >= kShortest && (characters >= 6 || (j < n && !after[j])) && ascii * 2 >= characters && changed(i, j, 1) && !noise(i, j))
                found.push_back({base + i, std::string(after.begin() + long(i), after.begin() + long(j)), false});
            i = std::max(j, i + 1);
        }
        for (size_t i = 0; i + 1 < n;) {
            std::u16string s;
            size_t j = i;
            for (; j + 1 < n; j += 2) {
                const auto c = static_cast<char16_t>(after[j] | after[j + 1] << 8);
                if (!((c >= 0x20 && c < 0x7F) || (c >= 0xA1 && c < 0x250) || (c >= 0x2010 && c < 0x2040) || c == '\t' || c == '\n')) break;
                s += c;
            }
            if (s.size() >= kShortest && changed(i, j, 2) && !noise(i, j)) found.push_back({base + i, utf16ToUtf8(s.data(), s.size()), true});
            i = std::max(j, i + 2);
        }
        std::sort(found.begin(), found.end(), [](const LabText& x, const LabText& y) { return x.address < y.address; });
        for (auto& t : found) {
            if (out.size() >= limit) return out;
            out.push_back(std::move(t));
        }
    }
    return out;
}

// ====================================================================== où agit chaque octet ?

std::optional<LabInfluenceMap> labInfluence(Lab& lab, const LabRun& run, uint64_t address, size_t size, const LabProgress& progress)
{
    LabInfluenceMap map;
    std::vector<uint8_t> bytes(size);
    if (!lab.read(address, bytes.data(), size)) return std::nullopt;
    for (const auto& w : run.writes)
        for (size_t i = 0; i < w.bytes.size(); ++i)
            if (w.address + i >= address && w.address + i < address + size) bytes[w.address + i - address] = w.bytes[i];

    std::vector<CpuRegisters> base;
    LabRun reference = run;
    reference.onStep = [&](const CpuRegisters& r) {
        base.push_back(r);
        return true;
    };
    map.base = lab.run(reference);
    if (map.base.end == LabEnd::Lost || base.empty()) return std::nullopt;

    // Lectures : opérandes mémoire des instructions exécutées.
    std::vector<std::vector<std::pair<size_t, uint64_t>>> reads(size); // (rang de l'instruction, adresse)
    std::unordered_map<uint64_t, std::optional<Instruction>> decoded;
    for (size_t step = 0; step < base.size(); ++step) {
        const CpuRegisters& r = base[step];
        const bool is64 = r.cs != 0x23; // Wine passe d'un mode à l'autre
        auto [it, fresh] = decoded.try_emplace(r.rip);
        if (fresh) {
            uint8_t code[15];
            size_t n = sizeof code;
            while (n && !lab.read(r.rip, code, n)) --n;
            if (auto ins = disassemble(code, n, r.rip, is64, 1); !ins.empty() && (ins[0].mem.present || ins[0].mem2.present)) it->second = ins[0];
        }
        if (!it->second) continue;
        for (const MemOperand* m : {&it->second->mem, &it->second->mem2}) {
            if (!m->present || !m->size || (m->write && it->second->mnemonic == "mov")) continue;
            const auto at = effectiveAddress(*it->second, *m, r, is64);
            if (!at) continue;
            for (uint64_t a = std::max(*at, address); a < std::min(*at + m->size, address + size); ++a)
                reads[a - address].push_back({step, r.rip});
        }
    }

    constexpr uint64_t kStatus = 0x8D5; // CF PF AF ZF SF OF
    // Instruction qui range en mémoire un registre changé : l'effet ne se voit pas dans les registres.
    auto storesChanged = [&](const CpuRegisters& before, const CpuRegisters& reference) {
        const auto it = decoded.find(before.rip);
        if (it == decoded.end() || !it->second || !it->second->mem.write) return false;
        const auto comma = it->second->operands.rfind(", ");
        if (comma == std::string::npos) return false;
        const int f = registerFamily(std::string_view(it->second->operands).substr(comma + 2));
        return f >= 0 && f < 16 && registerValue(before, static_cast<uint8_t>(f)) != registerValue(reference, static_cast<uint8_t>(f));
    };
    for (size_t i = 0; i < size; ++i) {
        std::set<uint64_t> touched;
        LabInfluence best;
        best.index = i;
        best.value = bytes[i];
        size_t effectStep = 0;
        for (uint8_t flip : {uint8_t(0x01), uint8_t(0xFF), uint8_t(0x20)}) {
            if (progress && !progress(double(i) / double(size))) return std::nullopt;
            LabInfluence now = best;
            size_t k = 0, at = 0;
            bool effect = false, branch = false;
            std::array<uint64_t, 17> gap{}; // écart avec la référence avant l'instruction en cours : registres, drapeaux
            LabRun changed = run;
            changed.writes.push_back({address + i, {static_cast<uint8_t>(bytes[i] ^ flip)}});
            changed.onStep = [&](const CpuRegisters& r) {
                if (k >= base.size()) return false;
                const CpuRegisters& b = base[k++];
                if (r.rip != b.rip) {
                    branch = true;
                    now.branchAt = k >= 2 ? base[k - 2].rip : 0;
                    if (now.branchAt) touched.insert(now.branchAt);
                    if (!effect) {
                        now.effectAt = now.branchAt;
                        at = k;
                    }
                    return false; // les chemins diffèrent : la suite ne se compare plus pas à pas
                }
                if (!effect) {
                    for (uint8_t f = 0; f < 16 && !effect; ++f)
                        if (registerValue(r, f) != registerValue(b, f)) {
                            effect = true;
                            now.effectRegister = f;
                            now.effectBefore = registerValue(b, f);
                            now.effectAfter = registerValue(r, f);
                        }
                    if (!effect && (r.rflags ^ b.rflags) & kStatus) {
                        effect = true;
                        now.effectRegister = 16;
                        now.effectBefore = b.rflags & kStatus;
                        now.effectAfter = r.rflags & kStatus;
                    }
                    if (effect) {
                        now.effectAt = k >= 2 ? base[k - 2].rip : 0;
                        at = k;
                    }
                }
                // Un écart nouveau vient de l'instruction qui vient de s'exécuter.
                for (uint8_t f = 0; f < 17; ++f) {
                    const uint64_t d = f < 16 ? registerValue(r, f) ^ registerValue(b, f) : (r.rflags ^ b.rflags) & kStatus;
                    if (d && d != gap[f] && k >= 2) touched.insert(base[k - 2].rip);
                    gap[f] = d;
                }
                if (storesChanged(r, b)) touched.insert(r.rip);
                return true;
            };
            now.outcome = lab.run(changed);
            if (now.outcome.end == LabEnd::Lost) return std::nullopt;
            now.changesResult = now.outcome.end != map.base.end || (map.base.end == LabEnd::Returned && now.outcome.pc != map.base.pc) || now.outcome.result != map.base.result || now.outcome.memory != map.base.memory;
            // L'essai le plus parlant : résultat changé, puis saut, puis registre.
            auto score = [](const LabInfluence& x) { return (x.changesResult ? 4 : 0) + (x.branchAt ? 2 : 0) + (x.effectAt ? 1 : 0); };
            if (flip == 0x01 || score(now) > score(best)) {
                best = now;
                effectStep = at;
            }
            if (score(best) == 7) break;
        }
        // strlen() lit tout le texte avant tout le monde : la lecture qui compte est celle qui précède l'effet.
        if (!reads[i].empty()) best.readAt = reads[i].front().second;
        for (const auto& [step, rip] : reads[i])
            if (step + 2 <= effectStep) best.readAt = rip;
        best.touched.assign(touched.begin(), touched.end());
        map.bytes.push_back(std::move(best));
    }
    return map;
}

// ====================================================================== que calcule cette fonction ?

std::vector<uint64_t> labConstants(const Lab& lab, uint64_t function, size_t size)
{
    std::vector<uint64_t> out;
    std::vector<uint8_t> code(std::clamp<size_t>(size, 64, 2048));
    if (!lab.read(function, code.data(), code.size())) return out;
    for (const auto& ins : disassemble(code.data(), code.size(), function, lab.is64(), 200)) {
        if (ins.imm) {
            // « add rsp, 8 » : mise en place de la pile, pas un calcul.
            if (ins.operands.rfind(lab.is64() ? "rsp" : "esp", 0) != 0 && std::find(out.begin(), out.end(), static_cast<uint64_t>(*ins.imm)) == out.end())
                out.push_back(static_cast<uint64_t>(*ins.imm));
        }
        if (ins.isRet && !size) break;
    }
    return out;
}

LabLaw labFormula(Lab& lab, uint64_t function, int arguments, const std::vector<uint64_t>& hints, LabAbi abi, const LabProgress& progress)
{
    LabLaw law;
    size_t count = 0;
    const auto found = findFormula(arguments, [&](const std::vector<uint64_t>& args) -> std::optional<uint64_t> {
        LabRun run;
        run.call = LabCall{function, args, abi};
        const LabOutcome o = lab.run(run);
        if (o.end == LabEnd::Returned) return o.result;
        law.end = o.end;
        law.failure = o;
        return std::nullopt;
    }, hints, [&] { return progress && !progress(std::min(0.95, double(++count) / 400)); });
    if (found) law.formula = *found;
    return law;
}

// ====================================================================== quelle entrée va le plus loin ?

std::optional<LabClimb> labClimb(Lab& lab, uint64_t function, uint64_t begin, uint64_t end, size_t length,
                                 const std::vector<uint8_t>& alphabet, LabAbi abi, const LabProgress& progress,
                                 const std::function<void(const LabClimb&)>& advanced)
{
    if (alphabet.size() < 2) return std::nullopt;
    struct Path {
        uint64_t hash = 0;
        size_t steps = 0;
        LabOutcome outcome;
    };
    auto walk = [&](const std::vector<uint8_t>& input) {
        Path p;
        p.hash = 0xCBF29CE484222325ull;
        LabRun run;
        run.call = LabCall{function, {lab.input(), input.size()}, abi};
        run.writes.push_back({lab.input(), input});
        run.stepBegin = begin;
        run.stepEnd = end;
        run.onStep = [&](const CpuRegisters& r) {
            p.hash = (p.hash ^ r.rip) * 0x100000001B3ull;
            ++p.steps;
            return true;
        };
        p.outcome = lab.run(run);
        return p;
    };
    // L'essai qui sort du lot : seul (ou presque) à prendre son chemin. À égalité, le plus long.
    auto outlier = [](const std::vector<Path>& paths, size_t most) -> std::optional<size_t> {
        std::map<uint64_t, size_t> groups;
        for (const auto& p : paths) ++groups[p.hash];
        if (groups.size() < 2) return std::nullopt;
        std::optional<size_t> best;
        for (size_t i = 0; i < paths.size(); ++i) {
            const size_t n = groups[paths[i].hash];
            if (n > most) continue;
            if (!best || n < groups[paths[*best].hash] || (n == groups[paths[*best].hash] && paths[i].steps > paths[*best].steps)) best = i;
        }
        return best;
    };

    LabClimb climb;
    const uint8_t filler = alphabet[alphabet.size() / 2];
    if (!length) {
        std::vector<Path> paths;
        for (size_t n = 0; n <= 64; ++n) {
            if (progress && !progress(0)) return std::nullopt;
            paths.push_back(walk(std::vector<uint8_t>(n, filler)));
            if (paths.back().outcome.end == LabEnd::Lost) return std::nullopt;
        }
        // La longueur 0 suit souvent un chemin à elle : elle ne compte pas.
        paths.erase(paths.begin());
        const auto n = outlier(paths, 2);
        if (!n) return climb; // entrée vide : longueur introuvable
        length = *n + 1;
    }
    climb.input.assign(length, filler);
    climb.decided.assign(length, false);
    Path current = walk(climb.input);
    climb.before = current.outcome;
    if (current.outcome.end == LabEnd::Lost) return std::nullopt;
    // Les octets ne sont pas forcément contrôlés dans l'ordre : on repasse tant qu'un essai en révèle un.
    size_t known = 0;
    for (bool again = true; again && known < length;) {
        again = false;
        for (size_t i = 0; i < length; ++i) {
            if (climb.decided[i]) continue;
            std::vector<Path> paths;
            auto input = climb.input;
            for (uint8_t c : alphabet) {
                if (progress && !progress(double(known) / double(length))) return std::nullopt;
                input[i] = c;
                paths.push_back(walk(input));
                if (paths.back().outcome.end == LabEnd::Lost) return std::nullopt;
            }
            const auto pick = outlier(paths, std::max<size_t>(2, alphabet.size() / 16));
            if (!pick) continue;
            climb.input[i] = alphabet[*pick];
            climb.decided[i] = again = true;
            ++known;
            current = paths[*pick];
            if (advanced) advanced(climb);
        }
    }
    climb.after = current.outcome;
    climb.resultChanged = climb.after.end != climb.before.end || climb.after.result != climb.before.result;
    return climb;
}

} // namespace cm
