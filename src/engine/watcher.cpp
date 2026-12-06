#include "i18n.hpp"
#include "watcher.hpp"

#include "process.hpp"
#include "types.hpp"

#include <chrono>
#include <cstring>
#include <set>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#endif

namespace cm {

std::string CpuRegisters::toString(bool is64) const
{
    auto h = [](uint64_t v) { return hexAddress(v); };
    std::string s;
    if (is64) {
        s += "RAX " + h(rax) + "   RBX " + h(rbx) + "\n";
        s += "RCX " + h(rcx) + "   RDX " + h(rdx) + "\n";
        s += "RSI " + h(rsi) + "   RDI " + h(rdi) + "\n";
        s += "RBP " + h(rbp) + "   RSP " + h(rsp) + "\n";
        s += "R8  " + h(r8) + "   R9  " + h(r9) + "\n";
        s += "R10 " + h(r10) + "   R11 " + h(r11) + "\n";
        s += "R12 " + h(r12) + "   R13 " + h(r13) + "\n";
        s += "R14 " + h(r14) + "   R15 " + h(r15) + "\n";
        s += "RIP " + h(rip) + "   RFLAGS " + h(rflags);
    } else {
        s += "EAX " + h(rax) + "   EBX " + h(rbx) + "\n";
        s += "ECX " + h(rcx) + "   EDX " + h(rdx) + "\n";
        s += "ESI " + h(rsi) + "   EDI " + h(rdi) + "\n";
        s += "EBP " + h(rbp) + "   ESP " + h(rsp) + "\n";
        s += "EIP " + h(rip) + "   EFLAGS " + h(rflags);
    }
    return s;
}

namespace {
uint64_t dr7For(int len, WatchKind k)
{
    uint64_t rw = k == WatchKind::Execute ? 0 : (k == WatchKind::Write ? 1 : 3);
    uint64_t ln = 0;
    if (k != WatchKind::Execute) ln = len == 1 ? 0 : len == 2 ? 1 : len == 8 ? 2 : 3;
    return 1ull | (rw << 16) | (ln << 18);
}
} // namespace

namespace {
std::mutex gHooksMtx;
std::map<uint32_t, DebugHooks*> gHooks;
} // namespace

DebugHooks* debugHooksFor(uint32_t pid)
{
    std::lock_guard lock(gHooksMtx);
    auto it = gHooks.find(pid);
    return it == gHooks.end() ? nullptr : it->second;
}

void registerDebugHooks(uint32_t pid, DebugHooks* hooks)
{
    std::lock_guard lock(gHooksMtx);
    if (hooks) gHooks[pid] = hooks;
    else gHooks.erase(pid);
}

Watcher::Watcher() = default;
Watcher::~Watcher() { stop(); }

std::string Watcher::error() const
{
    std::lock_guard lock(mtx_);
    return error_;
}

std::vector<WatchHit> Watcher::hits() const
{
    std::lock_guard lock(mtx_);
    std::vector<WatchHit> out;
    for (auto& [ip, h] : hits_) out.push_back(h);
    return out;
}

std::vector<ProbedAddress> Watcher::probed() const
{
    std::lock_guard lock(mtx_);
    std::vector<ProbedAddress> out;
    for (auto& [a, p] : probed_) out.push_back(p);
    return out;
}

void Watcher::record(const CpuRegisters& regs, uint32_t threadId)
{
    auto& h = hits_[regs.rip];
    h.ip = regs.rip;
    ++h.count;
    h.threadId = threadId;
    h.regs = regs;
    if (probe_ && kind_ == WatchKind::Execute)
        if (auto a = probe_(regs)) {
            auto& p = probed_[*a];
            p.address = *a;
            ++p.count;
            p.regs = regs;
        }
}

bool Watcher::start(uint32_t pid, uint64_t address, int len, WatchKind kind, std::string* error)
{
    stop();
    if (len != 1 && len != 2 && len != 4 && len != 8) len = 4;
    if (kind == WatchKind::Execute) len = 1;
    if (address % static_cast<uint64_t>(len)) {
        // Point d'arrêt matériel : l'adresse doit être alignée ; on réduit la taille surveillée.
        while (len > 1 && address % static_cast<uint64_t>(len)) len /= 2;
    }
    pid_ = pid;
    address_ = address;
    len_ = len;
    kind_ = kind;
    {
        std::lock_guard lock(mtx_);
        hits_.clear();
        probed_.clear();
        error_.clear();
    }
    stop_ = false;
    ready_ = false;
    running_ = true;
    // Débogueur attaché : il est seul à pouvoir tracer le processus, la surveillance passe par lui.
    if (auto* hooks = debugHooksFor(pid)) {
        std::string err;
        hookId_ = hooks->addLogBreakpoint(
            address, kind, len,
            [this](const CpuRegisters& regs, uint32_t tid) {
                std::lock_guard lock(mtx_);
                record(regs, tid);
            },
            [this] {
                std::lock_guard lock(mtx_);
                error_ = T("Le débogueur s'est détaché : surveillance arrêtée.");
                hooks_ = nullptr;
                hookId_ = 0;
                running_ = false;
            },
            &err);
        if (!hookId_) {
            running_ = false;
            if (error) *error = err;
            return false;
        }
        hooks_ = hooks;
        return true;
    }
    thread_ = std::thread([this] { loop(); });
    auto t0 = std::chrono::steady_clock::now();
    while (!ready_ && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5))
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    if (!running_) {
        if (thread_.joinable()) thread_.join();
        if (error) *error = this->error();
        return false;
    }
    return true;
}

void Watcher::stop()
{
    DebugHooks* hooks = nullptr;
    int id = 0;
    {
        std::lock_guard lock(mtx_);
        std::swap(hooks, hooks_);
        std::swap(id, hookId_);
    }
    if (hooks && id) hooks->removeLogBreakpoint(id);
    stop_ = true;
    if (thread_.joinable()) thread_.join();
    running_ = false;
}

#ifndef _WIN32

namespace {

std::vector<pid_t> listThreads(uint32_t pid)
{
    std::vector<pid_t> out;
    std::string path = "/proc/" + std::to_string(pid) + "/task";
    if (DIR* d = ::opendir(path.c_str())) {
        while (auto* e = ::readdir(d)) {
            char* end = nullptr;
            long t = std::strtol(e->d_name, &end, 10);
            if (end && !*end && t > 0) out.push_back(static_cast<pid_t>(t));
        }
        ::closedir(d);
    }
    return out;
}

const long kDrOff = static_cast<long>(offsetof(struct user, u_debugreg));

void resumeFromStop(pid_t tid, int status)
{
    int sig = WSTOPSIG(status);
    int ev = status >> 16;
    if (ev == PTRACE_EVENT_STOP) {
        if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU)
            ::ptrace(PTRACE_LISTEN, tid, nullptr, nullptr); // arrêt de groupe (processus en pause)
        else
            ::ptrace(PTRACE_CONT, tid, nullptr, nullptr);
    } else if (ev != 0 || sig == SIGTRAP) {
        ::ptrace(PTRACE_CONT, tid, nullptr, nullptr);
    } else {
        ::ptrace(PTRACE_CONT, tid, nullptr, reinterpret_cast<void*>(static_cast<long>(sig)));
    }
}

} // namespace

void Watcher::loop()
{
    const uint64_t dr7 = dr7For(len_, kind_);
    std::set<pid_t> threads, configured;
    auto setDR = [&](pid_t tid, bool enable) {
        if (enable) {
            ::ptrace(PTRACE_POKEUSER, tid, reinterpret_cast<void*>(kDrOff), reinterpret_cast<void*>(address_));
            return ::ptrace(PTRACE_POKEUSER, tid, reinterpret_cast<void*>(kDrOff + 7 * sizeof(long)),
                            reinterpret_cast<void*>(dr7)) == 0;
        }
        ::ptrace(PTRACE_POKEUSER, tid, reinterpret_cast<void*>(kDrOff + 7 * sizeof(long)), nullptr);
        ::ptrace(PTRACE_POKEUSER, tid, reinterpret_cast<void*>(kDrOff + 6 * sizeof(long)), nullptr);
        return true;
    };
    auto fail = [&](const std::string& e) {
        std::lock_guard lock(mtx_);
        error_ = e;
    };

    for (pid_t tid : listThreads(pid_))
        if (::ptrace(PTRACE_SEIZE, tid, nullptr, reinterpret_cast<void*>(PTRACE_O_TRACECLONE)) == 0)
            threads.insert(tid);
    if (threads.empty()) {
        fail(std::string(T("ptrace impossible : ")) + std::strerror(errno) + "\n\n" + permissionHint());
        running_ = false;
        ready_ = true;
        return;
    }
    bool drOk = true;
    for (pid_t tid : threads) {
        ::ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr);
        int st = 0;
        if (::waitpid(tid, &st, __WALL) == tid && WIFSTOPPED(st)) {
            if (!setDR(tid, true)) drOk = false;
            configured.insert(tid);
            resumeFromStop(tid, st);
        }
    }
    if (!drOk) fail(std::string(T("Registres de débogage refusés : ")) + std::strerror(errno));
    ready_ = true;

    while (!stop_) {
        int st = 0;
        pid_t tid = ::waitpid(-1, &st, __WALL | WNOHANG);
        if (tid == 0) {
            ::usleep(1000);
            continue;
        }
        if (tid < 0) {
            if (errno == ECHILD) break;
            continue;
        }
        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            threads.erase(tid);
            configured.erase(tid);
            if (threads.empty()) break;
            continue;
        }
        if (!WIFSTOPPED(st)) continue;
        int sig = WSTOPSIG(st);
        int ev = st >> 16;
        if (!threads.count(tid)) threads.insert(tid);
        if (!configured.count(tid)) {
            setDR(tid, true);
            configured.insert(tid);
        }
        if (ev == PTRACE_EVENT_CLONE) {
            unsigned long nt = 0;
            ::ptrace(PTRACE_GETEVENTMSG, tid, nullptr, &nt);
            threads.insert(static_cast<pid_t>(nt));
            ::ptrace(PTRACE_CONT, tid, nullptr, nullptr);
            continue;
        }
        if (sig == SIGTRAP && ev == 0) {
            errno = 0;
            long dr6 = ::ptrace(PTRACE_PEEKUSER, tid, reinterpret_cast<void*>(kDrOff + 6 * sizeof(long)), nullptr);
            if (errno == 0 && (dr6 & 0xF)) {
                user_regs_struct r{};
                ::ptrace(PTRACE_GETREGS, tid, nullptr, &r);
                {
                    std::lock_guard lock(mtx_);
                    record(CpuRegisters{r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp, r.r8, r.r9, r.r10,
                                        r.r11, r.r12, r.r13, r.r14, r.r15, r.rip, r.eflags},
                           static_cast<uint32_t>(tid));
                }
                ::ptrace(PTRACE_POKEUSER, tid, reinterpret_cast<void*>(kDrOff + 6 * sizeof(long)), nullptr);
                if (kind_ == WatchKind::Execute) {
                    r.eflags |= 0x10000; // RF : évite de reboucler sur le même point d'arrêt
                    ::ptrace(PTRACE_SETREGS, tid, nullptr, &r);
                }
                ::ptrace(PTRACE_CONT, tid, nullptr, nullptr);
                continue;
            }
            ::ptrace(PTRACE_CONT, tid, nullptr, reinterpret_cast<void*>(static_cast<long>(SIGTRAP)));
            continue;
        }
        resumeFromStop(tid, st);
    }

    // Détachement propre : on arrête chaque thread, on efface DR7 puis on détache.
    for (pid_t tid : threads) ::ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr);
    for (pid_t tid : threads) {
        int st = 0;
        for (int tries = 0; tries < 50; ++tries) {
            pid_t r = ::waitpid(tid, &st, __WALL);
            if (r != tid) break;
            if (WIFEXITED(st) || WIFSIGNALED(st)) break;
            if (WIFSTOPPED(st)) {
                setDR(tid, false);
                int sig = WSTOPSIG(st);
                int ev = st >> 16;
                long pass = (ev == 0 && sig != SIGTRAP && sig != SIGSTOP) ? sig : 0;
                ::ptrace(PTRACE_DETACH, tid, nullptr, reinterpret_cast<void*>(pass));
                break;
            }
        }
    }
    running_ = false;
}

#else // _WIN32

void Watcher::loop()
{
    const uint64_t dr7 = dr7For(len_, kind_);
    auto fail = [&](const std::string& e) {
        std::lock_guard lock(mtx_);
        error_ = e;
    };
    if (!DebugActiveProcess(pid_)) {
        fail(T("DebugActiveProcess a échoué (code ") + std::to_string(GetLastError()) + ").\n" + permissionHint());
        running_ = false;
        ready_ = true;
        return;
    }
    DebugSetProcessKillOnExit(FALSE);
    BOOL wow = FALSE;
    if (HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid_)) {
        IsWow64Process(hp, &wow);
        CloseHandle(hp);
    }
    std::map<DWORD, HANDLE> threads;
    auto setDR = [&](HANDLE th, bool enable) {
        if (wow) {
            WOW64_CONTEXT c{};
            c.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            if (!Wow64GetThreadContext(th, &c)) return;
            c.Dr0 = static_cast<DWORD>(address_);
            c.Dr7 = enable ? static_cast<DWORD>(dr7) : 0;
            c.Dr6 = 0;
            Wow64SetThreadContext(th, &c);
        } else {
            CONTEXT c{};
            c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (!GetThreadContext(th, &c)) return;
            c.Dr0 = address_;
            c.Dr7 = enable ? dr7 : 0;
            c.Dr6 = 0;
            SetThreadContext(th, &c);
        }
    };
    ready_ = true;
    bool firstBreak = true;
    bool exited = false;
    DEBUG_EVENT ev;
    while (!stop_ && !exited) {
        if (!WaitForDebugEvent(&ev, 50)) continue;
        DWORD cont = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            threads[ev.dwThreadId] = ev.u.CreateProcessInfo.hThread;
            setDR(ev.u.CreateProcessInfo.hThread, true);
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            threads[ev.dwThreadId] = ev.u.CreateThread.hThread;
            setDR(ev.u.CreateThread.hThread, true);
            break;
        case EXIT_THREAD_DEBUG_EVENT: threads.erase(ev.dwThreadId); break;
        case LOAD_DLL_DEBUG_EVENT:
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        case EXIT_PROCESS_DEBUG_EVENT: exited = true; break;
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_SINGLE_STEP || code == 0x4000001E /* STATUS_WX86_SINGLE_STEP */) {
                auto it = threads.find(ev.dwThreadId);
                if (it == threads.end()) {
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                    break;
                }
                HANDLE th = it->second;
                bool ours = false;
                CpuRegisters regs;
                if (wow) {
                    WOW64_CONTEXT c{};
                    c.ContextFlags = WOW64_CONTEXT_FULL | WOW64_CONTEXT_DEBUG_REGISTERS;
                    Wow64GetThreadContext(th, &c);
                    ours = c.Dr6 & 0xF;
                    regs = CpuRegisters{c.Eax, c.Ebx, c.Ecx, c.Edx, c.Esi, c.Edi, c.Ebp, c.Esp, 0, 0, 0, 0, 0, 0, 0, 0,
                                        c.Eip, c.EFlags};
                    c.Dr6 = 0;
                    if (kind_ == WatchKind::Execute) c.EFlags |= 0x10000;
                    Wow64SetThreadContext(th, &c);
                } else {
                    CONTEXT c{};
                    c.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
                    GetThreadContext(th, &c);
                    ours = c.Dr6 & 0xF;
                    regs = CpuRegisters{c.Rax, c.Rbx, c.Rcx, c.Rdx, c.Rsi, c.Rdi, c.Rbp, c.Rsp, c.R8, c.R9,
                                        c.R10, c.R11, c.R12, c.R13, c.R14, c.R15, c.Rip, c.EFlags};
                    c.Dr6 = 0;
                    if (kind_ == WatchKind::Execute) c.EFlags |= 0x10000;
                    SetThreadContext(th, &c);
                }
                if (ours) {
                    std::lock_guard lock(mtx_);
                    record(regs, ev.dwThreadId);
                } else {
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                }
            } else if ((code == EXCEPTION_BREAKPOINT || code == 0x4000001F) && firstBreak) {
                firstBreak = false; // point d'arrêt initial de l'attachement
            } else {
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }
        default: break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    if (!exited) {
        for (auto& [id, th] : threads) {
            SuspendThread(th);
            setDR(th, false);
            ResumeThread(th);
        }
        DebugActiveProcessStop(pid_);
    }
    running_ = false;
}

#endif

} // namespace cm
