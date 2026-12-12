// Implémentation Windows de Process : Toolhelp32, Read/WriteProcessMemory, VirtualQueryEx.
#ifdef _WIN32

#include "i18n.hpp"
#include "process_impl.hpp"
#include "types.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>

namespace cm {

namespace {

std::string narrow(const wchar_t* w)
{
    if (!w || !*w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n > 0 ? n - 1 : 0), '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

void enableDebugPrivilege()
{
    static bool done = false;
    if (done) return;
    done = true;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    TOKEN_PRIVILEGES tp{};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(token);
}

using NtProcFn = LONG(NTAPI*)(HANDLE);

NtProcFn ntFunc(const char* name)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll ? reinterpret_cast<NtProcFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, name))) : nullptr;
}

} // namespace

std::string permissionHint()
{
    return T("Impossible d'ouvrir le processus.\n"
           "Lancez DollyDbg en tant qu'administrateur (clic droit > Exécuter en tant qu'administrateur).\n"
           "Certains jeux protégés par un anti-triche bloquent l'accès.");
}

std::vector<ProcessInfo> Process::enumerate()
{
    std::vector<ProcessInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.name = narrow(pe.szExeFile);
            if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID)) {
                wchar_t buf[MAX_PATH * 2];
                DWORD len = static_cast<DWORD>(std::size(buf));
                if (QueryFullProcessImageNameW(h, 0, buf, &len)) pi.path = narrow(buf);
                CloseHandle(h);
            }
            out.push_back(std::move(pi));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

bool Process::open(uint32_t pid)
{
    close();
    enableDebugPrivilege();
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION |
                            PROCESS_SUSPEND_RESUME,
                        FALSE, pid);
    if (!h) {
        d->setError(permissionHint());
        return false;
    }
    d->handle = h;
    d->pid = pid;
    d->opened = true;
    BOOL wow = FALSE;
    IsWow64Process(h, &wow);
#if defined(_WIN64)
    d->is64 = !wow;
#else
    d->is64 = false;
#endif
    wchar_t buf[MAX_PATH * 2];
    DWORD len = static_cast<DWORD>(std::size(buf));
    if (QueryFullProcessImageNameW(h, 0, buf, &len)) {
        d->path = narrow(buf);
        auto pos = d->path.find_last_of("\\/");
        d->name = pos == std::string::npos ? d->path : d->path.substr(pos + 1);
    }
    return true;
}

void Process::close()
{
    if (d->suspended) resume();
    if (d->handle) CloseHandle(static_cast<HANDLE>(d->handle));
    d->handle = nullptr;
    d->opened = false;
    d->pid = 0;
    std::lock_guard lock(d->mtx);
    d->modCache.clear();
    d->symbols.clear();
}

bool Process::isAlive() const
{
    if (!d->handle) return false;
    DWORD code = 0;
    return GetExitCodeProcess(static_cast<HANDLE>(d->handle), &code) && code == STILL_ACTIVE;
}

size_t Process::readRaw(uint64_t address, void* buffer, size_t size) const
{
    if (!d->handle || size == 0) return 0;
    SIZE_T n = 0;
    if (ReadProcessMemory(static_cast<HANDLE>(d->handle), reinterpret_cast<LPCVOID>(address), buffer, size, &n))
        return n;
    // Lecture partielle : page par page.
    size_t total = 0;
    auto* out = static_cast<uint8_t*>(buffer);
    while (total < size) {
        uint64_t a = address + total;
        size_t chunk = std::min<size_t>(size - total, 0x1000 - (a & 0xFFF));
        SIZE_T got = 0;
        if (!ReadProcessMemory(static_cast<HANDLE>(d->handle), reinterpret_cast<LPCVOID>(a), out + total, chunk, &got) ||
            got == 0)
            break;
        total += got;
    }
    return total;
}

bool Process::writeRaw(uint64_t address, const void* buffer, size_t size)
{
    if (!d->handle || size == 0) return false;
    HANDLE h = static_cast<HANDLE>(d->handle);
    SIZE_T n = 0;
    if (WriteProcessMemory(h, reinterpret_cast<LPVOID>(address), buffer, size, &n) && n == size) return true;
    DWORD old = 0;
    if (!VirtualProtectEx(h, reinterpret_cast<LPVOID>(address), size, PAGE_EXECUTE_READWRITE, &old)) {
        d->setError(T("VirtualProtectEx a échoué"));
        return false;
    }
    BOOL ok = WriteProcessMemory(h, reinterpret_cast<LPVOID>(address), buffer, size, &n);
    DWORD tmp;
    VirtualProtectEx(h, reinterpret_cast<LPVOID>(address), size, old, &tmp);
    FlushInstructionCache(h, reinterpret_cast<LPCVOID>(address), size);
    return ok && n == size;
}

std::vector<MemoryRegion> Process::regions() const
{
    std::vector<MemoryRegion> out;
    if (!d->handle) return out;
    HANDLE h = static_cast<HANDLE>(d->handle);
    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        uint64_t next = base + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
        if (mbi.State != MEM_COMMIT) continue;
        DWORD p = mbi.Protect;
        if (p & (PAGE_NOACCESS | PAGE_GUARD)) continue;
        MemoryRegion r;
        r.base = base;
        r.size = mbi.RegionSize;
        r.readable = p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                          PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
        r.writable = p & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
        r.executable = p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
        r.image = mbi.Type == MEM_IMAGE;
        r.shared = mbi.Type == MEM_MAPPED;
        out.push_back(std::move(r));
    }
    return out;
}

std::vector<ModuleInfo> Process::platformModules() const
{
    std::vector<ModuleInfo> mods;
    if (!d->pid) return mods;
    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int tries = 0; tries < 5; ++tries) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, d->pid);
        if (snap != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
    }
    if (snap == INVALID_HANDLE_VALUE) return mods;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModuleInfo mi;
            mi.name = narrow(me.szModule);
            mi.path = narrow(me.szExePath);
            mi.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            mi.size = me.modBaseSize;
            mods.push_back(std::move(mi));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return mods;
}

std::optional<uint64_t> Process::allocate(size_t size, uint64_t nearAddress)
{
    if (!d->handle || size == 0) return std::nullopt;
    HANDLE h = static_cast<HANDLE>(d->handle);
    // Trous libres connus de VirtualQueryEx (régions MEM_FREE), granularité d'allocation 64 Kio.
    std::vector<MemoryRegion> used;
    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        const uint64_t base = reinterpret_cast<uint64_t>(mbi.BaseAddress), next = base + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
        if (mbi.State != MEM_FREE) {
            MemoryRegion r;
            r.base = base;
            r.size = mbi.RegionSize;
            used.push_back(r);
        }
    }
    const uint64_t highest = d->is64 ? 0x7FFFFFFE0000ull : 0x7FFE0000ull;
    auto candidates = nearAddress ? allocationCandidates(used, size, nearAddress, 0x10000, 0x10000, highest) : std::vector<uint64_t>{};
    candidates.push_back(0);
    for (uint64_t c : candidates) {
        void* p = VirtualAllocEx(h, reinterpret_cast<LPVOID>(c), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return reinterpret_cast<uint64_t>(p);
    }
    d->setError(T("Allocation impossible dans le processus."));
    return std::nullopt;
}

std::optional<uint64_t> Process::callFunction(uint64_t, const std::array<uint64_t, 6>&, std::string* error)
{
    if (error) *error = T("Appel de fonction à distance non disponible sous Windows.");
    return std::nullopt;
}

bool Process::release(uint64_t address, size_t)
{
    if (!d->handle || !address) return false;
    if (VirtualFreeEx(static_cast<HANDLE>(d->handle), reinterpret_cast<LPVOID>(address), 0, MEM_RELEASE)) return true;
    d->setError(T("Libération impossible."));
    return false;
}

bool Process::suspend()
{
    auto fn = ntFunc("NtSuspendProcess");
    if (!d->handle || !fn) return false;
    if (fn(static_cast<HANDLE>(d->handle)) != 0) return false;
    d->suspended = true;
    return true;
}

bool Process::resume()
{
    auto fn = ntFunc("NtResumeProcess");
    if (!d->handle || !fn) return false;
    if (fn(static_cast<HANDLE>(d->handle)) != 0) return false;
    d->suspended = false;
    return true;
}

// Sous Windows, un processus garde son programme (pas d'execve).
bool Process::refreshIdentity(const std::function<void()>&) { return false; }
void Process::detectWineBitness() {}

} // namespace cm

#endif
