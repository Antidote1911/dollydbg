// DollyDbg - mode furtif sous Windows (ou Wine) : la sonde stealthprobe_win lancée, puis attachée, sans et avec
// « Cacher le débogueur ». Usage : win_stealth_test sonde64.exe [sonde32.exe]
#include "debugger.hpp"
#include "process.hpp"

#include <windows.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <fstream>
#include <map>
#include <mutex>
#include <string>

using namespace cm;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { ++failures; std::printf("ECHEC ligne %d : %s\n", __LINE__, #c); } } while (0)

static std::map<std::string, std::string> results(const std::string& path)
{
    std::map<std::string, std::string> out;
    std::ifstream f(path);
    for (std::string line; std::getline(f, line);) {
        while (!line.empty() && line.back() == '\r') line.pop_back();
        if (const size_t eq = line.find('='); eq != std::string::npos) out[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return out;
}

struct Session {
    std::mutex m; // avant dbg : sa destruction peut encore annoncer une fin de session
    std::condition_variable cv;
    std::deque<StopEvent> events;
    Process proc;
    DebugSession dbg{proc};
    Session()
    {
        dbg.setListener([this](const StopEvent& e) {
            std::lock_guard lock(m);
            events.push_back(e);
            cv.notify_all();
        });
        dbg.setLogListener([](const std::string& s) { std::printf("     journal : %s\n", s.c_str()); });
    }
    std::optional<StopEvent> next(int seconds = 15)
    {
        std::unique_lock lock(m);
        if (!cv.wait_for(lock, std::chrono::seconds(seconds), [this] { return !events.empty(); })) return std::nullopt;
        StopEvent e = events.front();
        events.pop_front();
        return e;
    }
};

// PEB.BeingDebugged lu de l'extérieur : dit à quelle étape il change.
static void showPeb(const char* when, uint32_t pid)
{
    using Query = LONG(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<Query>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess")));
    const HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    void* basic[6] = {};
    uint8_t value = 0xFF;
    SIZE_T got = 0;
    if (h && query(h, 0, basic, sizeof basic, nullptr) >= 0) ReadProcessMemory(h, static_cast<char*>(basic[1]) + 2, &value, 1, &got);
    if (h) CloseHandle(h);
    std::printf("     BeingDebugged %s : %s\n", when, got ? std::to_string(value).c_str() : "illisible");
}

// DIAGNOSTIC : effet de chaque appel sur BeingDebugged.
static void probePeb(const char* when, uint32_t pid)
{
    using Query = LONG(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<Query>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess")));
    const HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    void* basic[6] = {};
    if (!h || query(h, 0, basic, sizeof basic, nullptr) < 0) return;
    char* peb = static_cast<char*>(basic[1]);
    const auto* k = reinterpret_cast<const unsigned char*>(0x7FFE0000);
    std::printf("     -- %s : Windows %lu.%lu.%lu, PEB %p\n", when, *reinterpret_cast<const ULONG*>(k + 0x26C), *reinterpret_cast<const ULONG*>(k + 0x270), *reinterpret_cast<const ULONG*>(k + 0x260), static_cast<void*>(peb));
    auto dump = [&](const char* what, BOOL ok = TRUE) {
        const DWORD error = ok ? 0 : GetLastError();
        unsigned char b[8] = {};
        SIZE_T got = 0;
        ReadProcessMemory(h, peb, b, 8, &got);
        std::printf("        %-34s ok=%d err=%lu  %02x %02x %02x %02x %02x %02x %02x %02x\n", what, ok, error, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
    };
    const unsigned char zero = 0, one = 1;
    SIZE_T done = 0;
    DWORD old = 0, unused = 0;
    dump("avant");
    dump("WriteProcessMemory(0)", WriteProcessMemory(h, peb + 2, &zero, 1, &done));
    dump("relu");
    Sleep(20);
    dump("20 ms plus tard");
    dump("VirtualProtectEx RWX", VirtualProtectEx(h, peb + 2, 1, PAGE_EXECUTE_READWRITE, &old));
    std::printf("        protection d'origine : %lx\n", old);
    dump("WriteProcessMemory(0) sous RWX", WriteProcessMemory(h, peb + 2, &zero, 1, &done));
    dump("VirtualProtectEx d'origine", VirtualProtectEx(h, peb + 2, 1, old, &unused));
    dump("FlushInstructionCache", FlushInstructionCache(h, peb + 2, 1));
    dump("NtQueryInformationProcess", query(h, 0, basic, sizeof basic, nullptr) >= 0);
    unsigned char head[8] = {};
    ReadProcessMemory(h, peb, head, 8, &done);
    head[2] = 0;
    dump("WriteProcessMemory 8 octets", WriteProcessMemory(h, peb, head, 8, &done));
    dump("remis à 1", WriteProcessMemory(h, peb + 2, &one, 1, &done));
    CloseHandle(h);
}

static void show(const char* what, const std::map<std::string, std::string>& r)
{
    std::printf("     %s :", what);
    for (auto& [k, v] : r) std::printf(" %s=%s", k.c_str(), v.c_str());
    std::printf("\n");
}

static bool clean(std::map<std::string, std::string> r, bool is64)
{
    // Sous Wine, BeingDebugged reste à 1 (voir underWine dans debugger.cpp).
    const std::string peb = GetProcAddress(GetModuleHandleA("ntdll.dll"), "wine_get_version") ? "1" : "0";
    return r["end"] == "1" && r["present"] == peb && r["remote"] == "0" && r["peb"] == peb && r["globalflag"] == "0" && r["port"] == "0" &&
           r["object"] == "c0000353" && r["flags"] == "1" && r["overlap"] == (is64 ? "8" : "4") && r["hide"] == "0" && r["badclose"] == "0" &&
           r["pid"] == "1";
}

// Base de gs (64 bits) ou de fs (32 bits) : le TEB, qui contient sa propre adresse ; accès par ce préfixe relevés.
static void checkSegments(Session& s, bool is64)
{
    const auto regs = s.dbg.registers(s.dbg.currentThread());
    CHECK(regs.has_value());
    if (!regs) return;
    const uint64_t teb = is64 ? regs->gsBase : regs->fsBase;
    uint64_t self = 0;
    CHECK(teb && s.proc.read(teb + (is64 ? 0x30 : 0x18), &self, is64 ? 8 : 4) == (is64 ? 8u : 4u) && self == teb);
    s.dbg.trace(3000, false);
    const auto done = s.next(60);
    CHECK(done && done->reason != StopReason::Exited);
    size_t accesses = 0, inTeb = 0;
    for (const auto& e : s.dbg.traceLog()) {
        if (!e.memSize || e.bytes[0] != (is64 ? 0x65 : 0x64)) continue;
        ++accesses;
        inTeb += e.memAddress >= teb && e.memAddress < teb + 0x2000;
    }
    std::printf("     TEB %llx, accès par %s : %zu, dans le TEB : %zu\n", static_cast<unsigned long long>(teb), is64 ? "gs" : "fs", accesses, inTeb);
    CHECK(accesses && inTeb == accesses);
}

static void check(const std::string& probe, bool is64)
{
    char dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    const std::string out = std::string(dir) + "dd_stealth_" + std::to_string(GetCurrentProcessId()) + ".txt";
    std::printf("== %s bits\n", is64 ? "64" : "32");
    for (const bool stealth : {false, true}) { // lancement
        DeleteFileA(out.c_str());
        Session s;
        s.dbg.setStealth(stealth);
        std::string err;
        LaunchOptions options;
        options.args = {out};
        const uint32_t pid = s.dbg.launch(probe, "", &err, options);
        CHECK(pid && s.proc.open(pid));
        if (!pid) {
            std::printf("     %s\n", err.c_str());
            return;
        }
        showPeb("au chargeur", pid);
        if (!stealth) probePeb("figé au chargeur", pid);
        s.dbg.runToEntry();
        const auto entry = s.next();
        CHECK(entry && entry->reason != StopReason::Exited); // arrêté au point d'entrée
        showPeb("au point d'entrée", pid);
        checkSegments(s, is64);
        showPeb("après la trace", pid);
        s.dbg.resume();
        auto end = s.next();
        while (end && end->reason == StopReason::Signal) { // exception du descripteur invalide, sans mode furtif
            s.dbg.resume();
            end = s.next();
        }
        CHECK(end && end->reason == StopReason::Exited);
        const auto r = results(out);
        show(stealth ? "lancé, furtif" : "lancé", r);
        CHECK(clean(r, is64) == stealth);
    }
    { // attachement, pause pendant le mode furtif, puis détachement : le programme finit normalement
        DeleteFileA(out.c_str());
        STARTUPINFOA si{};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi{};
        std::string cmd = "\"" + probe + "\" \"" + out + "\" wait";
        CHECK(CreateProcessA(probe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi));
        Sleep(600);
        Session s;
        std::string err;
        CHECK(s.proc.open(pi.dwProcessId));
        const bool attached = s.dbg.attach(&err);
        CHECK(attached);
        if (!attached) std::printf("     %s\n", err.c_str());
        showPeb("après l'attachement", pi.dwProcessId);
        probePeb("attaché, en marche", pi.dwProcessId);
        s.dbg.setStealth(true); // activé en cours de session
        for (int i = 0; i < 4; ++i) {
            Sleep(100);
            showPeb("furtif", pi.dwProcessId);
        }
        for (int i = 0; i < 60 && !results(out).count("end"); ++i) Sleep(100);
        const auto r = results(out);
        show("attaché, furtif", r);
        CHECK(clean(r, is64));
        const auto t0 = GetTickCount64();
        s.dbg.pause();
        const auto paused = s.next();
        CHECK(paused && paused->reason == StopReason::Pause && GetTickCount64() - t0 < 3000);
        s.dbg.resume();
        Sleep(200);
        s.dbg.detach();
        DWORD code = 0;
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 7);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileA(out.c_str());
}

int main(int argc, char** argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 2) return 2;
    check(argv[1], true);
    if (argc > 2) check(argv[2], false);
    std::printf(failures ? "%d échec(s)\n" : "OK\n", failures);
    return failures != 0;
}
