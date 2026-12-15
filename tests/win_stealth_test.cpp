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
    Process proc;
    DebugSession dbg{proc};
    std::mutex m;
    std::condition_variable cv;
    std::deque<StopEvent> events;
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
        s.dbg.runToEntry();
        const auto entry = s.next();
        CHECK(entry && entry->reason != StopReason::Exited); // arrêté au point d'entrée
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
        s.dbg.setStealth(true); // activé en cours de session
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
