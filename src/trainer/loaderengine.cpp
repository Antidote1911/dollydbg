#include "loaderengine.hpp"

#include "i18n.hpp"
#include "payload.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include "sysuser.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace cm;
namespace fs = std::filesystem;

namespace {

enum Row { RowLaunch, RowChoose };

// Délai après le lancement au-delà duquel des octets inattendus ne sont plus mis sur le compte d'une
// décompression en cours.
constexpr auto kPatience = std::chrono::seconds(10);

TrainerConfig withRows(TrainerConfig look)
{
    look.cheats.clear();
    for (const char* name : {T("Lancer le programme"), T("Choisir le programme…")}) {
        TrainerCheat c;
        c.name = name;
        c.action = TrainerAction::SetValue; // bouton, pas interrupteur
        look.cheats.push_back(std::move(c));
    }
    return look;
}

std::string fileName(const std::string& path) { return pathToUtf8(pathFromUtf8(path).filename()); }

} // namespace

LoaderEngine::LoaderEngine(LoaderConfig c, const std::string& target, const std::string& selfPath)
    : Engine(withRows(c.look)), cfg_(std::move(c)), self_(selfPath), mainName_(cfg_.targetName)
{
    state_.assign(cfg_.patches.size(), LoaderPatchState::Waiting);
    if (!target.empty()) {
        setTarget(target);
        return;
    }
    std::error_code ec;
    for (const fs::path& dir : {pathFromUtf8(selfPath).parent_path(), fs::current_path(ec)}) {
        const fs::path p = dir / pathFromUtf8(cfg_.targetName);
        // Le loader peut porter le nom de sa cible : ne pas se prendre lui-même.
        if (!fs::is_regular_file(p, ec) || fs::equivalent(p, pathFromUtf8(selfPath), ec)) continue;
        setTarget(pathToUtf8(p));
        return;
    }
    say(T("Placez le loader à côté de « ") + cfg_.targetName + T(" », ou choisissez le programme."));
}

LoaderEngine::~LoaderEngine()
{
    LoaderEngine::shutdown();
#ifdef _WIN32
    if (process_) CloseHandle(process_);
#endif
}

void LoaderEngine::setTarget(const std::string& path)
{
    // Programme renommé : son module (et son image décompressée « nom.mem ») porte le nouveau nom.
    const std::string name = fileName(path);
    for (auto& p : cfg_.patches) {
        if (p.module.size() < mainName_.size() || !std::equal(mainName_.begin(), mainName_.end(), p.module.begin(), [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            }))
            continue;
        const std::string rest = p.module.substr(mainName_.size());
        if (rest.empty() || rest.rfind(".mem", 0) == 0) p.module = name + rest;
    }
    mainName_ = name;
    target_ = path;
    say(fileName(target_) + T(" : prêt à lancer"));
}

Engine::Labels LoaderEngine::labels() const
{
    Labels l;
    l.subtitle = "· loader ·";
    l.target = T("Programme : ");
    l.targetName = target_.empty() ? cfg_.targetName : fileName(target_);
    if (failed_) l.status = T("échec");
    else if (done()) l.status = T("patché en mémoire");
    else if (running()) l.status = T("lancé · PID ") + std::to_string(pid_);
    else l.status = target_.empty() ? T("introuvable") : T("prêt à lancer");
    l.ready = done() && !failed_;
    l.hint = T("Cliquez sur « Lancer le programme »");
    l.credit = T("Loader généré avec DollyDbg");
    l.footer = T("Fichier intact : le patch est écrit en mémoire");
    l.keys = false;
    return l;
}

void LoaderEngine::start(bool)
{
    if (!target_.empty() && !running()) launch();
}

bool LoaderEngine::launch()
{
    if (running()) {
        say(T("Le programme est déjà lancé (PID ") + std::to_string(pid_) + ").");
        return false;
    }
    if (target_.empty()) {
        say(T("Programme introuvable : ") + cfg_.targetName);
        return false;
    }
    state_.assign(cfg_.patches.size(), LoaderPatchState::Waiting);
    applied_ = 0;
    failed_ = false;
    if (!spawn()) return false;
    launched_ = Clock::now();
    update(); // avant le premier octet exécuté : programme principal déjà en mémoire
    resumeChild();
    if (!done() && !failed_) say(T("Programme lancé, en attente des octets à patcher…"));
    return true;
}

void LoaderEngine::update()
{
#ifndef _WIN32
    if (viaWine_ && (!proc_.isOpen() || proc_.pid() == static_cast<uint32_t>(pid_)))
        if (auto pid = Process::findByName(fileName(target_)); pid && *pid != proc_.pid()) proc_.open(*pid);
    if (proc_.isOpen()) proc_.refreshIdentity(); // script de lancement : le programme se remplace par un autre (execve)
#endif
    if (!proc_.isOpen()) return;
    applyLoaderPatches(proc_, cfg_, state_);
    applied_ = 0;
    size_t different = 0;
    for (auto s : state_) {
        if (s == LoaderPatchState::Applied) ++applied_;
        else if (s == LoaderPatchState::Different) ++different;
        else if (s == LoaderPatchState::Failed) {
            failed_ = true;
            say(T("Écriture refusée dans la mémoire du programme : ") + proc_.lastError());
            return;
        }
    }
    if (done()) say(T("Patch appliqué en mémoire (") + std::to_string(applied_) + T(" modification(s))."));
    else if (different && Clock::now() - launched_ > kPatience) {
        failed_ = true;
        say(T("Ce n'est pas la version attendue du programme : ") + std::to_string(different) + T(" modification(s) non appliquée(s)."));
    }
}

void LoaderEngine::perform(size_t i)
{
    if (i == RowChoose || target_.empty())
        chooser_.open(pathToUtf8((target_.empty() ? pathFromUtf8(self_) : pathFromUtf8(target_)).parent_path()));
    else launch();
}

void LoaderEngine::tick()
{
    bool missing = false;
    if (auto path = chooser_.poll(&missing)) setTarget(*path);
    else if (missing) say(T("Installez kdialog ou zenity, ou donnez le programme en argument du loader."));
    if (!running()) return;
    if (programGone()) {
        pid_ = 0;
        proc_.close();
        if (!done() && !failed_) {
            failed_ = true;
            say(T("Le programme s'est fermé avant d'être patché."));
        }
        return;
    }
    if (!done() && !failed_) update();
}

void LoaderEngine::shutdown() { chooser_.cancel(); } // le programme lancé continue sans le loader

#ifdef _WIN32

namespace {

std::wstring quoted(const std::wstring& s)
{
    if (!s.empty() && s.find_first_of(L" \t\"") == std::wstring::npos) return s;
    std::wstring out = L"\"";
    for (wchar_t c : s) {
        if (c == L'"') out += L'\\';
        out += c;
    }
    return out + L"\"";
}

// Base et taille de l'image du programme suspendu, lues dans son PEB (la liste des modules ne l'est pas encore).
std::optional<ModuleInfo> suspendedImage(HANDLE process, Process& proc, const std::string& name)
{
    using QueryInfo = LONG(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const auto query = reinterpret_cast<QueryInfo>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));
    if (!query) return std::nullopt;
    uint64_t base = 0;
    ULONG_PTR peb32 = 0;
    if (query(process, 26 /* ProcessWow64Information */, &peb32, sizeof(peb32), nullptr) == 0 && peb32) {
        const auto b = proc.readValue<uint32_t>(peb32 + 8);
        if (!b) return std::nullopt;
        base = *b;
    } else {
        struct {
            LONG_PTR exitStatus;
            PVOID peb;
            ULONG_PTR affinity, priority, pid, parent;
        } info{};
        if (query(process, 0 /* ProcessBasicInformation */, &info, sizeof(info), nullptr) != 0 || !info.peb) return std::nullopt;
        const auto b = proc.readPointer(reinterpret_cast<uint64_t>(info.peb) + 2 * sizeof(void*));
        if (!b) return std::nullopt;
        base = *b;
    }
    const auto lfanew = proc.readValue<uint32_t>(base + 0x3C);
    const auto size = lfanew ? proc.readValue<uint32_t>(base + *lfanew + 24 + 56) : std::nullopt;
    if (!size) return std::nullopt;
    ModuleInfo m;
    m.name = name;
    m.base = base;
    m.size = *size;
    return m;
}

HANDLE g_thread = nullptr; // fil principal du programme suspendu, entre spawn() et resumeChild()

} // namespace

bool LoaderEngine::spawn()
{
    const fs::path exe = pathFromUtf8(target_);
    std::wstring cmd = quoted(exe.wstring());
    for (const auto& a : splitArguments(cfg_.arguments)) cmd += L" " + quoted(pathFromUtf8(a).wstring());
    const std::wstring dir = exe.parent_path().wstring();
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.wstring().c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr,
                        dir.empty() ? nullptr : dir.c_str(), &si, &pi)) {
        say(T("Impossible de lancer le programme (erreur ") + std::to_string(GetLastError()) + ").");
        return false;
    }
    if (process_) CloseHandle(process_);
    process_ = pi.hProcess;
    g_thread = pi.hThread;
    pid_ = static_cast<long>(pi.dwProcessId);
    if (!proc_.open(pi.dwProcessId)) {
        say(proc_.lastError());
        TerminateProcess(pi.hProcess, 1);
        resumeChild();
        pid_ = 0;
        return false;
    }
    // Programme encore suspendu : seule son image est en mémoire, la liste des modules n'est pas lisible.
    if (auto image = suspendedImage(pi.hProcess, proc_, fileName(target_))) {
        const std::vector<ModuleInfo> mods{*image};
        applyLoaderPatches(proc_, cfg_, state_, &mods);
    }
    return true;
}

void LoaderEngine::resumeChild()
{
    if (!g_thread) return;
    ResumeThread(g_thread);
    CloseHandle(g_thread);
    g_thread = nullptr;
}

bool LoaderEngine::programGone() { return childExited(); }

bool LoaderEngine::childExited()
{
    if (!process_ || WaitForSingleObject(process_, 0) != WAIT_OBJECT_0) return false;
    CloseHandle(process_);
    process_ = nullptr;
    return true;
}

#else

bool LoaderEngine::spawn()
{
    // Programme Windows : lancé par wine, il n'est en mémoire qu'après le démarrage de wine (patchs attendus).
    bool windows = false;
    if (std::ifstream f(pathFromUtf8(target_), std::ios::binary); f) {
        char mz[2] = {};
        f.read(mz, 2);
        windows = mz[0] == 'M' && mz[1] == 'Z';
    }
    std::vector<std::string> args;
    if (windows) args.push_back("wine");
    args.push_back(target_);
    for (auto& a : splitArguments(cfg_.arguments)) args.push_back(std::move(a));
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    const std::string dir = pathToUtf8(pathFromUtf8(target_).parent_path());
    const SessionUser user = sessionUser();
    // wine lance le programme dans un processus qui lui survit : rattaché au loader plutôt qu'à init, il reste
    // un descendant, dont la mémoire est accessible sans sudo (ptrace_scope = 1).
    if (windows) ::prctl(PR_SET_CHILD_SUBREAPER, 1);

    const pid_t pid = ::fork();
    if (pid < 0) {
        say(T("Impossible de lancer le programme."));
        return false;
    }
    if (pid == 0) {
        // Loader lancé avec sudo : le programme tourne au nom de l'utilisateur de la session.
        if (::geteuid() == 0 && user.uid != 0) {
            ::setenv("XDG_RUNTIME_DIR", ("/run/user/" + std::to_string(user.uid)).c_str(), 1);
            if (!user.home.empty()) ::setenv("HOME", user.home.c_str(), 1);
            if (::setgroups(0, nullptr) != 0 || ::setgid(user.gid) != 0 || ::setuid(user.uid) != 0) ::_exit(126);
        }
        if (!dir.empty() && ::chdir(dir.c_str()) != 0) {}
        // Arrêt juste après l'execve : le programme est en mémoire, rien n'est encore exécuté.
        ::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
        if (windows) ::execvp(argv[0], argv.data());
        else ::execv(argv[0], argv.data());
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFSTOPPED(status)) {
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        say(code == 127 && windows ? std::string(T("Impossible de lancer le programme : wine est-il installé ?"))
                                   : std::string(T("Impossible de lancer le programme.")));
        return false;
    }
    pid_ = pid;
    viaWine_ = windows;
    launcherGone_ = false;
    if (!proc_.open(static_cast<uint32_t>(pid))) {
        say(proc_.lastError());
        ::kill(pid, SIGKILL);
        ::waitpid(pid, nullptr, 0);
        pid_ = 0;
        return false;
    }
    return true;
}

void LoaderEngine::resumeChild()
{
    if (pid_ > 0) ::ptrace(PTRACE_DETACH, static_cast<pid_t>(pid_), nullptr, nullptr);
}

bool LoaderEngine::programGone()
{
    if (!viaWine_) return childExited();
    if (!launcherGone_) launcherGone_ = childExited();
    if (proc_.isOpen() && proc_.pid() != static_cast<uint32_t>(pid_)) return !proc_.isAlive(); // programme retrouvé
    return launcherGone_ && Clock::now() - launched_ > kPatience;
}

bool LoaderEngine::childExited()
{
    int status = 0;
    const pid_t r = ::waitpid(static_cast<pid_t>(pid_), &status, WNOHANG);
    return r == static_cast<pid_t>(pid_) || (r < 0 && errno == ECHILD);
}

#endif

int runLoaderConsole(LoaderEngine& e)
{
    const auto& cfg = e.config();
    std::printf("%s\n", cfg.title.c_str());
    if (!cfg.about.empty()) std::printf("%s\n", cfg.about.c_str());
    if (!e.running() && !e.launch()) {
        std::printf("%s\n", e.message().c_str());
        return 1;
    }
    while (e.running() && !e.done() && !e.failed()) {
        e.tick();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    std::printf("%s\n", e.message().c_str());
    return e.done() && !e.failed() ? 0 : 1;
}
