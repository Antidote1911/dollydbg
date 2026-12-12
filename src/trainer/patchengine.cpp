#include "patchengine.hpp"

#include "i18n.hpp"
#include "payload.hpp"

#include <cstdio>
#include <filesystem>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <commdlg.h>
#else
#include "sysuser.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <grp.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace cm;
namespace fs = std::filesystem;

namespace {

enum Row { RowApply, RowRestore, RowChoose };

TrainerConfig withRows(TrainerConfig look)
{
    look.cheats.clear();
    for (const char* name : {T("Appliquer le patch"), T("Rétablir le fichier d'origine"), T("Choisir le fichier…")}) {
        TrainerCheat c;
        c.name = name;
        c.action = TrainerAction::SetValue; // bouton, pas interrupteur
        look.cheats.push_back(std::move(c));
    }
    return look;
}

std::string fileName(const std::string& path) { return pathToUtf8(pathFromUtf8(path).filename()); }

} // namespace

PatchEngine::PatchEngine(PatcherConfig c, const std::string& target, const std::string& selfPath)
    : Engine(withRows(c.look)), patch_(std::move(c)), self_(selfPath)
{
    if (!target.empty()) {
        setTarget(target);
        return;
    }
    std::error_code ec;
    for (const fs::path& dir : {pathFromUtf8(selfPath).parent_path(), fs::current_path(ec)}) {
        const fs::path p = dir / pathFromUtf8(patch_.targetName);
        // Le patcher peut porter le nom de sa cible : ne pas se prendre lui-même.
        if (!fs::is_regular_file(p, ec) || fs::equivalent(p, pathFromUtf8(selfPath), ec)) continue;
        setTarget(pathToUtf8(p));
        return;
    }
    say(T("Placez le patcher à côté de « ") + patch_.targetName + T(" », ou choisissez le fichier."));
}

PatchEngine::~PatchEngine() { PatchEngine::shutdown(); }

void PatchEngine::setTarget(const std::string& path)
{
    target_ = path;
    state_ = patchState(patch_, target_);
    say(state_ == PatchState::Unknown ? std::string(T("Ce n'est pas la version attendue du fichier."))
                                      : fileName(target_) + T(" : ") + stateText());
}

std::string PatchEngine::stateText() const
{
    switch (state_) {
    case PatchState::Missing: return T("introuvable");
    case PatchState::Unreadable: return T("illisible");
    case PatchState::Original: return T("prêt à modifier");
    case PatchState::Patched: return T("patch appliqué");
    case PatchState::Unknown: return T("version différente");
    }
    return {};
}

Engine::Labels PatchEngine::labels() const
{
    Labels l;
    l.subtitle = "· patch ·";
    l.target = T("Fichier : ");
    l.targetName = target_.empty() ? patch_.targetName : fileName(target_);
    l.status = stateText();
    l.ready = state_ == PatchState::Original || state_ == PatchState::Patched;
    l.hint = T("Cliquez sur « Appliquer le patch »");
    l.credit = T("Patcher généré avec DollyDbg");
    l.footer = patch_.backup ? T("Une copie .bak est gardée avant la modification") : T("Sans copie de sauvegarde");
    l.keys = false;
    return l;
}

bool PatchEngine::run(bool restore)
{
    if (target_.empty()) {
        say(T("Fichier introuvable : ") + patch_.targetName);
        return false;
    }
    std::string backup, err;
    const bool ok = applyPatch(patch_, target_, restore, &backup, &err);
    state_ = patchState(patch_, target_);
    if (!ok) say(err);
    else if (restore) say(T("Fichier d'origine rétabli."));
    else say(backup.empty() ? std::string(T("Patch appliqué.")) : T("Patch appliqué. Sauvegarde : ") + fileName(backup));
    return ok;
}

void PatchEngine::perform(size_t i)
{
    if (i == RowChoose) return choose();
    if (target_.empty()) return choose();
    run(i == RowRestore);
}

#ifdef _WIN32

void PatchEngine::choose()
{
    std::wstring buf(32768, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetActiveWindow();
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) setTarget(pathToUtf8(fs::path(buf.c_str())));
}

void PatchEngine::tick() {}
void PatchEngine::shutdown() {}

#else

// Le stub est statique, sans bibliothèque graphique : le sélecteur est celui du bureau (kdialog ou
// zenity), lancé à côté pour que la fenêtre continue de s'animer.
void PatchEngine::choose()
{
    if (dialogPid_ > 0) return; // déjà ouvert
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) return;
    const SessionUser user = sessionUser();
    const fs::path shown = target_.empty() ? pathFromUtf8(self_).parent_path() : pathFromUtf8(target_).parent_path();
    std::error_code ec;
    const std::string dir = pathToUtf8(fs::absolute(shown, ec)) + "/", zenityDir = "--filename=" + dir;
    const char* desktop = std::getenv("XDG_CURRENT_DESKTOP");
    const bool kde = desktop && std::string(desktop).find("KDE") != std::string::npos;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return;
    }
    if (pid == 0) {
        ::dup2(fds[1], STDOUT_FILENO);
        // Lancé avec sudo : la session graphique appartient à l'utilisateur.
        if (::geteuid() == 0 && user.uid != 0) {
            ::setenv("XDG_RUNTIME_DIR", ("/run/user/" + std::to_string(user.uid)).c_str(), 1);
            if (!user.home.empty()) ::setenv("HOME", user.home.c_str(), 1);
            if (::setgroups(0, nullptr) != 0 || ::setgid(user.gid) != 0 || ::setuid(user.uid) != 0) ::_exit(127);
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            if ((attempt == 0) == kde) ::execlp("kdialog", "kdialog", "--getopenfilename", dir.c_str(), nullptr);
            else ::execlp("zenity", "zenity", "--file-selection", zenityDir.c_str(), nullptr);
        }
        ::_exit(127);
    }
    ::close(fds[1]);
    ::fcntl(fds[0], F_SETFL, O_NONBLOCK);
    dialogFd_ = fds[0];
    dialogPid_ = pid;
    dialogOut_.clear();
}

void PatchEngine::tick()
{
    if (dialogPid_ <= 0) return;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(dialogFd_, buf, sizeof(buf))) > 0) dialogOut_.append(buf, static_cast<size_t>(n));
    if (n < 0) return; // encore ouvert (EAGAIN) ou lecture interrompue
    int status = 0;
    ::waitpid(dialogPid_, &status, 0);
    ::close(dialogFd_);
    dialogPid_ = dialogFd_ = -1;
    if (!dialogOut_.empty() && dialogOut_.back() == '\n') dialogOut_.pop_back();
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
        say(T("Installez kdialog ou zenity, ou donnez le fichier en argument du patcher."));
    else if (!dialogOut_.empty())
        setTarget(dialogOut_);
}

void PatchEngine::shutdown()
{
    if (dialogPid_ <= 0) return;
    ::kill(dialogPid_, SIGTERM);
    ::waitpid(dialogPid_, nullptr, 0);
    ::close(dialogFd_);
    dialogPid_ = dialogFd_ = -1;
}

int runPatchConsole(PatchEngine& e)
{
    const auto& cfg = e.config();
    std::printf("%s\n", cfg.title.c_str());
    if (!cfg.about.empty()) std::printf("%s\n", cfg.about.c_str());
    std::printf("\n%s%s (%s)\n", T("Fichier : "), e.target().empty() ? e.labels().targetName.c_str() : e.target().c_str(),
                e.stateText().c_str());
    const bool restore = e.state() == PatchState::Patched;
    if (!restore && e.state() != PatchState::Original) {
        std::printf("%s\n", e.message().c_str());
        return 1;
    }
    std::printf("%s", restore ? T("Rétablir le fichier d'origine ? [o/N] ") : T("Appliquer le patch ? [o/N] "));
    std::fflush(stdout);
    const int c = std::getchar();
    if (c != 'o' && c != 'O' && c != 'y' && c != 'Y') return 1;
    const bool ok = e.run(restore);
    std::printf("%s\n", e.message().c_str());
    return ok ? 0 : 1;
}

#endif
