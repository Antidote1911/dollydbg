#include "filechooser.hpp"

#include "payload.hpp"

#include <filesystem>
#include <utility>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <commdlg.h>
#else
#include "sysuser.hpp"

#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <grp.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace cm;
namespace fs = std::filesystem;

#ifdef _WIN32

void FileChooser::open(const std::string& dir)
{
    std::wstring buf(32768, L'\0');
    const std::wstring initial = pathFromUtf8(dir).wstring();
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetActiveWindow();
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.lpstrInitialDir = initial.empty() ? nullptr : initial.c_str();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) chosen_ = pathToUtf8(fs::path(buf.c_str()));
}

std::optional<std::string> FileChooser::poll(bool* error)
{
    if (error) *error = false;
    return std::exchange(chosen_, std::nullopt);
}

void FileChooser::cancel() {}

#else

void FileChooser::open(const std::string& dir)
{
    if (pid_ > 0) return; // déjà ouvert
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) return;
    const SessionUser user = sessionUser();
    std::error_code ec;
    const std::string shown = pathToUtf8(fs::absolute(pathFromUtf8(dir), ec)) + "/", zenityDir = "--filename=" + shown;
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
            if ((attempt == 0) == kde) ::execlp("kdialog", "kdialog", "--getopenfilename", shown.c_str(), nullptr);
            else ::execlp("zenity", "zenity", "--file-selection", zenityDir.c_str(), nullptr);
        }
        ::_exit(127);
    }
    ::close(fds[1]);
    ::fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fd_ = fds[0];
    pid_ = pid;
    out_.clear();
}

std::optional<std::string> FileChooser::poll(bool* error)
{
    if (error) *error = false;
    if (pid_ <= 0) return std::nullopt;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd_, buf, sizeof(buf))) > 0) out_.append(buf, static_cast<size_t>(n));
    if (n < 0) return std::nullopt; // encore ouvert (EAGAIN) ou lecture interrompue
    int status = 0;
    ::waitpid(pid_, &status, 0);
    ::close(fd_);
    pid_ = fd_ = -1;
    if (!out_.empty() && out_.back() == '\n') out_.pop_back();
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127) {
        if (error) *error = true;
        return std::nullopt;
    }
    if (out_.empty()) return std::nullopt;
    return out_;
}

void FileChooser::cancel()
{
    if (pid_ <= 0) return;
    ::kill(pid_, SIGTERM);
    ::waitpid(pid_, nullptr, 0);
    ::close(fd_);
    pid_ = fd_ = -1;
}

#endif
