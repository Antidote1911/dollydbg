// Sortie audio Linux. Le stub est un binaire statique : impossible de charger libpulse ou
// libasound. On envoie donc le PCM brut dans un tube vers le lecteur du système
// (pacat / pw-cat / aplay), ce qui fonctionne avec PipeWire, PulseAudio et ALSA.
#ifndef _WIN32
#include "music.hpp"
#include "sysuser.hpp"

#include <fcntl.h>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <string>
#include <thread>

namespace {

const char* const kPlayers[][12] = {
    {"pacat", "--playback", "--raw", "--format=s16le", "--rate=44100", "--channels=2", "--latency-msec=60",
     "--client-name=Dollydebug Trainer", nullptr},
    {"pw-cat", "--playback", "--raw", "--format=s16", "--rate=44100", "--channels=2", "--latency=60ms", "-", nullptr},
    {"aplay", "-q", "-t", "raw", "-f", "S16_LE", "-r", "44100", "-c", "2", "-", nullptr},
};
constexpr int kPlayerCount = sizeof(kPlayers) / sizeof(kPlayers[0]);

// Lance un lecteur ; renvoie le descripteur d'écriture du tube (ou -1).
int spawnPlayer(int index, pid_t* pidOut)
{
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC) != 0) return -1;
    const SessionUser user = sessionUser();
    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);
        ::dup2(fds[0], STDIN_FILENO);
        int nul = ::open("/dev/null", O_WRONLY);
        if (nul >= 0) {
            ::dup2(nul, STDOUT_FILENO);
            ::dup2(nul, STDERR_FILENO);
        }
        // Lancé avec sudo : le serveur audio appartient à l'utilisateur de la session.
        if (::geteuid() == 0 && user.uid != 0) {
            ::setenv("XDG_RUNTIME_DIR", ("/run/user/" + std::to_string(user.uid)).c_str(), 1);
            if (!user.home.empty()) ::setenv("HOME", user.home.c_str(), 1);
            if (::setgroups(0, nullptr) != 0 || ::setgid(user.gid) != 0 || ::setuid(user.uid) != 0) ::_exit(127);
        }
        ::execvp(kPlayers[index][0], const_cast<char* const*>(kPlayers[index]));
        ::_exit(127);
    }
    ::close(fds[0]);
    ::fcntl(fds[1], F_SETPIPE_SZ, 8192); // tube court = faible latence
    *pidOut = pid;
    return fds[1];
}

} // namespace

struct AudioOut::Impl {
    Music* music = nullptr;
    std::atomic<bool> quit{false};
    std::atomic<pid_t> child{-1};
    std::thread thread;

    void reap()
    {
        pid_t pid = child.exchange(-1);
        if (pid > 0) {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, nullptr, 0);
        }
    }

    void run()
    {
        int16_t buf[1024 * 2];
        for (int player = 0; player < kPlayerCount && !quit; ++player) {
            pid_t pid = -1;
            int fd = spawnPlayer(player, &pid);
            if (fd < 0) continue;
            child = pid;
            size_t written = 0;
            bool ok = true;
            const auto begin = std::chrono::steady_clock::now();
            while (ok && !quit) {
                // Le tube plein cadence normalement l'écriture ; ce garde-fou évite de tourner à
                // vide si le lecteur avale les données plus vite que le temps réel.
                const double ahead = static_cast<double>(written) / (Music::kRate * 4.0) -
                                     std::chrono::duration<double>(std::chrono::steady_clock::now() - begin).count();
                if (ahead > 0.25) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    continue;
                }
                music->render(buf, 1024);
                const char* p = reinterpret_cast<const char*>(buf);
                size_t left = sizeof(buf);
                while (left && !quit) {
                    ssize_t n = ::write(fd, p, left);
                    if (n < 0 && errno == EINTR) continue;
                    if (n <= 0) {
                        ok = false;
                        break;
                    }
                    p += n;
                    left -= static_cast<size_t>(n);
                    written += static_cast<size_t>(n);
                }
            }
            ::close(fd);
            reap();
            // Un lecteur qui a tourné plus de 2 s puis s'est arrêté : on n'en essaie pas d'autre.
            if (written > static_cast<size_t>(Music::kRate) * 4 * 2) break;
        }
    }
};

AudioOut::AudioOut() = default;
AudioOut::~AudioOut() { stop(); }

bool AudioOut::start(Music* music)
{
    if (d_ || !music) return false;
    std::signal(SIGPIPE, SIG_IGN);
    d_ = new Impl;
    d_->music = music;
    d_->thread = std::thread([d = d_] { d->run(); });
    return true;
}

void AudioOut::stop()
{
    if (!d_) return;
    d_->quit = true;
    // Débloque une écriture en attente dans le tube.
    pid_t pid = d_->child.load();
    if (pid > 0) ::kill(pid, SIGKILL);
    d_->thread.join();
    delete d_;
    d_ = nullptr;
}
#endif
