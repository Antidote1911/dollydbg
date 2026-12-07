// DollyDbg - sonde du mode furtif : les contrôles anti-débogage courants sous Linux.
//
// Écrit ses constats dans le fichier nommé par $STEALTHPROBE_OUT (sinon sur la sortie standard) :
//   tracerpid=N  valeur de TracerPid lue dans /proc/self/status avant tout appel à ptrace
//   traceme=R    résultat du premier ptrace(PTRACE_TRACEME) : 0 sans débogueur, -1 sinon
//   traceme2=R   résultat du second : -1 dans tous les cas
//   tracerpid2=N TracerPid relu ensuite : le PID du parent sans débogueur
//   ppid=N       PID du parent
// Avec $STEALTHPROBE_SIGNAL, s'envoie d'abord SIGUSR1 (le test s'y arrête pour tracer la suite pas à pas).
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <unistd.h>

static int tracerPid()
{
    char buf[4096];
    const int fd = ::open("/proc/self/status", O_RDONLY);
    if (fd < 0) return -1;
    const ssize_t n = ::read(fd, buf, sizeof buf - 1);
    ::close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char* p = std::strstr(buf, "TracerPid:");
    return p ? std::atoi(p + 10) : -1;
}

int main()
{
    if (std::getenv("STEALTHPROBE_SIGNAL")) std::raise(SIGUSR1);
    const int tp = tracerPid();
    const long t1 = ::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
    const long t2 = ::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);
    const int tp2 = tracerPid();
    const char* out = std::getenv("STEALTHPROBE_OUT");
    std::FILE* f = out ? std::fopen(out, "w") : stdout;
    if (!f) return 2;
    std::fprintf(f, "tracerpid=%d traceme=%ld traceme2=%ld tracerpid2=%d ppid=%d\n", tp, t1, t2, tp2, static_cast<int>(::getppid()));
    if (f != stdout) std::fclose(f);
    return 0;
}
