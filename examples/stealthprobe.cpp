// DollyDbg - sonde du mode furtif : les contrôles anti-débogage courants sous Linux.
//
// Écrit ses constats dans le fichier nommé par $STEALTHPROBE_OUT (sinon sur la sortie standard) :
//   tracerpid=N  valeur de TracerPid lue dans /proc/self/status avant tout appel à ptrace
//   traceme=R    résultat du premier ptrace(PTRACE_TRACEME) : 0 sans débogueur, -1 sinon
//   traceme2=R   résultat du second : -1 dans tous les cas
//   tracerpid2=N TracerPid relu ensuite : le PID du parent sans débogueur
//   ppid=N       PID du parent
//   parent=NOM   nom du parent, lu dans /proc/<ppid>/comm
//   exe=NOM      son exécutable, par readlink de /proc/<ppid>/exe (nom de fichier seulement)
// Avec $STEALTHPROBE_SIGNAL, s'envoie d'abord SIGUSR1 (le test s'y arrête pour tracer la suite pas à pas).
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <unistd.h>

// Fonction assembleur sans taille dans la table des symboles, suivie de remplissage puis d'une autre fonction :
// le test des noms vérifie que le remplissage n'est pas nommé d'après elle.
__asm__(".text\n"
        ".p2align 6\n"
        ".globl nosize_probe\n"
        ".type nosize_probe, @function\n"
        "nosize_probe:\n"
        "  xorl %eax, %eax\n"
        "  ret\n"
        ".p2align 6, 0x90\n"
        ".globl sized_probe\n"
        ".type sized_probe, @function\n"
        "sized_probe:\n"
        "  ret\n"
        ".size sized_probe, .-sized_probe\n");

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

static void parentName(char* comm, size_t csize, char* exe, size_t esize)
{
    char path[64];
    std::snprintf(path, sizeof path, "/proc/%d/comm", static_cast<int>(::getppid()));
    comm[0] = exe[0] = '\0';
    const int fd = ::open(path, O_RDONLY);
    if (fd >= 0) {
        const ssize_t n = ::read(fd, comm, csize - 1);
        ::close(fd);
        comm[n > 0 ? n : 0] = '\0';
        if (char* nl = std::strchr(comm, '\n')) *nl = '\0';
    }
    char link[256];
    std::snprintf(path, sizeof path, "/proc/%d/exe", static_cast<int>(::getppid()));
    const ssize_t n = ::readlink(path, link, sizeof link - 1);
    if (n > 0) {
        link[n] = '\0';
        const char* base = std::strrchr(link, '/');
        std::snprintf(exe, esize, "%s", base ? base + 1 : link);
    }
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
    char comm[64], exe[256];
    parentName(comm, sizeof comm, exe, sizeof exe);
    std::fprintf(f, "tracerpid=%d traceme=%ld traceme2=%ld tracerpid2=%d ppid=%d parent=%s exe=%s\n", tp, t1, t2, tp2,
                 static_cast<int>(::getppid()), comm, exe);
    if (f != stdout) std::fclose(f);
    return 0;
}
