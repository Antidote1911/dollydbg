/* CheatMagic - speedhack (Linux x86-64).
 *
 * Bibliothèque chargée dans le jeu (LD_PRELOAD au lancement, ou dlopen distant en cours de partie). Son
 * constructeur détourne clock_gettime et gettimeofday de la libc : le temps rendu au jeu s'écoule
 * 'cmspeed_speed' fois plus vite (ou moins vite). CheatMagic écrit directement cette variable dans la mémoire
 * du jeu. Le temps reste continu quand la vitesse change, et ne recule jamais.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

__attribute__((visibility("default"))) volatile double cmspeed_speed = 1.0;
__attribute__((visibility("default"))) volatile int cmspeed_hooked = 0; /* fonctions détournées */

#define NCLOCKS 16
struct anchor {
    int64_t real, virt, last;
    double speed;
    int init;
};
static struct anchor anchors[NCLOCKS];
static volatile int lock_;

static void lock(void)
{
    while (__atomic_exchange_n(&lock_, 1, __ATOMIC_ACQUIRE)) __builtin_ia32_pause();
}
static void unlock(void) { __atomic_store_n(&lock_, 0, __ATOMIC_RELEASE); }

static long raw_clock_gettime(clockid_t id, struct timespec* ts)
{
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "0"((long)SYS_clock_gettime), "D"((long)id), "S"(ts) : "rcx", "r11", "memory");
    return r;
}

static int hook_clock_gettime(clockid_t id, struct timespec* ts)
{
    long r = raw_clock_gettime(id, ts);
    if (r < 0) return -1;
    /* Temps CPU du processus / thread : inchangé. */
    if (id < 0 || id >= NCLOCKS || id == CLOCK_PROCESS_CPUTIME_ID || id == CLOCK_THREAD_CPUTIME_ID) return 0;
    const double sp = cmspeed_speed;
    struct anchor* a = &anchors[id];
    if (sp == 1.0 && !a->init) return 0;
    const int64_t real = (int64_t)ts->tv_sec * 1000000000LL + ts->tv_nsec;
    lock();
    if (!a->init) {
        a->real = a->virt = a->last = real;
        a->speed = sp;
        a->init = 1;
    }
    if (sp != a->speed && sp > 0) {
        a->virt += (int64_t)((double)(real - a->real) * a->speed);
        a->real = real;
        a->speed = sp;
    }
    int64_t v = a->virt + (int64_t)((double)(real - a->real) * a->speed);
    if (v < a->last) v = a->last;
    a->last = v;
    unlock();
    ts->tv_sec = v / 1000000000LL;
    ts->tv_nsec = v % 1000000000LL;
    return 0;
}

static int hook_gettimeofday(struct timeval* tv, void* tz)
{
    (void)tz;
    struct timespec ts;
    if (hook_clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
    if (tv) {
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
    }
    return 0;
}

/* Remplace le début de 'target' par « movabs rax, hook ; jmp rax » (12 octets). */
static int patch(void* target, void* hook)
{
    if (!target) return 0;
    const long page = sysconf(_SC_PAGESIZE);
    uintptr_t start = (uintptr_t)target & ~(uintptr_t)(page - 1);
    size_t len = ((uintptr_t)target + 12 - start + (size_t)page - 1) & ~(size_t)(page - 1);
    if (mprotect((void*)start, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return 0;
    unsigned char code[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    memcpy(code + 2, &hook, 8);
    memcpy(target, code, sizeof code);
    mprotect((void*)start, len, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char*)target, (char*)target + sizeof code);
    return 1;
}

__attribute__((constructor)) static void cmspeed_init(void)
{
    void* libc = dlopen("libc.so.6", RTLD_NOW | RTLD_NOLOAD);
    if (!libc) return;
    int n = 0;
    n += patch(dlsym(libc, "clock_gettime"), (void*)hook_clock_gettime);
    n += patch(dlsym(libc, "gettimeofday"), (void*)hook_gettimeofday);
    /* Ancien nom versionné, encore appelé par des binaires liés avant glibc 2.17. */
    void* old = dlvsym(libc, "clock_gettime", "GLIBC_2.2.5");
    if (old && old != dlsym(libc, "clock_gettime")) n += patch(old, (void*)hook_clock_gettime);
    cmspeed_hooked = n;
    dlclose(libc);
}
