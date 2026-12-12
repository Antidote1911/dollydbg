// DollyDbg - sonde du temps caché : ce qu'un programme mesure quand il se chronomètre lui-même.
//
// Écrit dans le fichier nommé par $TIMEPROBE_OUT (sinon sur la sortie standard) :
//   vdso=0|1      le vDSO est annoncé au programme (getauxval(AT_SYSINFO_EHDR))
//   loop_us=N     durée d'une boucle de calcul, lue par std::chrono (clock_gettime)
//   loop_tsc=N    la même, en tops de rdtsc
//   thread_tsc=N  écart entre deux rdtsc consécutifs dans un autre thread
//   sleep_us=N    durée mesurée d'un sleep_for de 50 ms
//   wait_us=N     durée mesurée d'un condition_variable::wait_for de 50 ms (échéance absolue)
//   until_us=N    durée mesurée d'un sleep_until à 50 ms (clock_nanosleep absolu)
// Avec $TIMEPROBE_SIGNAL, s'envoie d'abord SIGUSR1 (le test s'y arrête, puis trace la boucle pas à pas).
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <sys/auxv.h>
#include <thread>
#include <x86intrin.h>

using Clock = std::chrono::steady_clock;

// Constantes d'algorithmes connus, pour le test de l'analyse (« Constantes connues ») : FNV-1a, djb2 et le début
// de la table CRC32.
__attribute__((noinline)) static uint32_t fnv1a(const char* s)
{
    uint32_t h = 0x811C9DC5u;
    for (; *s; ++s) h = (h ^ static_cast<unsigned char>(*s)) * 0x01000193u;
    return h;
}
__attribute__((noinline)) static uint32_t djb2(const char* s)
{
    uint32_t h = 5381;
    for (; *s; ++s) h = h * 33 + static_cast<unsigned char>(*s);
    return h;
}
extern const uint32_t kCrcTable[8];
const uint32_t kCrcTable[8] = {0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3};

static long long us(Clock::duration d) { return std::chrono::duration_cast<std::chrono::microseconds>(d).count(); }

int main()
{
    const bool vdso = ::getauxval(AT_SYSINFO_EHDR) != 0;
    volatile uint32_t sink = fnv1a(std::getenv("TIMEPROBE_OUT") ? "a" : "b") ^ djb2(std::getenv("TIMEPROBE_SIGNAL") ? "c" : "dd") ^ kCrcTable[vdso ? 3 : 5];
    (void)sink;
    if (std::getenv("TIMEPROBE_SIGNAL")) std::raise(SIGUSR1);
    const auto t0 = Clock::now();
    const uint64_t c0 = __rdtsc();
    volatile uint32_t x = 0;
    for (int i = 0; i < 5000; ++i) x = x + static_cast<uint32_t>(i) * 2654435761u;
    const uint64_t c1 = __rdtsc();
    const auto t1 = Clock::now();
    if (std::getenv("TIMEPROBE_SIGNAL")) std::raise(SIGUSR2);

    uint64_t threadTsc = 0;
    std::thread th([&] {
        const uint64_t a = __rdtsc();
        const uint64_t b = __rdtsc();
        threadTsc = b - a;
    });
    th.join();

    const auto s0 = Clock::now();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const auto s1 = Clock::now();

    std::mutex m;
    std::condition_variable cv;
    std::unique_lock lock(m);
    const auto w0 = Clock::now();
    cv.wait_for(lock, std::chrono::milliseconds(50), [] { return false; });
    const auto w1 = Clock::now();

    const auto u0 = Clock::now();
    std::this_thread::sleep_until(u0 + std::chrono::milliseconds(50));
    const auto u1 = Clock::now();

    const char* out = std::getenv("TIMEPROBE_OUT");
    std::FILE* f = out ? std::fopen(out, "w") : stdout;
    if (!f) return 2;
    std::fprintf(f, "vdso=%d loop_us=%lld loop_tsc=%llu thread_tsc=%llu sleep_us=%lld wait_us=%lld until_us=%lld\n", vdso ? 1 : 0,
                 us(t1 - t0), static_cast<unsigned long long>(c1 - c0), static_cast<unsigned long long>(threadTsc), us(s1 - s0),
                 us(w1 - w0), us(u1 - u0));
    if (f != stdout) std::fclose(f);
    return 0;
}
