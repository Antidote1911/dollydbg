// CheatMagic - petit "jeu" de démonstration pour s'entraîner (et pour les tests).
// Les valeurs évoluent toutes seules (vie qui baisse, or qui monte...). Ctrl+C pour quitter.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>

#ifdef _WIN32
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif

struct Player {
    char name[16] = "Heros";
    int32_t health = 100;
    float mana = 50.0f;
    double experience = 0.0;
    int64_t gold = 1000;
};

struct World {
    int32_t level = 1;
    int32_t padding[9] = {};
    Player* player = nullptr; // chaîne de pointeurs : [testgame+g_world] -> world -> player
};

World* g_world = nullptr; // variable statique (dans le .bss du module)

#if defined(__GNUC__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE __declspec(noinline)
#endif

NOINLINE void takeDamage(Player* p, int amount)
{
    p->health -= amount; // l'instruction qui écrit la vie (à trouver avec « Qu'est-ce qui écrit ici ? »)
    if (p->health <= 0) {
        std::printf("  *** Vous êtes mort ! On recommence. ***\n");
        p->health = 100;
    }
}

NOINLINE void earnGold(Player* p, int amount) { p->gold += amount; }

// Statistiques sans effet sur le jeu : un switch dense, compilé en table de sauts (analyse statique).
int g_stats[8] = {};
NOINLINE void tally(unsigned kind)
{
    switch (kind) {
    case 0: g_stats[0] += 1; break;
    case 1: g_stats[1] += 3; break;
    case 2: g_stats[2] ^= 5; break;
    case 3: g_stats[3] -= 7; break;
    case 4: g_stats[4] = g_stats[4] * 3 + 1; break;
    case 5: g_stats[5] = g_stats[0] + g_stats[1]; break;
    case 6: g_stats[6] = (g_stats[6] << 1) | 1; break;
    default: break;
    }
}

int main(int argc, char** argv)
{
    int tickMs = 1000;
    if (argc > 1 && std::strcmp(argv[1], "--fast") == 0) tickMs = 100;
    g_world = new World;
    g_world->player = new Player;
    Player* p = g_world->player;
    std::printf("TestGame CheatMagic - PID %d\n", static_cast<int>(getpid()));
    std::printf("(adresse vie : %p, debug)\n", static_cast<void*>(&p->health));
    std::fflush(stdout);
    for (unsigned tick = 0;; ++tick) {
        if (tick % 3 == 0) takeDamage(p, 7);
        p->mana += 1.5f;
        if (p->mana > 100.f) p->mana = 0.f;
        p->experience += 12.25;
        if (tick % 5 == 0) earnGold(p, 25);
        tally(tick % 9);
        std::printf("[%s] Vie: %d  Mana: %.1f  XP: %.2f  Or: %lld\n", p->name, p->health, p->mana, p->experience,
                    static_cast<long long>(p->gold));
        std::fflush(stdout);
        std::this_thread::sleep_for(std::chrono::milliseconds(tickMs));
    }
}
