// Accès à la C dans les expressions surveillées (tests/members.lua). Sans en-tête : compilé aussi pour Windows.
#ifdef _WIN32
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

struct Flags { unsigned enabled : 1; signed delta : 6; unsigned count : 10; };
struct Position { float x, y; };
struct Entity { int id; Position at; };
struct Player : Entity {
    const char* name;
    int health;
    union {
        int mana;
        float rage;
    };
    short bag[2][3];
    Player* next;
    Flags flags;
};
typedef Player* PlayerRef;
struct World {
    unsigned char level;
    PlayerRef players[12];
    Player boss;
};

World world;
Player hero, rival;
volatile int sink;

NOINLINE int countFlags(const Flags* flags) { return flags->count; }

NOINLINE void inspect(Player* player, Player& other, int i, int* numbers)
{
    Flags localFlags = player->flags;
    int grid[2][3];
    for (int n = 0; n < 6; ++n) grid[n / 3][n % 3] = n + 20;
    sink = player->health + other.health + numbers[i] + grid[i & 1][0]; // arret
}

int run()
{
    int numbers[20];
    for (int n = 0; n < 20; ++n) numbers[n] = n * n;
    hero.flags = {1, -17, 777};
    sink = countFlags(&hero.flags);
    hero.id = 7;
    hero.at.x = 1.5f;
    hero.name = "Heros";
    hero.health = -100;
    hero.mana = 42;
    hero.bag[1][2] = 12;
    hero.next = &rival;
    rival.name = "Rival";
    rival.health = 80;
    world.level = 200;
    world.players[0] = &hero;
    world.players[11] = &rival;
    world.boss.health = 999;
    inspect(&hero, rival, 4, numbers);
    return 0;
}

#ifdef _WIN32
extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
extern "C" void mainCRTStartup() { ExitProcess(run()); }
extern "C" { int _fltused = 0; }
#else
int main() { return run(); }
#endif
