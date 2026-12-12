// Défi 9 : tas corrompu. Le tampon d'un nom est alloué pour 8 octets, la copie en écrit plus : l'en-tête du bloc
// suivant est écrasé, et free() s'en aperçoit plus tard (abort « free(): invalid next size »), loin de la faute.
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Player {
    char* name;
    int* scores;
};

static Player* newPlayer(const char* name)
{
    Player* p = static_cast<Player*>(std::malloc(sizeof(Player)));
    p->name = static_cast<char*>(std::malloc(8)); // place pour 7 caractères et le zéro final
    p->scores = static_cast<int*>(std::calloc(4, sizeof(int)));
    std::strcpy(p->name, name);
    return p;
}

static void deletePlayer(Player* p)
{
    std::free(p->scores);
    std::free(p->name);
    std::free(p);
}

int main()
{
    const char* names[] = {"Ana", "Bob", "Maximilien-Alexandre de la Tour"};
    for (const char* n : names) {
        Player* p = newPlayer(n);
        std::printf("%s\n", p->name);
        deletePlayer(p);
    }
    return 0;
}
