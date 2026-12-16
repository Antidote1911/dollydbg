// Défi du chef d'orchestre : ligne lue par fgets, vérifiée par une fonction à part (XOR avec une clé).
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) int check(const char* s)
{
    static const unsigned char want[] = {0x72, 0x31, 0x27, 0x2d, 0x75, 0x34, 0x3c, 0x3b};
    if (strlen(s) != sizeof want) return 0;
    for (size_t i = 0; i < sizeof want; ++i)
        if ((unsigned char)(s[i] ^ (0x42 + i)) != want[i]) return 0;
    return 1;
}

int main(void)
{
    char line[64];
    printf("Mot de passe : ");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    line[strcspn(line, "\n")] = 0;
    if (check(line)) puts("Bravo, c'est le bon mot de passe !");
    else puts("Raté.");
    return 0;
}
