// Défi du chef d'orchestre : la clé n'est jamais comparée, seule son empreinte FNV-1a (32 bits) l'est, avec une longueur
// de 6 lettres imprimables. Plusieurs clés conviennent (« Hy6r!d » en est une) : toute réponse vérifiée est bonne.
#include <stdio.h>
#include <string.h>

static unsigned fnv1a(const char* s)
{
    unsigned h = 0x811c9dc5u;
    for (; *s; ++s) h = (h ^ (unsigned char)*s) * 0x01000193u;
    return h;
}

int main(void)
{
    char key[64];
    printf("Key: ");
    if (!fgets(key, sizeof key, stdin)) return 1;
    key[strcspn(key, "\n")] = 0;
    if (strlen(key) == 6 && fnv1a(key) == 0x7d438737u) puts("Well done, valid key!");
    else puts("Nope.");
    return 0;
}
