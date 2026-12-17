// Défi du chef d'orchestre : la clé passe par des fonctions de la bibliothèque C que l'émulation ne connaît pas
// (toupper, strrchr, strstr) et qu'elle exécute dans libc. Réponse : « lib-c4ll ».
#include <ctype.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    char key[64], upper[64];
    printf("Key: ");
    if (!fgets(key, sizeof key, stdin)) return 1;
    key[strcspn(key, "\n")] = 0;
    size_t n = strlen(key);
    for (size_t i = 0; i <= n; ++i) upper[i] = (char)toupper((unsigned char)key[i]);
    const char* dash = strrchr(key, '-');
    if (n == 8 && dash == key + 3 && strstr(upper, "C4LL") == upper + 4 && !strncmp(key, "lib", 3) && !strcmp(key + 4, "c4ll"))
        puts("Congratulations!");
    else
        puts("Try again.");
    return 0;
}
