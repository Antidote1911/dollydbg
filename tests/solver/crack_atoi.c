// Défi du chef d'orchestre : nombre négatif donné en argument du programme, lu par atoi. Réponse : « -331 ».
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char** argv)
{
    if (argc < 2) {
        puts("Usage: crack_atoi <number>");
        return 1;
    }
    const int v = atoi(argv[1]);
    if (v * 3 - 7 == -1000) puts("Access granted");
    else puts("Access denied");
    return 0;
}
