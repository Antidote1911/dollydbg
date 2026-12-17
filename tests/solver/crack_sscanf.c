// Défi du chef d'orchestre : la ligne tapée est découpée par sscanf("%d-%x") ; deux nombres, l'un décimal, l'autre
// hexadécimal, séparés par un tiret. Une réponse : « 707-beef » (blancs, signe et 0x sont aussi acceptés).
#include <stdio.h>

int main(void)
{
    char line[64];
    int a, b;
    printf("Code: ");
    if (!fgets(line, sizeof line, stdin)) return 1;
    if (sscanf(line, "%d-%x", &a, &b) == 2 && a * 7 == 4949 && b == 0xbeef) puts("Congratulations!");
    else puts("Nope.");
    return 0;
}
