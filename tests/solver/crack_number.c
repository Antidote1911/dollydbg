// Défi du chef d'orchestre : numéro de série lu par scanf("%u"), mélangé (XOR, multiplication, décalage), plus une
// condition de reste. Réponse : 3141592653 (le mélange est réversible : c'est la seule).
#include <stdio.h>

int main(void)
{
    unsigned n;
    printf("Serial: ");
    if (scanf("%u", &n) != 1) {
        puts("Invalid input.");
        return 1;
    }
    unsigned x = n ^ 0x5A5A5A5Au;
    x *= 2654435761u;
    x ^= x >> 15;
    if (n % 7 == 3 && x == 0xe1522840u) puts("Access granted");
    else puts("Access denied");
    return 0;
}
