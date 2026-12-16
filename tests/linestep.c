// Pas à pas par ligne (tests/linestep.lua). Les lignes sont repérées par leur commentaire.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

volatile int sink;

__attribute__((noinline)) int factorial(int n)
{
    if (n < 2) return 1;              // fin
    int below = factorial(n - 1);     // recursion
    return n * below;                 // produit
}

__attribute__((noinline)) int twice(int x)
{
    int y = x * 2;                    // double
    return y;                         // rendu
}

static int compare(const void* a, const void* b) { return *(const int*)a - *(const int*)b; }

int main(void)
{
    char text[32];
    int numbers[3] = {3, 1, 2};       // debut
    sink = factorial(5);              // appel
    strcpy(text, "abc");              // libc
    for (int i = 0; i < 2; ++i)       // boucle
        sink += twice(i);             // corps
    qsort(numbers, 3, sizeof(int), compare); // tri
    printf("%s %d\n", text, sink);    // affiche
    return 0;                         // sortie
}
