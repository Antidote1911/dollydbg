// Défi du chef d'orchestre : un mot lu par scanf, transformé et comparé dans main.
#include <stdio.h>
#include <string.h>

int main(void)
{
    char word[32], out[32];
    printf("Password: ");
    if (scanf("%31s", word) != 1) return 1;
    size_t n = strlen(word);
    for (size_t i = 0; i < n; ++i) out[i] = (char)(((word[i] - 32) * 7 + 11) % 95 + 32);
    out[n] = 0;
    if (n == 7 && memcmp(out, "6%Xrr3/", 7) == 0) printf("Correct! Welcome, %s.\n", word);
    else printf("Wrong password.\n");
    return 0;
}
