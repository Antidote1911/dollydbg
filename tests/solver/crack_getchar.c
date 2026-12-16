// Défi du chef d'orchestre : caractères lus un à un par getchar, conditions mêlées.
#include <stdio.h>

int main(void)
{
    char s[16];
    int n = 0, c;
    while (n < 15 && (c = getchar()) != EOF && c != '\n') s[n++] = (char)c;
    s[n] = 0;
    int ok = n == 6;
    ok &= s[0] + s[5] == 'a' + 'z';
    ok &= (s[1] ^ s[2]) == ('b' ^ 'c');
    ok &= s[1] == 'b' + 0 * s[3];
    ok &= s[3] * 3 == 'd' * 3;
    ok &= s[4] - s[3] == 1;
    ok &= s[0] == 'a';
    puts(ok ? "Well done!" : "Nope.");
    return !ok;
}
