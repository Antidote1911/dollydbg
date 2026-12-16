// Programme qui ne contient ses textes que chiffrés (tests/hidden_texts.lua) : aucun n'est lisible dans le fichier.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__GNUC__)
#define APART __attribute__((noinline, noclone))
#endif

// 1. Rendu dans un tampon fixe. « secret.example.org », « /etc/shadow.bak »
static const unsigned char kFirst[] = {0x29, 0x3e, 0x3f, 0x2f, 0x3b, 0x2b, 0x4e, 0x04, 0x1a, 0x02, 0x09, 0x15, 0x0a, 0x02, 0x46, 0x06, 0x18, 0x0c};
static const unsigned char kSecond[] = {0x75, 0x3e, 0x28, 0x3e, 0x71, 0x2c, 0x08, 0x00, 0x06, 0x0c, 0x13, 0x4b, 0x04, 0x06, 0x03};
APART const char* reveal(const unsigned char* data, int size)
{
    static char text[64];
    for (int i = 0; i < size; ++i) text[i] = (char)(data[i] ^ (0x5a + i));
    text[size] = 0;
    return text;
}

// 2. Écrit chez l'appelant, avec une clé. « open the vault »
static const unsigned char kThird[] = {0x04, 0x15, 0x00, 0x05, 0x45, 0x11, 0x03, 0x00, 0x45, 0x1d, 0x04, 0x10, 0x07, 0x11};
APART void decode(char* out, const unsigned char* data, unsigned size, const char* key)
{
    const unsigned n = (unsigned)strlen(key);
    for (unsigned i = 0; i < size; ++i) out[i] = (char)(data[i] ^ key[i % n]);
    out[size] = 0;
}

// 3. Alloué, octets formés par le code. « token-4711 »
APART char* build(unsigned seed)
{
    static const unsigned char k[] = {0x73, 0x6d, 0x68, 0x61, 0x69, 0x27, 0x2d, 0x2f, 0x28, 0x27};
    char* p = malloc(sizeof k + 1);
    for (unsigned i = 0; i < sizeof k; ++i) p[i] = (char)(k[i] + seed + i);
    p[sizeof k] = 0;
    return p;
}

APART int mix(int a, int b, int c, int d, int e, int f, int g) { return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g; }
APART double scale(int a) { return a * 1.5; }
APART int crash(int* p) { return *p + 1; }

int main(int argc, char** argv)
{
    char text[64];
    puts(reveal(kFirst, sizeof kFirst));
    if (argc > 3) puts(reveal(kSecond, sizeof kSecond)); // jamais exécuté
    decode(text, kThird, sizeof kThird, "kee");
    puts(text);
    char* t = build(1);
    puts(t);
    free(t);
    if (argc > 3) puts(build((unsigned)argc)); // inconnu sans exécuter
    printf("%d %f\n", mix(argc, 2, 3, 4, 5, 6, 7), scale(argc));
    if (argc > 4) return crash((int*)argv[argc]);
    getchar();
    return 0;
}
