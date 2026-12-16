// Textes déchiffrés sur place (tests/hidden_inline.lua) : le déchiffrement est recopié dans chaque fonction, sans appel à
// rejouer, et derrière des conditions que personne ne connaît. Aucun texte n'est lisible dans le fichier.
#include <stdio.h>
#include <stdlib.h>
#ifdef _MSC_VER
#define INTO __forceinline
#define APART __declspec(noinline)
#else
#define INTO inline __attribute__((always_inline))
#define APART __attribute__((noinline, noclone))
#endif

// Modifiables : le compilateur ne peut pas les déchiffrer lui-même.
#define K(c) (unsigned char)((c) ^ 0x21)
unsigned char gLighthouse[] = {K('l'), K('i'), K('g'), K('h'), K('t'), K('h'), K('o'), K('u'), K('s'), K('e'), K('-'), K('9'), K('0'), K('4')};
unsigned char gCurtain[] = {K('b'), K('e'), K('h'), K('i'), K('n'), K('d'), K(' '), K('t'), K('h'), K('e'), K(' '), K('c'),
                            K('u'), K('r'), K('t'), K('a'), K('i'), K('n'), K('s'), K(','), K(' '), K('a'), K(' '), K('k'), K('e'), K('y')};
unsigned char gLadder[] = {'w' + 3, 'o' + 3, 'o' + 3, 'd' + 3, 'e' + 3, 'n' + 3, ' ' + 3, 'l' + 3, 'a' + 3, 'd' + 3, 'd' + 3, 'e' + 3, 'r' + 3, 3};
unsigned char gRolling[] = {'h' ^ 7, 'a' ^ 8, 'r' ^ 9, 'b' ^ 10, 'o' ^ 11, 'u' ^ 12, 'r' ^ 13, '/' ^ 14, 'g' ^ 15, 'a' ^ 16, 't' ^ 17, 'e' ^ 18};
volatile unsigned char gKey = 0x21;

static INTO void reveal(char* out, const unsigned char* data, int size, unsigned char key)
{
    for (int i = 0; i < size; ++i) out[i] = (char)(data[i] ^ key);
    out[size] = 0;
}

// Le même tampon sert deux fois, dans deux branches dont une sort de la fonction.
APART int branches(int n)
{
    char text[40];
    if (n > 1000) return 3;
    if (n > 5) {
        reveal(text, gLighthouse, sizeof gLighthouse, gKey);
        puts(text);
        return 4;
    }
    reveal(text, gCurtain, sizeof gCurtain, gKey);
    puts(text);
    return n;
}

// En place, jusqu'au zéro final.
APART void inPlace(int n)
{
    if (n < 100) return;
    for (unsigned char* p = gLadder;; ++p) {
        *p = (unsigned char)(*p - 3);
        if (!*p) break;
    }
    puts((const char*)gLadder);
}

// Clé qui change à chaque octet, tampon alloué.
APART void rolling(int n)
{
    if (n < 100) return;
    char* text = malloc(sizeof gRolling + 1);
    for (int i = 0; i < (int)sizeof gRolling; ++i) text[i] = (char)(gRolling[i] ^ (7 + i));
    text[sizeof gRolling] = 0;
    puts(text);
    free(text);
}

// Ce calcul ne donne pas de texte, et celui-ci dépend de ce qu'on lui passe : rien à signaler.
APART unsigned sum(const unsigned char* p, int n)
{
    unsigned h = 0x811c9dc5;
    for (int i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u;
    return h;
}
APART void unknown(char* p, int n, char key)
{
    for (int i = 0; i < n; ++i) p[i] = (char)(p[i] ^ key);
}

int main(int argc, char** argv)
{
    printf("%d\n", branches(argc));
    inPlace(argc);
    rolling(argc);
    printf("%u\n", sum((const unsigned char*)argv[0], argc));
    unknown(argv[0], 1, (char)argc);
    getchar();
    return 0;
}
