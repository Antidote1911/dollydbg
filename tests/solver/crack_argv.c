// Défi du chef d'orchestre : la clé est le premier argument du programme, chaque caractère passe par une table.
#include <stdio.h>
#include <string.h>

static unsigned char box(unsigned char c) { return (unsigned char)((c * 167u + 13u) ^ 0x5au); }

int main(int argc, char** argv)
{
    if (argc < 2) {
        printf("Usage: %s <key>\n", argv[0]);
        return 2;
    }
    const char* k = argv[1];
    unsigned sum = 0;
    for (const char* p = k; *p; ++p) sum = sum * 31u + box((unsigned char)*p);
    if (strlen(k) == 4 && k[0] == 'K' && sum == 0x004b4e72u) puts("Access granted");
    else puts("Access denied");
    return 0;
}
