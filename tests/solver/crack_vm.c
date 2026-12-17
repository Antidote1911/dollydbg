// Défi du chef d'orchestre : la vérification est un petit programme (bytecode) exécuté par une machine à pile. Le mot
// de passe n'apparaît nulle part ; chaque caractère est chiffré puis comparé par l'interprète. Réponse : « VM-r0cks ».
#include <stdio.h>
#include <string.h>

static const unsigned char code[] = {6, 8, 1, 0, 2, 19, 3, 2, 0, 4, 5, 69, 1, 1, 2, 55, 3, 2, 3, 4, 5, 125, 1, 2, 2, 66, 3, 2, 6, 4, 5, 117, 1, 3, 2, 153, 3, 2, 9, 4, 5, 244, 1, 4, 2, 90, 3, 2, 12, 4, 5, 118, 1, 5, 2, 33, 3, 2, 15, 4, 5, 81, 1, 6, 2, 119, 3, 2, 18, 4, 5, 46, 1, 7, 2, 15, 3, 2, 21, 4, 5, 145, 0};

static int run(const char* in)
{
    unsigned char stack[16];
    int sp = 0, ok = 1;
    for (size_t pc = 0;;) {
        switch (code[pc++]) {
        case 0: return ok;
        case 1: stack[sp++] = (unsigned char)in[code[pc++]]; break;
        case 2: stack[sp++] = code[pc++]; break;
        case 3: --sp; stack[sp - 1] ^= stack[sp]; break;
        case 4: --sp; stack[sp - 1] += stack[sp]; break;
        case 5: ok &= stack[--sp] == code[pc++]; break;
        case 6: ok &= strlen(in) == code[pc++]; break;
        default: return 0;
        }
    }
}

int main(void)
{
    char buffer[64];
    printf("Password: ");
    if (scanf("%63s", buffer) != 1) return 1;
    puts(run(buffer) ? "Access granted." : "Access denied.");
    return 0;
}
