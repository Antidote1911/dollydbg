// Crackme d'exemple des tutoriels de DollyDbg : un mot de passe de 10 caractères, vérifié caractère par caractère
// contre une table chiffrée. Volontairement simple : on le craque par un patch, puis on retrouve le mot de passe.
#include <cstdio>
#include <cstring>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

namespace {

// expected[i] = (motDePasse[i] + i) ^ 0x5A
const unsigned char expected[10] = {0x1E, 0x0A, 0x14, 0x15, 0x07, 0x68, 0x62, 0x6D, 0x60, 0x65};

NOINLINE bool checkPassword(const char* input)
{
    if (std::strlen(input) != sizeof expected) return false;
    for (unsigned i = 0; i < sizeof expected; ++i)
        if (static_cast<unsigned char>((input[i] + i) ^ 0x5A) != expected[i]) return false;
    return true;
}

} // namespace

int main()
{
    char line[64] = {};
    std::printf("Mot de passe : ");
    std::fflush(stdout);
    if (!std::fgets(line, sizeof line, stdin)) return 2;
    line[std::strcspn(line, "\r\n")] = 0;
    if (checkPassword(line)) {
        std::printf("Bravo, accès accordé !\n");
        return 0;
    }
    std::printf("Mot de passe incorrect.\n");
    return 1;
}
