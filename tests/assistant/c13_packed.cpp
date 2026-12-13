// Défi 13 : programme ordinaire compressé par UPX (run.sh). À l'arrêt au point d'entrée, seul le code de
// l'amorce est lisible ; la réponse demande de laisser le programme se décompresser.
#include <cstdio>
#include <cstdlib>

__attribute__((noinline)) static bool usableWidth(int width)
{
    return width <= 4096 && width % 48 == 0;
}

int main(int argc, char** argv)
{
    const int width = argc > 1 ? std::atoi(argv[1]) : 1000;
    if (!usableWidth(width)) {
        std::puts("Largeur d'image refusee");
        return 1;
    }
    std::puts("Largeur d'image acceptee");
    return 0;
}
