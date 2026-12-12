// Défi 3 : débordement d'un tampon de pile (strcpy) détecté par le protecteur de pile (abort).
#include <cstdio>
#include <cstring>

void greet(const char* name)
{
    char buffer[16];
    std::strcpy(buffer, "Bonjour ");
    std::strcat(buffer, name); // aucun contrôle de longueur
    std::puts(buffer);
}

int main()
{
    greet("Ada");
    greet("Maximilien-Alexandre de la Tour");
    return 0;
}
