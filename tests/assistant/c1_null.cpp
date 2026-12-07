// Défi 1 : plantage dans strlen, appelé avec le résultat nul d'une recherche de clé absente.
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct Entry {
    const char* key;
    const char* value;
};
static Entry g_config[] = {{"host", "localhost"}, {"port", "8080"}, {"user", "admin"}};

const char* lookup(const char* key)
{
    for (auto& e : g_config)
        if (std::strcmp(e.key, key) == 0) return e.value;
    return nullptr; // clé absente
}

int portNumber() { return std::atoi(lookup("port")); }
size_t timeoutLength() { return std::strlen(lookup("timeout")); } // « timeout » n'existe pas

int main()
{
    std::printf("port %d\n", portNumber());
    std::printf("timeout %zu\n", timeoutLength());
    return 0;
}
