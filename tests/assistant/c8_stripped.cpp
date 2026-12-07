// Défi 8 : compilé sans symboles ni informations de débogage (-s, sans -g).
// Une ligne sans « = » : strchr renvoie un pointeur nul, puis la valeur est lue juste après.
#include <cstdio>
#include <cstring>

static const char* g_lines[] = {"width=640", "height=480", "fullscreen", "depth=32"};

static int parseValue(const char* line)
{
    const char* equal = std::strchr(line, '=');
    int value = 0;
    for (const char* p = equal + 1; *p >= '0' && *p <= '9'; ++p) value = value * 10 + (*p - '0');
    return value;
}

int main()
{
    int total = 0;
    for (const char* line : g_lines) total += parseValue(line);
    std::printf("total %d\n", total);
    return 0;
}
