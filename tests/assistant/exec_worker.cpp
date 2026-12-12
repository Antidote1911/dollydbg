#include <cstdio>
#include <unistd.h>

// Cette fonction fournit une instruction éditable. Le lanceur ne l'exécute jamais.
extern "C" [[gnu::noinline]] int sampleValue(int value) { return value + 1; }

int main(int argc, char** argv)
{
    if (argc != 2 && argc != 3) return 1;
    std::printf("%p\n", reinterpret_cast<void*>(&sampleValue));
    std::fflush(stdout);
    if (std::getchar() == EOF) return 2;
    ::execl(argv[1], argv[1], argc == 3 ? argv[2] : "--fast", static_cast<char*>(nullptr));
    return 3;
}
