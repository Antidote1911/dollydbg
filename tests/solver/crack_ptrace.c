// Défi du chef d'orchestre : anti-débogage. Sous un débogueur, ptrace(PTRACE_TRACEME) échoue et le programme ment
// (« Wrong ») quoi qu'on tape ; il refuse aussi LD_PRELOAD. Puis comparaison caractère par caractère d'une clé
// décalée. Réponse : « n0-d3bug ».
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>

int main(void)
{
    const int traced = ptrace(PTRACE_TRACEME, 0, 0, 0) == -1;
    const int preloaded = getenv("LD_PRELOAD") != NULL;
    char line[64];
    printf("Password: ");
    if (!fgets(line, sizeof line, stdin)) return 1;
    line[strcspn(line, "\n")] = 0;
    static const char shifted[] = "p2/f5dwi"; // chaque caractère + 2
    int good = strlen(line) == 8;
    for (int i = 0; good && i < 8; ++i) good = line[i] + 2 == shifted[i];
    if (good && !traced && !preloaded) puts("Correct password!");
    else puts("Wrong password.");
    return 0;
}
