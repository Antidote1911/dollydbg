// Défi 2 : division entière par zéro, le nombre d'éléments retenus par un filtre valant 0.
#include <cstdio>

int countAbove(const int* v, int n, int threshold)
{
    int c = 0;
    for (int i = 0; i < n; ++i)
        if (v[i] > threshold) ++c;
    return c;
}

int average(const int* v, int n)
{
    int sum = 0;
    for (int i = 0; i < n; ++i) sum += v[i];
    return sum / n;
}

int main()
{
    const int scores[] = {12, 7, 3};
    const int kept = countAbove(scores, 3, 20); // aucun score au-dessus de 20
    std::printf("moyenne : %d\n", average(scores, kept));
    return 0;
}
