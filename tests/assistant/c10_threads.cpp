// Défi 10 : plusieurs threads. Chaque thread additionne une tranche d'un tableau ; la taille des tranches est
// calculée en octets au lieu d'éléments (8 fois trop grande) : un thread secondaire lit hors du tableau.
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>

struct Slice {
    const double* data;
    size_t first, count;
    double sum = 0;
};

static void sumSlice(Slice* s)
{
    for (size_t i = 0; i < s->count; ++i) s->sum += s->data[s->first + i];
}

int main()
{
    const size_t n = 100000;
    const int threads = 6;
    const size_t bytes = n * sizeof(double);
    double* values = static_cast<double*>(std::malloc(bytes));
    for (size_t i = 0; i < n; ++i) values[i] = 1.0;

    const size_t per = bytes / threads; // éléments par thread
    std::vector<Slice> slices(threads);
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t) {
        slices[t] = {values, t * per, per};
        pool.emplace_back(sumSlice, &slices[t]);
    }
    double total = 0;
    for (int t = 0; t < threads; ++t) {
        pool[t].join();
        total += slices[t].sum;
    }
    std::printf("total %.0f\n", total);
    return 0;
}
