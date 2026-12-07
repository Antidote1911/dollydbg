// Défi 4 : blocage. La boucle attend un indicateur posé par un thread qui n'est jamais démarré.
#include <cstdio>
#include <cstdlib>
#include <pthread.h>
#include <unistd.h>

static volatile bool g_ready = false;

void* worker(void*)
{
    usleep(10000);
    g_ready = true;
    return nullptr;
}

void startWorker(bool enabled)
{
    if (!enabled) return; // la variable d'environnement WORKER n'est jamais définie
    pthread_t t;
    pthread_create(&t, nullptr, worker, nullptr);
    pthread_detach(t);
}

int main()
{
    startWorker(std::getenv("WORKER") != nullptr);
    while (!g_ready) usleep(1000);
    std::puts("prêt");
    return 0;
}
