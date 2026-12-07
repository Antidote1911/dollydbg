// Défi 6 : interblocage. Deux threads prennent les deux mêmes verrous dans l'ordre inverse.
#include <cstdio>
#include <pthread.h>
#include <unistd.h>

static pthread_mutex_t g_accounts = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_journal = PTHREAD_MUTEX_INITIALIZER;
static int g_balance = 100;

void* transfer(void*)
{
    pthread_mutex_lock(&g_accounts);
    usleep(50000);
    pthread_mutex_lock(&g_journal); // attend le journal en tenant les comptes
    g_balance -= 10;
    pthread_mutex_unlock(&g_journal);
    pthread_mutex_unlock(&g_accounts);
    return nullptr;
}

void* audit(void*)
{
    pthread_mutex_lock(&g_journal);
    usleep(50000);
    pthread_mutex_lock(&g_accounts); // attend les comptes en tenant le journal
    std::printf("solde %d\n", g_balance);
    pthread_mutex_unlock(&g_accounts);
    pthread_mutex_unlock(&g_journal);
    return nullptr;
}

int main()
{
    pthread_t a, b;
    pthread_create(&a, nullptr, transfer, nullptr);
    pthread_create(&b, nullptr, audit, nullptr);
    pthread_join(a, nullptr);
    pthread_join(b, nullptr);
    std::puts("fini");
    return 0;
}
