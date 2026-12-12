#include <csignal>
#include <cstdio>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

int main()
{
    std::thread worker([] {
        std::printf("WITNESS %d %ld\n", getpid(), syscall(SYS_gettid));
        std::fflush(stdout);
        std::raise(SIGABRT);
    });
    worker.join();
}
