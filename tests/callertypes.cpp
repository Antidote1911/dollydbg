// Même nom de variable dans deux cadres, avec des types et des signes différents.
enum class Mode : unsigned char { Waiting = 1, Complete = 255 };
enum class Status : signed char { Retry = -1, Ready = 1 };
struct Flags { Mode mode; Status status; };
volatile int observed;

extern "C" __attribute__((noinline)) void inspectCaller(Status state)
{
    observed = int(state);
}

extern "C" __attribute__((noinline)) int typedCaller()
{
    using Phase = Mode;
    volatile Phase state = Mode::Complete;
    volatile Status previous = Status::Retry;
    volatile Mode unknown = static_cast<Mode>(200);
    volatile Flags flags{Mode::Waiting, Status::Retry};
    constexpr int adjustment = -19;
    inspectCaller(previous);
    return int(state) + int(previous) + int(unknown) + int(flags.mode) + adjustment;
}

#ifdef _WIN32
extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
extern "C" void mainCRTStartup() { ExitProcess(typedCaller()); }
#else
int main() { return typedCaller(); }
#endif
