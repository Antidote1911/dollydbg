// Paramètres optimisés au point d'entrée de la fonction (DWARF et CodeView).
volatile double inputRatio = -12.5;
volatile float inputWeight = 3.25f;
volatile double result;

extern "C" __attribute__((noinline)) void inspectFloat(double ratio, float weight)
{
    result = ratio + weight;
}

#ifndef _WIN32
struct Pair { int left, right; double amount; };
struct Duo { long long first, second; };
extern "C" __attribute__((noinline)) void inspectPair(Pair pair, Duo duo)
{
    result = pair.left + pair.right + pair.amount + duo.first - duo.second;
}
#endif

int run()
{
    inspectFloat(inputRatio, inputWeight);
#ifndef _WIN32
    inspectPair({-3, 99, 1.25}, {111, -222});
#endif
    return 0;
}

#ifdef _WIN32
extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
extern "C" void mainCRTStartup() { ExitProcess(run()); }
extern "C" { int _fltused = 0; }
#else
int main() { return run(); }
#endif
