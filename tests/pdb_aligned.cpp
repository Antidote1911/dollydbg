// Deux bases différentes dans le même cadre x86 : EBP pour arg, VFRAME aligné pour les locales.
extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
volatile int result;
extern "C" __declspec(noinline) int aligned32(int arg)
{
    alignas(32) volatile int values[4] = {arg, arg + 1, arg + 2, arg + 3};
    volatile int scalar = arg + 12;
    result = values[2] + scalar; // check32
    return result;
}
extern "C" __declspec(noinline) int aligned16(int arg)
{
    alignas(16) volatile int values[4] = {arg, arg + 1, arg + 2, arg + 3};
    volatile int scalar = arg + 12;
    result = values[2] + scalar; // check16
    return result;
}
extern "C" void mainCRTStartup()
{
    aligned32(31);
    ExitProcess(aligned16(17));
}
