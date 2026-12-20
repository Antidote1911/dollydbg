extern "C" __declspec(dllimport) void __stdcall ExitProcess(unsigned);
volatile int result;
extern "C" __declspec(noinline) int inspectRelative(int, int, int, int, int arg)
{
    int local = arg - 42;
    result = local; // check
    return result;
}
extern "C" void mainCRTStartup()
{
    ExitProcess(inspectRelative(0, 0, 0, 0, 17));
}
