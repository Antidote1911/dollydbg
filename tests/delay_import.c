#include <windows.h>
volatile DWORD result;
__attribute__((noinline)) void afterLoad(void) { ++result; }
int main(void)
{
    DWORD unused = 0;
    result = GetFileVersionInfoSizeA("kernel32.dll", &unused);
    afterLoad();
    return 0;
}
