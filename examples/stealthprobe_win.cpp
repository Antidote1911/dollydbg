// DollyDbg - sonde du mode furtif sous Windows : les contrôles anti-débogage courants.
//
// Écrit ses constats dans le fichier nommé par le premier argument ; sans débogueur, la colonne de droite :
//   present=N     IsDebuggerPresent()                                    0
//   remote=N      CheckRemoteDebuggerPresent()                           0
//   peb=N         PEB.BeingDebugged                                      0
//   globalflag=H  PEB.NtGlobalFlag & 0x70 (tas de débogage)              0
//   port=H        NtQueryInformationProcess(ProcessDebugPort)            0
//   object=H      NtQueryInformationProcess(ProcessDebugObjectHandle)    c0000353
//   flags=N       NtQueryInformationProcess(ProcessDebugFlags)           1
//   overlap=N     le même port, longueur rendue dans le même tampon      taille d'un pointeur
//   hide=H        NtSetInformationThread(ThreadHideFromDebugger)         0
//   badclose=N    exception levée par CloseHandle(descripteur invalide)  0
//   protect=N     exception levée en fermant un descripteur protégé       0
//   close=N       fermeture ordinaire : réussit une fois, pas deux        1
//   pid=N         classe ordinaire (ProcessBasicInformation) intacte     1
// Avec un second argument « wait » : attend 1500 ms avant les contrôles, puis les répète (attachement).
#include <windows.h>
#include <winternl.h>

#include <cstdio>
#include <cstring>

typedef NTSTATUS(NTAPI* QueryProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* SetThread)(HANDLE, ULONG, PVOID, ULONG);

static volatile LONG raised = 0;
static LONG CALLBACK onException(EXCEPTION_POINTERS* e)
{
    if (e->ExceptionRecord->ExceptionCode != 0xC0000008 && e->ExceptionRecord->ExceptionCode != 0xC0000235) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&raised);
    return EXCEPTION_CONTINUE_EXECUTION;
}

extern "C" __declspec(dllexport) __declspec(noinline) void probe(const char* path)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    auto query = reinterpret_cast<QueryProcess>(reinterpret_cast<void*>(GetProcAddress(nt, "NtQueryInformationProcess")));
    auto setThread = reinterpret_cast<SetThread>(reinterpret_cast<void*>(GetProcAddress(nt, "NtSetInformationThread")));
    const HANDLE self = GetCurrentProcess();
    FILE* f = std::fopen(path, "w");
    if (!f) return;
    BOOL remote = FALSE;
    CheckRemoteDebuggerPresent(self, &remote);
    const auto* peb = reinterpret_cast<const unsigned char*>(NtCurrentTeb()->ProcessEnvironmentBlock);
    const DWORD globalFlag = *reinterpret_cast<const DWORD*>(peb + (sizeof(void*) == 8 ? 0xBC : 0x68));
    DWORD_PTR port = 0;
    query(self, 7, &port, sizeof port, nullptr);
    HANDLE object = nullptr;
    const NTSTATUS objectStatus = query(self, 0x1E, &object, sizeof object, nullptr);
    DWORD flags = 99;
    query(self, 0x1F, &flags, sizeof flags, nullptr);
    DWORD_PTR overlap = 0;
    query(self, 7, &overlap, sizeof overlap, reinterpret_cast<PULONG>(&overlap));
    PROCESS_BASIC_INFORMATION basic{};
    ULONG got = 0;
    const bool pidOk = query(self, 0, &basic, sizeof basic, &got) == 0 && got == sizeof basic && basic.UniqueProcessId == GetCurrentProcessId();
    const NTSTATUS hide = setThread(GetCurrentThread(), 0x11, nullptr, 0);
    raised = 0;
    CloseHandle(reinterpret_cast<HANDLE>(static_cast<DWORD_PTR>(0x1234567C)));
    const LONG badClose = raised;
    HANDLE event = CreateEventA(nullptr, FALSE, FALSE, nullptr);
    SetHandleInformation(event, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    raised = 0;
    const bool kept = !CloseHandle(event) && SetEvent(event);
    const LONG protect = raised;
    SetHandleInformation(event, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    const bool closed = CloseHandle(event) && !CloseHandle(event);
    std::fprintf(f, "present=%d\nremote=%d\npeb=%d\nglobalflag=%lx\nport=%lx\nobject=%lx\nflags=%lu\noverlap=%lu\nhide=%lx\nbadclose=%ld\nprotect=%ld\nclose=%d\npid=%d\nend=1\n",
                 IsDebuggerPresent() != 0, remote != 0, peb[2], globalFlag & 0x70, static_cast<unsigned long>(port),
                 static_cast<unsigned long>(objectStatus), flags, static_cast<unsigned long>(overlap), static_cast<unsigned long>(hide), badClose, protect, kept && closed, pidOk);
    std::fclose(f);
}

int main(int argc, char** argv)
{
    if (argc < 2) return 1;
    AddVectoredExceptionHandler(1, onException);
    if (argc > 2 && !std::strcmp(argv[2], "wait")) Sleep(1500);
    probe(argv[1]);
    if (argc > 2 && !std::strcmp(argv[2], "wait"))
        for (int i = 0; i < 20; ++i) Sleep(100);
    return 7;
}
