#include <windows.h>

// CRT-free loader fixture: TLS data only, or two ordered callbacks.
// No protection checks, hooks or debugger-specific behavior.
extern "C" {
DWORD tlsIndex = 0xffffffff;
DWORD tlsTemplate = 0x12345678;
volatile LONG processOrder = 0, threadOrder = 0, threadDetached = 0;
void NTAPI firstCallback(void*, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) processOrder = processOrder * 10 + 1;
    if (reason == DLL_THREAD_ATTACH) threadOrder = threadOrder * 10 + 1;
    if (reason == DLL_THREAD_DETACH) ++threadDetached;
}
void NTAPI secondCallback(void*, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) processOrder = processOrder * 10 + 2;
    if (reason == DLL_THREAD_ATTACH) threadOrder = threadOrder * 10 + 2;
    if (reason == DLL_THREAD_DETACH) ++threadDetached;
}
#ifdef TLS_CALLBACKS
PIMAGE_TLS_CALLBACK tlsCallbacks[] = {firstCallback, secondCallback, nullptr};
#endif
extern const IMAGE_TLS_DIRECTORY _tls_used = {
    reinterpret_cast<ULONG_PTR>(&tlsTemplate),
    reinterpret_cast<ULONG_PTR>(&tlsTemplate) + sizeof(tlsTemplate),
    reinterpret_cast<ULONG_PTR>(&tlsIndex),
#ifdef TLS_CALLBACKS
    reinterpret_cast<ULONG_PTR>(tlsCallbacks),
#else
    0,
#endif
    0, 0
};
DWORD WINAPI worker(void*) { return 0; }
void __cdecl fixtureEntry() {
    DWORD error = tlsIndex == 0xffffffff ? 1 : 0;
#ifdef TLS_CALLBACKS
    if (processOrder != 12) error |= 2;
#else
    if (processOrder != 0) error |= 2;
#endif
    HANDLE thread = CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    if (!thread) error |= 4;
    else { WaitForSingleObject(thread, INFINITE); CloseHandle(thread); }
#ifdef TLS_CALLBACKS
    if (threadOrder != 12 || threadDetached != 2) error |= 8;
#else
    if (threadOrder != 0 || threadDetached != 0) error |= 8;
#endif
    OutputDebugStringA(error ? "TLS fixture: FAIL" : "TLS fixture: PASS");
    ExitProcess(error);
}
}
