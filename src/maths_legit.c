#include <windows.h>

/* Bibliotheque LEGITIME.
   Elle exporte une vraie fonction metier et ne fait rien d'autre. */
__declspec(dllexport) int addition(int a, int b)
{
    return a + b;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        /* Rien de special : c'est une DLL normale. */
    }
    return TRUE;
}
