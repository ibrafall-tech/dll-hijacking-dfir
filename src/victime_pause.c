#include <windows.h>
#include <stdio.h>

typedef int (*addition_t)(int, int);

int main(void)
{
    printf("[victime] Application demarree (PID %lu)\n",
           (unsigned long)GetCurrentProcessId());
    printf("[victime] Chargement de la bibliotheque maths.dll...\n");

    HMODULE h = LoadLibraryA("maths.dll");
    if (h == NULL) {
        printf("[victime] ECHEC du chargement (erreur %lu)\n",
               (unsigned long)GetLastError());
        return 1;
    }

    char chemin[MAX_PATH] = {0};
    GetModuleFileNameA(h, chemin, MAX_PATH);
    printf("[victime] maths.dll chargee depuis : %s\n", chemin);

    addition_t addition = (addition_t)GetProcAddress(h, "addition");
    if (addition != NULL) {
        printf("[victime] addition(2,3) = %d\n", addition(2, 3));
    }

    printf("\n[victime] DLL chargee en memoire. PID = %lu\n",
           (unsigned long)GetCurrentProcessId());
    printf("[victime] Ouvre Process Explorer / Listdlls maintenant,\n");
    printf("[victime] puis appuie sur Entree pour quitter...\n");
    getchar();

    FreeLibrary(h);
    return 0;
}
