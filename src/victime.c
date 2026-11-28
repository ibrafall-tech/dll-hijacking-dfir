#include <windows.h>
#include <stdio.h>

/* Type d'un pointeur vers la fonction "addition" exportee par maths.dll */
typedef int (*addition_t)(int, int);

int main(void)
{
    printf("[victime] Application demarree (PID %lu)\n",
           (unsigned long)GetCurrentProcessId());
    printf("[victime] Chargement de la bibliotheque maths.dll...\n");

    /* On charge la DLL par son NOM seul -> l'ordre de recherche de Windows
       s'applique. C'est exactement ce que l'attaque exploite. */
    HMODULE h = LoadLibraryA("maths.dll");
    if (h == NULL) {
        printf("[victime] ECHEC du chargement (erreur %lu)\n",
               (unsigned long)GetLastError());
        return 1;
    }

    /* On affiche le chemin REEL depuis lequel la DLL a ete chargee.
       C'est notre marqueur : il revele quelle maths.dll a gagne. */
    char chemin[MAX_PATH] = {0};
    GetModuleFileNameA(h, chemin, MAX_PATH);
    printf("[victime] maths.dll chargee depuis : %s\n", chemin);

    addition_t addition = (addition_t)GetProcAddress(h, "addition");
    if (addition != NULL) {
        printf("[victime] addition(2,3) = %d\n", addition(2, 3));
    } else {
        printf("[victime] fonction addition introuvable\n");
    }

    FreeLibrary(h);
    printf("[victime] Termine.\n");
    return 0;
}
