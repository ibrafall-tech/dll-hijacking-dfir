# Rapport technique — DLL Hijacking

*Ibrahima FALL — Formation Cybersécurité, module Réponse à incident / Forensique (encadrant : Papa El Hadji Ibrahima NDOYE) — Novembre 2026*

Ce rapport porte sur le DLL Hijacking, une technique de détournement du chargement des bibliothèques dynamiques (DLL) sous Windows. C'est l'un des mécanismes d'injection de code au programme du module. J'y explique son principe, je le démontre dans un laboratoire isolé, je montre comment le détecter côté DFIR, et je termine par les recommandations de défense.

## Contexte et objectif

Ce rapport est réalisé dans le cadre de la formation Cybersécurité, module **Réponse à incident / Forensique** (encadrant : Papa El Hadji Ibrahima NDOYE).

Le sujet laisse le choix du mécanisme d'injection à traiter parmi trois. J'ai retenu le DLL Hijacking, c'est-à-dire le détournement de l'ordre de chargement des DLL : c'est le plus accessible des trois et le plus concret à démontrer.

Concrètement, je veux :

- Expliquer le mécanisme en détail.
- Le démontrer par un cas pratique réalisé en laboratoire.
- Montrer comment le détecter (approche DFIR).
- Proposer des recommandations de défense.

Le périmètre reste volontairement petit et isolé, sous VirtualBox : une VM Windows 10 Famille 22H2 (build 19045, 64 bits) comme cible, et une VM Kali Linux pour préparer les binaires. Rien n'est connecté à un réseau de production.

La DLL que j'utilise pour la démo est bénigne : elle se contente de prouver qu'elle s'exécute, en écrivant un fichier horodaté et en ouvrant la calculatrice. Aucune action destructrice.

La démarche suit cinq temps : la théorie du mécanisme, la mise en place d'un cas contrôlé, l'exécution de l'attaque, la détection côté DFIR avec l'analyse mémoire, et enfin les recommandations.

## Qu'est-ce que le DLL Hijacking

Le DLL Hijacking, c'est faire exécuter sa propre DLL par un programme tout à fait légitime. L'idée tient en une phrase : on place une DLL piégée à un endroit où Windows va la chercher avant la vraie.

Pour fonctionner, un programme a souvent besoin de bibliothèques externes, les bibliothèques dynamiques au format `.dll`. Quand il réclame une DLL par son nom seul, sans préciser de chemin, Windows part la chercher dans une série de dossiers, toujours dans le même ordre. Si un attaquant arrive à déposer sa propre DLL dans un dossier consulté plus tôt que le bon, c'est la sienne qui est chargée. Son code s'exécute alors à l'intérieur du programme légitime, avec les mêmes droits que lui.

Pour mieux comprendre le mécanisme, prenons une image : on demande « la clé » à un assistant qui fouille toujours ses tiroirs dans le même ordre, le tiroir 1 puis le tiroir 2. Si quelqu'un a glissé une fausse clé dans le tiroir 1, il la prend sans même regarder le tiroir 2, où se trouve la vraie.

Le plus gênant, c'est que ce n'est pas le bug d'un logiciel précis. L'ordre de recherche de Windows est en soi un fonctionnement tout à fait normal et documenté. Le risque apparaît seulement quand un attaquant peut écrire dans un dossier consulté en priorité : c'est ce qui rend la technique applicable à énormément d'applications.

## Le mécanisme : l'ordre de recherche des DLL

Quand un programme appelle `LoadLibrary("exemple.dll")` sans chemin complet, c'est le chargeur de Windows (`LdrLoadDll`, dans `ntdll.dll`) qui va chercher la DLL dans un ordre bien précis. Avec le mode de recherche sécurisé, actif par défaut, cet ordre est le suivant pour une application de bureau (source : [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)).

**Vérifications prioritaires (avant les dossiers)**

1. Redirection de DLL
2. API sets
3. Redirection par manifeste SxS
4. Modules déjà chargés en mémoire
5. **KnownDLLs** (liste protégée)

**Recherche dans les dossiers**

6. (Windows 11 21H2+) graphe de dépendances du paquet
7. **Le dossier de l'application** (là où se trouve l'`.exe`)
8. Le dossier système (`System32`)
9. Le dossier système 16 bits
10. Le dossier Windows
11. **Le dossier courant** (répertoire de travail)
12. Les dossiers listés dans la variable `PATH`

Dans cette liste, deux choses ouvrent la porte à l'attaque :

- **Le dossier de l'application (7) passe avant `System32` (8).** Si une application charge une DLL *qui n'est pas une KnownDLL* par son nom, une DLL piégée placée à côté de l'`.exe` est chargée à la place de celle de `System32`.
- **Le dossier courant (11) est fouillé.** Si l'application est lancée depuis un dossier où l'attaquant peut écrire, sa DLL y est trouvée.

Le mode de recherche sécurisé ne supprime pas le risque, il le réduit : il repousse le dossier courant vers la fin de la liste (position 11). Quand on le désactive (`SafeDllSearchMode = 0`), ce dossier courant remonte en position 8, juste après le dossier de l'application, et l'attaque devient bien plus facile.

Il existe quand même une protection solide : les KnownDLLs. Les bibliothèques critiques du système, comme `kernel32.dll` ou `ntdll.dll`, sont inscrites dans une liste dédiée (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`). Pour celles-là, Windows charge toujours sa propre copie : elles ne peuvent donc pas être détournées de cette façon.

## Les variantes du DLL Hijacking

Le DLL Hijacking n'est pas une seule technique, mais toute une famille. Les principales variantes sont résumées ci-dessous (source : [MITRE T1574.001](https://attack.mitre.org/techniques/T1574/001/)).

| Variante | Principe | Particularité |
| --- | --- | --- |
| Search Order Hijacking (classique) | Placer une DLL piégée dans un dossier consulté avant celui de la vraie DLL | Exploite directement l'ordre de recherche |
| Phantom DLL Hijacking | L'application réclame une DLL qui n'existe pas ; on crée une DLL à ce nom | Cible une référence « fantôme » (DLL manquante) |
| DLL Side-Loading | Déposer un EXE légitime signé + une DLL piégée à côté ; l'EXE de confiance la charge | Se cache derrière un processus signé (souvent via WinSxS) |
| DLL Proxying / Substitution | La DLL piégée exécute le code malveillant ET relaie les appels vers la vraie DLL | L'application fonctionne normalement → très furtif |

Pour la démonstration, j'ai retenu la variante la plus simple et la plus parlante : le Search Order Hijacking classique. Une application légitime va charger notre DLL piégée depuis son propre dossier.

## Classification MITRE ATT&CK

Le DLL Hijacking est répertorié dans le framework **MITRE ATT&CK** sous l'identifiant **[T1574.001 — Hijack Execution Flow: DLL](https://attack.mitre.org/techniques/T1574/001/)** (sous-technique de T1574).

Les attaquants s'en servent pour trois objectifs principaux :

- **Persistance** : se relancer à chaque démarrage de l'application détournée.
- **Élévation de privilèges** : si la DLL est chargée par un service tournant en `SYSTEM`, le code hérite de ces droits.
- **Évasion défensive** : le code s'exécute dans un processus légitime et signé → difficile à repérer.

La technique n'a rien de théorique : elle est très courante chez les groupes APT. MITRE cite par exemple APT41, Aquatic Panda, FinFisher, Astaroth ou BackdoorDiplomacy, souvent pour charger des outils comme Cobalt Strike ou Winnti.

Ce n'est pas une technique marginale : dans son rapport de 2022, [Red Canary](https://redcanary.com/threat-detection-report/techniques/dll-search-order-hijacking/) la classait au 5ᵉ rang des sous-techniques les plus observées. Cette analyse n'a pas été réactualisée depuis, mais elle donne une bonne idée de la popularité de la méthode : un moyen fiable et discret de persister et de contourner les défenses.

## Environnement de démonstration

Toute la manipulation se fait dans un laboratoire isolé, monté sous Oracle VirtualBox sur mon poste. J'utilise deux machines virtuelles.

| Machine | Rôle dans la démo | Caractéristiques |
| --- | --- | --- |
| Windows 10 (« Win ») | Cible de l'attaque + poste d'analyse DFIR | Windows 10 Famille 22H2, build 19045, 64 bits, 8 Go de RAM |
| Kali Linux | Fabrication des binaires (compilation) | Kali Linux (utilisateur `braz`) |

La machine cible est un Windows 10 ordinaire, sans réglage particulier. Voici ses caractéristiques :

![Spécifications de la VM cible Windows 10](captures/01-vm-specs.png)

*Figure 1 — Spécifications de la VM cible (panneau « À propos de » de Windows) : build 19045, version 22H2, 64 bits, 8 Go.*

Avant de commencer, j'ai pris un instantané des deux VM (« État initial 27 Novembre »). Comme ça, je peux revenir à un état propre après coup et refaire l'expérience sans rien laisser traîner.

![Instantané de la VM dans VirtualBox](captures/02-snapshots.png)

*Figure 2 — Instantané « État initial » pris avant la démonstration.*

Côté Windows, j'ai installé la suite Sysinternals de Microsoft dans `C:\Tools\Sysinternals`. Ce sont ces outils qui me serviront pour la détection : surtout Process Monitor et Process Explorer, avec Listdlls et Autoruns.

![Suite Sysinternals installée](captures/03-sysinternals.png)

*Figure 3 — Suite Sysinternals déployée dans C:\Tools\Sysinternals (164 éléments).*

Pour faire passer les binaires compilés de Kali vers la cible Windows, je m'appuie sur un dossier partagé VirtualBox : le Bureau de l'hôte, monté automatiquement sur Windows sous la lettre `Z:`.

![Dossier partagé monté sur Windows](captures/04-dossier-partage.png)

*Figure 4 — Le dossier partagé de l'hôte, monté sur Windows en lecteur réseau Z: (\\VBoxSvr).*

## Préparation de la démonstration

Pour la démo, j'ai écrit trois petits programmes, que je compile sur Kali avec `mingw-w64` (cross-compilation vers Windows 64 bits). Rien ne vient d'Internet : tout est fait maison, donc parfaitement maîtrisé.

| Fichier | Rôle |
| --- | --- |
| `victime.exe` | Application « légitime ». Elle charge `maths.dll` par son nom. |
| `maths_legit.dll` | La vraie bibliothèque. Exporte une fonction `addition`. |
| `maths_evil.dll` | La DLL piégée (bénigne). Garde `addition`, mais exécute en plus une charge utile de preuve. |

Le point faible se trouve dans `victime.exe` : l'application charge sa DLL par son nom seul.

```c
HMODULE h = LoadLibraryA("maths.dll");   // nom seul => l'ordre de recherche s'applique
```

Comme le dossier de l'application est fouillé avant `System32`, c'est là que tout va se jouer. Pour que la démo soit lisible, le programme affiche aussi le chemin réel d'où la DLL a été chargée (`GetModuleFileNameA`). Ce sera mon marqueur : il dira quelle `maths.dll` l'a emporté.

La charge utile se trouve dans `maths_evil.dll`, et elle est volontairement inoffensive. Voici l'extrait principal : quand la DLL est chargée, sa fonction `DllMain` (à l'événement `DLL_PROCESS_ATTACH`) appelle la fonction `payload()` ci-dessous, qui se contente de deux choses.

```c
static void payload(void)
{
    // 1) preuve ecrite : un fichier horodate
    //    C:\Users\Public\hijack_proof.txt
    // 2) preuve visuelle : ouverture de la calculatrice
    WinExec("calc.exe", SW_SHOW);
}
```

Je garde volontairement la fonction `addition` : l'application continue de marcher comme si de rien n'était, ce qui rend l'attaque furtive (c'est le principe du proxy). Petite précision technique : lancer un programme depuis `DllMain` n'est pas une bonne pratique, à cause des restrictions du *loader lock*. C'est acceptable ici pour une simple preuve de concept, mais à éviter dans du vrai code.

La compilation se fait sur Kali :

```
x86_64-w64-mingw32-gcc victime.c -o victime.exe
x86_64-w64-mingw32-gcc -shared maths_legit.c -o maths_legit.dll
x86_64-w64-mingw32-gcc -shared maths_evil.c -o maths_evil.dll -luser32
```

![Compilation des trois binaires sur Kali](captures/05-compilation.png)

*Figure 5 — Compilation des trois binaires avec mingw-w64 (aucune erreur).*

![Vérification du type des binaires](captures/06-verif-binaires.png)

*Figure 6 — Les trois fichiers sont bien des exécutables PE32+ x86-64 pour Windows.*

## Exécution de l'attaque

L'attaque tient en deux exécutions de la même application `victime.exe`. Entre les deux, je ne change qu'une chose : le contenu de son dossier. C'est en comparant les deux lancements que le détournement devient évident.

Premier lancement, le cas normal. Le dossier de l'application (`Demo`) ne contient aucune `maths.dll`. L'application va donc chercher plus loin dans l'ordre de recherche, et trouve la vraie bibliothèque via le `PATH`, dans `LegitLib`.

![Run normal : la DLL légitime est chargée depuis LegitLib](captures/07-run-normal.png)

*Figure 7 — Run n°1. `maths.dll` est chargée depuis `...\LegitLib\maths.dll`. L'addition est correcte, aucune action anormale.*

Remarque sur l'environnement de test, avant l'attaque. Dans mon lab, Windows Defender a bloqué la DLL inconnue parce qu'elle lançait un autre programme. Comme la VM est isolée et que j'ai un snapshot, j'ai simplement exclu le dossier `Demo` de l'analyse, le temps du test. Cette exclusion est temporaire et limitée à cette machine virtuelle.

![Exclusion Defender sur le dossier Demo](captures/08-exclusion-defender.png)

*Figure 8 — Exclusion ajoutée dans Sécurité Windows pour `C:\Users\vboxuser\Demo`.*

Deuxième lancement, l'attaque. Je dépose la DLL piégée dans le dossier de l'application, sous le nom attendu `maths.dll`. Comme ce dossier passe avant le `PATH`, c'est maintenant elle qui est chargée.

![Run attaque : la DLL piégée est chargée depuis Demo, la calculatrice s'ouvre](captures/09-run-attaque.png)

*Figure 9 — Run n°2. `maths.dll` est maintenant chargée depuis `...\Demo\maths.dll`. La calculatrice s'ouvre toute seule, et l'addition fonctionne toujours : l'application paraît normale.*

Reste la preuve écrite. La charge utile a déposé son fichier horodaté, qui confirme que le code injecté s'est bien exécuté dans le processus légitime.

![Fichier de preuve horodaté](captures/10-preuve-fichier.png)

*Figure 10 — Contenu de `C:\Users\Public\hijack_proof.txt` : la DLL piégée s'est exécutée à 12:14:03.*

Le plus parlant, c'est que le nom demandé (`maths.dll`) et le code de l'application n'ont pas bougé entre les deux lancements. Seul le chemin de chargement a changé, `LegitLib` puis `Demo`. Du point de vue de l'utilisateur, l'application continue de fonctionner normalement : elle a affiché le bon résultat dans les deux cas. C'est exactement ce qui rend le DLL Hijacking si discret.

## Détection et analyse (DFIR)

Une fois qu'on suspecte un incident, il faut prouver le détournement et comprendre ce qui a réellement été chargé. Process Monitor (Sysinternals) est l'outil idéal pour ça : il enregistre chaque accès fichier et chaque chargement de DLL d'un processus.

### Process Monitor — le chargement anormal

Je filtre sur `victime.exe`, puis je cherche `maths.dll`. La ligne décisive apparaît tout de suite : la DLL est chargée (`Load Image`) depuis le dossier de l'application, et pas depuis `System32`.

![Procmon : Load Image de maths.dll depuis le dossier Demo](captures/11-procmon-load-image.png)

*Figure 11 — Process Monitor. `maths.dll` est chargée (`Load Image`, résultat `SUCCESS`) depuis `C:\Users\vboxuser\Demo`. Une bibliothèque chargée depuis un dossier utilisateur est un indicateur fort de DLL Hijacking.*

### Process Monitor — la recherche détournée

Si je relance l'application sans la DLL piégée, Process Monitor me montre en direct l'ordre de recherche de Windows. On voit l'application interroger les dossiers les uns après les autres.

![Procmon : la recherche de maths.dll, NAME NOT FOUND puis SUCCESS](captures/12-procmon-ordre-recherche.png)

*Figure 12 — L'ordre de recherche en action. Windows cherche `maths.dll` dans le dossier de l'application (`Demo`), puis `System32`, `System`, `Windows`, le dossier courant — tous en `NAME NOT FOUND` — avant de la trouver (`SUCCESS`) dans `LegitLib` via le `PATH`.*

Cette capture permet de visualiser clairement le mécanisme. Le tout premier dossier interrogé, c'est `Demo`, celui de l'application. Et c'est précisément là que l'attaquant dépose sa DLL. Le `NAME NOT FOUND` sur `Demo\maths.dll` montre l'emplacement détournable : il suffit que ce dossier soit accessible en écriture pour que l'attaque passe.

### Process Explorer — une DLL non signée dans un processus de confiance

Process Monitor montre le moment du chargement ; Process Explorer, lui, montre le résultat : la DLL bien présente dans le processus en train de tourner. Pour pouvoir l'inspecter tranquillement, j'utilise ici une variante de la victime, `victime_pause.exe` : exactement le même programme, mais qui reste ouvert le temps de l'analyse (il me resservira pour la capture mémoire plus loin). Une fois la vérification des signatures activée (`Options → Verify Image Signatures`), le contraste est flagrant.

![Process Explorer : maths.dll non signée, chargée depuis Demo](captures/13-procexp-dll-liste.png)

*Figure 13 — Volet DLL de `victime_pause.exe`. Toutes les bibliothèques Windows sont signées « (Verified) Microsoft », sauf `maths.dll`, chargée depuis `C:\Users\vboxuser\Demo` et sans signature.*

![Propriétés de maths.dll dans Process Explorer](captures/14-procexp-maths-proprietes.png)

*Figure 14 — Propriétés de `maths.dll` : chemin dans `Demo`, aucune signature numérique détectée, et une compilation datée du jour même.*

Attention, une DLL non signée ne prouve pas à elle seule une compromission : des applications légitimes chargent parfois des DLL non signées, ou depuis `Program Files` et d'autres emplacements approuvés. Ici, c'est surtout la combinaison qui rend la DLL suspecte : pas de signature, un emplacement dans un dossier utilisateur, et un chargement dans un processus par ailleurs normal. Ces trois éléments réunis orientent clairement vers un chargement injecté.

## Analyse mémoire (Volatility)

Une DLL chargée laisse forcément une trace dans la mémoire vive. En analysant la RAM, on peut donc retrouver la bibliothèque piégée même après coup. C'est au cœur de ce module forensique.

### Acquisition de la mémoire

Pendant que `victime_pause.exe` tourne (la DLL piégée est chargée, PID 2504), je capture la RAM de la VM Windows depuis l'hôte, avec l'outil intégré de VirtualBox :

```
VBoxManage debugvm "Win" dumpvmcore --filename win-memory.elf
```

![Capture de la mémoire avec VBoxManage](captures/15-vboxmanage-dump.png)

*Figure 15 — Dump de la RAM de la VM « Win » avec VBoxManage, depuis la machine hôte.*

![Le dump mémoire visible sur Kali, 8,2 Go](captures/16-dump-kali.png)

*Figure 16 — Le fichier `win-memory.elf` (8,2 Go) accessible depuis Kali via le dossier partagé.*

### Analyse avec Volatility 3

Volatility 3 ne sait pas lire directement le format ELF de VirtualBox. J'ai donc d'abord converti le dump en image brute (raw) avec un petit script maison (voir `src/elf2raw.py`), avant de lancer l'analyse.

Je commence par vérifier l'image : `windows.info` confirme qu'il s'agit bien d'une mémoire Windows 10 64 bits.

![Volatility windows.info](captures/17-volatility-info.png)

*Figure 17 — `windows.info` : Windows 10 64 bits (build 19041), 8 processeurs. L'image est valide et lisible.*

À noter : Windows 10 22H2 (build 19045) partage le même socle système que la version 19041. C'est pour cela que `windows.info` affiche `15.19041` : il s'agit bien de la même machine, pas d'une autre.

Ensuite, `windows.pslist` retrouve bien le processus `victime_pause.exe` (PID 2504), tel qu'il tournait au moment de la capture.

![Volatility pslist](captures/18-volatility-pslist.png)

*Figure 18 — `windows.pslist` : le processus `victime_pause.exe` (PID 2504) est bien présent dans la mémoire capturée.*

C'est `windows.dlllist` qui donne le résultat clé : il liste les bibliothèques chargées par le processus. Toutes viennent de `System32`… sauf une.

![Volatility dlllist](captures/19-volatility-dlllist.png)

*Figure 19 — `windows.dlllist --pid 2504`. `maths.dll` est la seule DLL chargée depuis un dossier utilisateur (`C:\Users\vboxuser\Demo\maths.dll`) ; toutes les autres viennent de `C:\Windows\System32`.*

Pour confirmer, `windows.ldrmodules` affiche le chemin de chaque module tel que le chargeur Windows l'a enregistré.

![Volatility ldrmodules](captures/20-volatility-ldrmodules.png)

*Figure 20 — `windows.ldrmodules --pid 2504`. Le chemin de `maths.dll` (`\Users\vboxuser\Demo\maths.dll`) tranche nettement avec les autres modules, tous dans `\Windows\System32`.*

Au final, même sans le fichier sur le disque, la RAM suffit à démasquer le détournement : une bibliothèque chargée depuis un dossier utilisateur au lieu de `System32`, dans un processus qui, sinon, paraît tout à fait normal. C'est la signature mémoire du DLL Hijacking, et c'est exactement ce que cherche l'analyse forensique de la RAM.

## Indicateurs de compromission (IOCs)

Le DLL Hijacking laisse des traces assez reconnaissables. Voici les principaux indicateurs à chercher, tels que je les ai observés dans cette démonstration :

| Indicateur | Description | Où le détecter |
| --- | --- | --- |
| DLL hors `System32` | Une DLL chargée depuis un dossier utilisateur (ex. `C:\Users\...\Demo\maths.dll`) | Procmon (`Load Image`), Process Explorer, Volatility (`dlllist`, `ldrmodules`) |
| DLL non signée | Bibliothèque sans signature dans un processus par ailleurs signé | Process Explorer (Verified Signer), `Listdlls -u` |
| `NAME NOT FOUND` sur une `.dll` | Windows cherche une DLL dans un dossier inscriptible où elle est absente | Procmon (`CreateFile` + `NAME NOT FOUND`) |
| Fichier DLL récent près d'un exécutable | Une DLL au nom attendu, créée récemment, à côté d'un `.exe` légitime | Explorateur (date de création), hash SHA-256 à collecter |
| Processus enfant inattendu | Le processus légitime lance un programme anormal (ici `calc.exe`) | Procmon (`Process Create`), Sysmon (Event ID 1) |

Pris isolément, aucun de ces indicateurs ne prouve une attaque : une DLL hors `System32` ou un `NAME NOT FOUND` arrivent aussi dans un fonctionnement tout à fait normal. C'est leur recoupement (chemin, permissions, signature, processus concerné, événements qui suivent) qui rend un cas vraiment suspect.

## Recommandations de défense

Comme le DLL Hijacking exploite un défaut de conception, on ne peut pas simplement « corriger » l'ordre de recherche de Windows. La défense se joue donc sur plusieurs niveaux. La mesure la plus importante, et ma démo le montre bien, reste pourtant simple : le dossier d'une application ne doit jamais être modifiable par un utilisateur standard.

**1. Permissions et emplacement des applications (priorité)**

- Installer les applications dans `C:\Program Files` (protégé en écriture), jamais dans un dossier utilisateur modifiable.
- Vérifier que les dossiers d'applications ne sont pas inscriptibles par les comptes standard — c'est exactement la faille que notre démo a exploitée.

**2. Côté développement (concevoir des applications sûres)**

- Charger les DLL avec un **chemin complet** plutôt que par leur nom seul.
- Restreindre la recherche avec `SetDefaultDllDirectories` + les drapeaux `LOAD_LIBRARY_SEARCH_*`, ou fixer les DLL via un manifeste SxS.
- Garder le **mode de recherche sécurisé** activé (`SafeDllSearchMode`).
- Signer les exécutables et les DLL.

**3. Contrôle applicatif**

- Déployer **AppLocker** ou **WDAC** pour n'autoriser que les binaires et DLL signés/approuvés (règles DLL incluses).
- Corriger les références à des DLL manquantes (« phantom DLL »), qui offrent des emplacements détournables.

**4. Détection et supervision**

- **Sysmon, Event ID 7 (Image Loaded)** : il n'est pas activé par défaut, il faut l'ajouter dans la configuration. Il génère beaucoup d'événements, donc prévoir un filtrage et une comparaison avec une liste des DLL habituelles.
- Surveiller via l'EDR les `Load Image` depuis des chemins utilisateur, et les processus légitimes qui lancent des programmes inattendus.
- Établir une baseline des DLL légitimes par application.
- En réponse à incident, confirmer par l'analyse mémoire (`dlllist`, `ldrmodules`), comme dans ce rapport.

## Conclusion

Le DLL Hijacking n'exploite pas un bug ponctuel, mais la manière dont Windows cherche ses bibliothèques. Dans un cas contrôlé et sans danger, j'ai montré qu'une application parfaitement légitime peut charger une DLL piégée, simplement parce que son dossier est fouillé avant `System32`. Et l'attaque reste discrète, puisque l'application continue de tourner normalement.

Côté défense, la bonne nouvelle, c'est que l'incident se détecte bien. Process Monitor montre le chargement depuis un dossier anormal, Process Explorer révèle une DLL non signée, et l'analyse mémoire avec Volatility retrouve la bibliothèque directement dans la RAM. La meilleure protection reste quand même préventive : des dossiers d'application non modifiables, le chargement des DLL par chemin complet, la signature des binaires et le contrôle applicatif, le tout complété par une supervision des chargements de DLL.

## Sources et références

- [Microsoft Learn — Dynamic-link library search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [Microsoft Learn — Dynamic-link library security](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security)
- [Microsoft Learn — Dynamic-Link Library best practices (DllMain, loader lock)](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-best-practices)
- [MITRE ATT&CK — T1574.001 Hijack Execution Flow: DLL](https://attack.mitre.org/techniques/T1574/001/)
- [Microsoft Learn — Sysmon (Event ID 7 : Image Loaded)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Red Canary — DLL Search Order Hijacking (analyse de 2022)](https://redcanary.com/threat-detection-report/techniques/dll-search-order-hijacking/)
- [Volatility 3 — Volatility Foundation](https://github.com/volatilityfoundation/volatility3)
