# DLL Hijacking — Démonstration & analyse DFIR

> Laboratoire complet sur le **DLL Search Order Hijacking** sous Windows : de l'exploitation à la détection forensique (Process Monitor, Process Explorer, Volatility 3).

Projet réalisé dans le cadre de la formation **Cybersécurité — module Réponse à incident / Forensique**. L'objectif : comprendre le mécanisme, le démontrer dans un lab isolé, puis montrer comment un analyste le détecte à trois niveaux (disque, processus vivant, mémoire RAM).

> ⚠️ **Avertissement.** Tout ce dépôt est **à but pédagogique**. La démonstration est réalisée dans des machines virtuelles **isolées**, et la DLL « piégée » est **bénigne** : elle écrit un fichier horodaté et ouvre la calculatrice, rien de plus. Ne reproduisez ces manipulations que dans votre propre laboratoire.

---

## 📄 Le rapport complet

👉 **[Lire le rapport technique (RAPPORT.md)](RAPPORT.md)** — théorie, démonstration pas à pas, détection DFIR, analyse mémoire et recommandations, avec 20 captures d'écran.

---

## En une image

L'attaque : la **même** application charge `maths.dll`. Selon le dossier où se trouve la DLL, c'est la vraie ou la piégée qui gagne.

![Run attaque](captures/09-run-attaque.png)

On retrouve ensuite la DLL piégée jusque dans la mémoire RAM, avec Volatility :

![Volatility dlllist](captures/19-volatility-dlllist.png)

`maths.dll` est la seule bibliothèque chargée depuis un dossier utilisateur (`C:\Users\vboxuser\Demo`) — toutes les autres viennent de `System32`.

---

## Contenu du dépôt

```
.
├── RAPPORT.md         Le rapport technique complet (avec captures)
├── README.md          Ce fichier
├── src/               Le code source de la démonstration
│   ├── victime.c          Application "légitime" (charge maths.dll par son nom)
│   ├── maths_legit.c      La vraie bibliothèque (fonction addition)
│   ├── maths_evil.c       La DLL piégée, bénigne (preuve + calc.exe)
│   ├── victime_pause.c    Variante qui reste ouverte (pour l'analyse)
│   └── elf2raw.py         Conversion d'un dump VirtualBox ELF en image RAW
└── captures/          Les 20 captures d'écran du rapport
```

## Le scénario en bref

Windows cherche les DLL dans un **ordre précis**, et le dossier de l'application est fouillé **avant** `System32`. Si ce dossier est modifiable, un attaquant y dépose une DLL piégée portant le nom attendu : elle est chargée à la place de la vraie, **dans le processus légitime**.

1. **Exploitation** — `victime.exe` charge `maths.dll`. On compare un lancement normal (DLL légitime via le `PATH`) et un lancement piégé (DLL malveillante dans le dossier de l'appli).
2. **Détection** — Process Monitor (le chargement + l'ordre de recherche), Process Explorer (DLL non signée).
3. **Forensique mémoire** — dump de la RAM avec VirtualBox, puis Volatility 3 (`pslist`, `dlllist`, `ldrmodules`).
4. **Défense** — recommandations priorisées (permissions, chargement par chemin complet, signature, AppLocker/WDAC, Sysmon).

## Reproduire le lab

Environnement : **VirtualBox** avec une VM **Windows 10** (cible) et une VM **Kali Linux** (compilation).

**1. Compiler sur Kali** (cross-compilation Windows 64 bits) :

```
sudo apt update && sudo apt install -y mingw-w64
x86_64-w64-mingw32-gcc src/victime.c -o victime.exe
x86_64-w64-mingw32-gcc -shared src/maths_legit.c -o maths_legit.dll
x86_64-w64-mingw32-gcc -shared src/maths_evil.c -o maths_evil.dll -luser32
```

**2. Sur Windows**, préparer les dossiers et lancer les deux cas :

```
mkdir "%USERPROFILE%\Demo"
mkdir "%USERPROFILE%\LegitLib"
copy victime.exe "%USERPROFILE%\Demo\victime.exe"
copy maths_legit.dll "%USERPROFILE%\LegitLib\maths.dll"

cd /d "%USERPROFILE%\Demo"
set PATH=%USERPROFILE%\LegitLib;%PATH%
victime.exe

copy maths_evil.dll "%USERPROFILE%\Demo\maths.dll"
victime.exe
```

Les détails (détection, capture mémoire, Volatility) sont dans le [rapport](RAPPORT.md).

## Outils utilisés

- **VirtualBox** (VMs + dump mémoire `VBoxManage debugvm`)
- **mingw-w64** (compilation des binaires Windows depuis Kali)
- **Sysinternals** : Process Monitor, Process Explorer, Listdlls
- **Volatility 3** (analyse de la mémoire)

## Projets liés

- 📊 [wazuh-siem-lab](https://github.com/ibrafall-tech/wazuh-siem-lab) : supervision SIEM avec Wazuh (agents, Syslog, FIM, vulnérabilités, SCA, règle personnalisée)
- 🛡️ [snort3-ids-lab](https://github.com/ibrafall-tech/snort3-ids-lab) : IDS réseau avec Snort 3 compilé depuis les sources
- 🛡️ [suricata-ids-lab](https://github.com/ibrafall-tech/suricata-ids-lab) : IDS réseau avec Suricata 8, comparé à Snort

## Auteur

**Ibrahima FALL** — Master 2 Systèmes, Réseaux et Télécommunications (ESP / UCAD, Dakar).

## Licence

Code et documentation publiés sous licence **MIT** (voir [LICENSE](LICENSE)).
