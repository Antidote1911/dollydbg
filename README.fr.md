<p align="center">
  <img src="resources/icons/dollydbg.svg" width="96" alt="Icône de DollyDbg">
</p>

<h1 align="center">DollyDbg</h1>

<p align="center"><a href="README.md">English</a> · <b>Français</b></p>

<p align="center">
  <b>Débogueur et environnement de rétro-ingénierie open source pour x86/x64, sous Linux et Windows</b> :<br>
  débogage, analyse binaire, inspection mémoire et scripts. Extensible, écrit en C++20 et Qt 6.
</p>

<p align="center">
  <a href="https://github.com/Antidote1911/dollydbg/releases/latest"><img src="https://img.shields.io/github/v/release/Antidote1911/dollydbg?include_prereleases&label=release" alt="Release"></a>
  <a href="https://github.com/Antidote1911/dollydbg/releases"><img src="https://img.shields.io/github/downloads/Antidote1911/dollydbg/total?label=t%C3%A9l%C3%A9chargements" alt="Téléchargements"></a>
  <a href="https://github.com/Antidote1911/dollydbg/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Antidote1911/dollydbg/build.yml?event=push&label=build%20%2B%20tests" alt="Build + tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0-orange" alt="Licence GPL-3.0"></a>
  <img src="https://img.shields.io/badge/C%2B%2B20-Qt%206-blue" alt="C++20 / Qt 6">
</p>

![DollyDbg arrêté sur un point d'arrêt](docs/screenshot-debugger-fr.webp)

## Points forts

**Débogage**
- Lancer un programme sous le débogueur (arrêt au point d'entrée) ou s'attacher à un processus en cours,
  sans l'arrêter.
- Continuer, pause, pas à pas détaillé, principal et sortant, exécuter jusqu'au curseur.
- Points d'arrêt logiciels, matériels, conditionnels, sur les données, « modifier les registres ici », trace.
- Signaux et exceptions (SIGSEGV, violation d'accès…) avec l'adresse fautive, réglables un par un.
- Registres, pile, pile d'appels reconstruite sans informations de débogage, threads, modules, carte mémoire.
- Session par programme : commentaires, étiquettes, marque-pages, points d'arrêt et patchs enregistrés,
  valables malgré l'ASLR.
- Depuis l'onglet Patchs, **patcher ou loader autonome** Linux ou Windows : le patcher reporte les patchs dans le
  fichier du module, le loader lance le programme et les écrit en mémoire (programme compressé, plusieurs
  modules), seulement si les octets d'origine y sont.

**Analyse**
- Analyse statique du module en une fraction de seconde : fonctions, chaînes, références croisées.
- Désassembleur annoté : flèches de saut, switchs et leurs cas, constantes flottantes, références entrantes,
  lignes de code source.
- « Accès au même champ (+0x190) » : toutes les lectures et écritures d'un champ de structure.
- Graphe de fonction : blocs de base, branches prises ou non, boucles.
- Symboles ELF, lignes DWARF, symboles et lignes **PDB** ; noms Rust et C++ lisibles.
- Programmes **Delphi et C++Builder** sans symboles : classes et méthodes retrouvées dans la RTTI (TClasse.Methode),
  classe d'un objet, exceptions Delphi transmises sans arrêt.

![Page Analyse : liste des fonctions et graphe d'une fonction](docs/screenshot-analysis-fr.webp)

**Triche**
- Recherche de valeurs : entiers, flottants, textes, signatures d'octets ; scans successifs et annulation.
- Table de triche : gel des valeurs, groupes, scripts façon Auto Assembler (`.cmt`, import `.ct`).
- Scan de pointeurs, dissection de structures, historique des valeurs, « qu'est-ce qui écrit ici ? ».
- Modèles de patch : NOP, inverser ou rediriger un saut, injection de code, capture d'un registre dans un
  pointeur, signature unique générée automatiquement.
- Speedhack (jeux Linux 64 bits) et générateur de **trainers autonomes** Linux et Windows.

**Éditeur hexadécimal**

Pour étudier un fichier sans le lancer, choisis **Fichier → Explorer un ELF hors ligne…** ou lance
`dollydbg --elf fichier`. Filtre les fonctions par nom, sélectionne-en une, puis clique sur une
instruction pour sélectionner ses octets dans le même document hexa. L’explorateur lit les symboles
des fichiers ELF x86 et x86-64. Pour un exécutable sans symboles, il propose le point d’entrée quand
celui-ci correspond à des octets présents dans le fichier. Les débuts de plages de code indiqués par
la table de déroulement GNU usuelle sont également consultables, même sans nom de fonction.
Dans un fichier objet relogeable, chaque fonction est repérée par son décalage dans sa section,
le numéro de cette section et son nom lorsqu’il est disponible. Deux fonctions au décalage
`0x0` peuvent ainsi correspondre à des octets différents dans le fichier.
Pour aller dans l’autre sens, place le curseur hexa sur un octet puis clique sur
**Instruction au curseur hexa**. La vue sélectionne l’instruction entière, même si
le curseur était au milieu. Si le filtre masque la fonction trouvée, l’explorateur
efface le filtre pour la montrer. Pour un octet hors des plages de code indexées,
il indique le décalage concerné. Après un saut dans une longue fonction, **Afficher la
page précédente** permet de remonter dans le code en gardant les octets sélectionnés.

Clique sur **Expliquer l’instruction** pour demander à l’assistant ce que fait la ligne
sélectionnée. Il reçoit son désassemblage, ses octets et son décalage dans le fichier, y compris
pour une modification encore en mémoire dans l’éditeur. Les questions suivantes portent sur
cette même sélection. Si l’instruction qui suit dans le fichier peut être décodée dans la
plage affichée, l’assistant peut aussi s’y référer pour expliquer l’usage local d’un registre.
**Fermer la sélection ELF** revient au contexte du débogueur.
Après une édition, **Actualiser** retrouve la fonction et sélectionne l’instruction qui
contient l’octet précédemment choisi si cet octet existe encore dans la fonction. Si une édition
rend l’en-tête ELF illisible, annule-la puis clique sur **Actualiser** pour retrouver la sélection. Une explication
déjà ouverte conserve ses octets d’origine. Le panneau signale toute modification ultérieure
du document ou sa fermeture. Clique de nouveau sur **Expliquer l’instruction** pour utiliser
les octets actualisés.

- Fichiers de toute taille et mémoire vivante du processus débogué : annuler / rétablir, modes insertion et
  remplacement, octets modifiés surlignés, signets, couleurs selon la valeur des octets.
- Inspecteur de données : entiers de toutes tailles, flottants (16/32/64), caractères et chaînes, LEB128, dates
  (time_t, FILETIME, DOS), GUID, couleurs ; chaque valeur se modifie sur place.
- **Modèles** dans un langage proche du C qui réunit le meilleur de 010 Editor et d'ImHex : struct, union, enum,
  champs de bits, tableaux, placement `@`, conditions et boucles, attributs (`[[color]]`, `[[comment]]`…). Les
  champs sont colorés dans l'éditeur et modifiables depuis l'arbre ; exemples ELF, PE, PNG, BMP et WAV.
- Recherche : hexa avec jokers `??`, texte, UTF-16, nombres ; tout trouver, remplacer.
- Graphe d'entropie, histogramme des octets, type de fichier, sommes CRC32 / MD5 / SHA ; comparaison de deux
  fichiers côte à côte, et **patcher autonome** Linux ou Windows créé à partir de leurs différences (vérifie le
  fichier, garde une copie .bak, sait rétablir l'original ; `--apply` et `--restore` sans fenêtre).
- Opérations sur la sélection (remplir, XOR / AND / OR, addition, rotation, permutation), copie en C, Python,
  Rust, Java ou Base64.

![Éditeur hexa : modèle ELF, inspecteur de données et recherche](docs/screenshot-hex-fr.webp)

**Programmes Windows**
- Sous Windows, débogage natif (Debug API).
- Sous Linux, un `.exe` se lance directement : DollyDbg passe par Wine et s'arrête au point d'entrée du
  programme. Les `.exe` 32 bits sont suivis jusque dans le processus que Wine crée pour eux.

**Et aussi**
- Console **Lua** : mémoire, symboles, désassemblage, table de triche, débogueur, analyse ; complétion par Tab,
  scripts de démarrage (dossier `autorun`, `--script`).
- **Greffons** Qt qui ajoutent leurs propres panneaux. Quatre sont fournis :
  - **UPX Unpack** — choisir un exécutable compressé avec UPX pour obtenir une copie décompressée à côté
    de l’original (par exemple `jeu.unpacked.exe`). Nécessite `upx` dans le PATH.
  - **Traceur d'appels** — note les appels à des fonctions choisies (malloc, fopen, CreateFileW…) avec leurs
    arguments et l'appelant, sans arrêter le programme.
  - **Fiche de sécurité** — les protections d'un module (PIE, NX, RELRO, canari, FORTIFY, CET ; ASLR, DEP, CFG,
    SafeSEH), et ses segments avec leurs droits et leur entropie.
  - **Gadgets ROP** — cherche les gadgets ROP du code exécutable, avec filtre, exclusion d'octets interdits et
    export Python.
- Pages Débogage, Mémoire, Triche, Analyse et Hexa, chacune avec sa disposition ; chaque outil est un panneau
  utilisable sur n'importe quelle page.
- Interface en **français** ou en **anglais**.

## Télécharger

Les versions compilées sont sur la page [Releases](https://github.com/Antidote1911/dollydbg/releases) :

| Système | Fichier | Utilisation |
|---|---|---|
| Linux x86-64 | `DollyDbg-<version>-x86_64.AppImage` | `chmod +x DollyDbg-*.AppImage`, puis l'exécuter |
| Windows x64 | `DollyDbg-<version>-windows-x64-setup.exe` | Installateur (pour l'utilisateur, sans droits d'administrateur) |
| Windows x64 | `DollyDbg-<version>-windows-x64.zip` | Version portable : décompresser, puis lancer `dollydbg.exe` |

**Windows : mises à jour.** Au démarrage (au plus une fois par jour), DollyDbg demande à GitHub la dernière release ;
si elle est plus récente, **Installer** la télécharge et vérifie son empreinte SHA-256. La version installée lance le
nouvel installateur en mode silencieux, qui remplace DollyDbg et le relance ; la version portable remplace ses propres
fichiers (son dossier doit être accessible en écriture). Menu Aide : *Rechercher les mises à jour…*, et une option
pour couper la vérification au démarrage.

**Linux : droits de débogage.** Lancer un programme depuis DollyDbg (Ctrl+L) fonctionne tel quel.
S'attacher à un processus déjà lancé demande `kernel.yama.ptrace_scope = 0`
(`sudo sysctl kernel.yama.ptrace_scope=0`) ou la capacité `CAP_SYS_PTRACE`.

## Prise en main

| Action | Raccourci |
|---|---|
| Ouvrir un processus / lancer un programme | Ctrl+O / Ctrl+L |
| Continuer / continuer sans le signal / pause | F9 / Maj+F9 / F12 |
| Pas à pas détaillé / principal / sortant | F7 / F8 / Maj+F8 |
| Exécuter jusqu'au curseur / point d'arrêt | F4 / F5 |
| Références croisées / graphe / commentaire / étiquette (dans le CPU) | X / G / ; / N |
| Analyser un autre module | Ctrl+Maj+A |
| Ouvrir un fichier dans l'éditeur hexa / exécuter un modèle | Ctrl+Maj+H / F5 |

En ligne de commande : `dollydbg --run <programme>`, `--attach <pid>`, `--table <fichier.cmt>`,
`--script <fichier.lua>`, `--lang fr|en|auto`, `--no-plugins`, `--hex <fichier>` (ou simplement les noms de fichiers).

Le guide [docs/infos.html](docs/infos.html), à ouvrir dans un navigateur, refait pas à pas et captures à
l'appui une table de triche complète pour un jeu dont on n'a pas le code source : vies infinies,
invulnérabilité, score.

## Construire

**Arch Linux**

```sh
sudo pacman -S --needed base-devel cmake ninja git qt6-base qt6-svg capstone
# facultatifs : lua (sinon Lua 5.4 est téléchargé), elfutils (lignes DWARF),
#               mingw-w64-gcc (trainers Windows), clang lld wine (test PDB)
cmake -S . -B build -G Ninja
cmake --build build
./build/dollydbg
ctest --test-dir build
```

Pour une construction locale rapide, le script [`build.sh`](build.sh) configure et compile automatiquement :

```sh
./build.sh
./build.sh --no-plugins       # compiler dans build-no-plugins
./build.sh --test    # compiler puis lancer les tests
./build.sh --sanitize --test  # tests moteur avec AddressSanitizer et UBSan
```

Avec CMake, `-DDOLLYDBG_BUILD_PLUGINS=OFF` exclut tous les greffons livrés, calculatrice comprise.
Par défaut, seuls les greffons dont les sources sont présentes sont compilés. Vous pouvez retirer un sous-dossier
de `plugins/`, le dossier entier ou l’exemple sous `examples/plugins/`.
Une ancienne bibliothèque dans `build/plugins/` peut encore être chargée au lancement. L’option `./build.sh --no-plugins` utilise par défaut un dossier de compilation séparé.

**Debian / Ubuntu** : paquets `build-essential cmake ninja-build git qt6-base-dev libqt6svg6-dev
libcapstone-dev`, et `libdw-dev` en option. Le projet est testé avec Qt 6.8 et Qt 6.12.

Dans le panneau Assistant, active **Relevé automatique** pour afficher le thread, l’instruction
et la ligne source disponible à chaque arrêt, y compris après un pas à pas ou une pause.
Le relevé se masque pendant l’exécution. Pour un point de surveillance,
le relevé indique aussi la plage surveillée. Si tu as modifié l’instruction dans DollyDbg,
le relevé se met à jour dès l’édition ou la restauration pendant la pause. Il décode aussi
l’instruction d’origine si tous ses octets ont été enregistrés. Pour une sauvegarde partielle,
il indique l’adresse et les octets dont le changement est vérifiable.
Ce relevé fonctionne même sans modèle.

Le bouton **Serveur…** accepte un serveur Ollama ou compatible OpenAI (`llama-server` de llama.cpp, reconnu
automatiquement) : `http://hôte:port`, ou `unix:/chemin/du/socket` pour un socket local (Qt 6.8 ou plus).

Après avoir modifié manuellement l’instruction à l’arrêt, tu peux demander à l’assistant
« Restaure l’instruction d’origine ici ». Quand la modification enregistrée couvre exactement
une instruction complète, la confirmation affiche l’adresse, les octets actuels et ceux à
restaurer. DollyDbg relit les octets restaurés et garde le programme en pause.

Avec un modèle connecté et le programme en pause, tu peux demander « Pose un point d’arrêt sur
`main` et garde le programme en pause ». L’assistant demande confirmation avant la création,
puis peut relire le numéro, l’emplacement et la condition dans la liste du débogueur. Tu peux
aussi lui demander « Quels points d’arrêt et de surveillance sont configurés ? ».

Si le programme ouvert est compressé par UPX, l’assistant le sait. Sous Linux, avec le programme arrêté
à son point d’entrée, il propose de le faire tourner jusqu’à sa décompression en mémoire, après
confirmation, puis lit les chaînes et le code du programme d’origine.

Demande « Exécute une seule instruction en pas entrant et donne les adresses de départ et
d’arrêt ». La confirmation affiche le thread et l’adresse de départ. Si tu fais avancer le
programme pendant que cette confirmation est ouverte, DollyDbg annule la demande. L’assistant
peut vérifier sa réponse à partir du nouvel arrêt et des registres.
Tu peux aussi demander « Quelle instruction vient de s’exécuter et laquelle est au nouvel
arrêt ? ». DollyDbg relève l’assembleur et les octets au départ, puis à l’adresse d’arrêt.
Si un signal interrompt le pas, l’instruction de départ peut ne pas avoir abouti.
Pour suivre un appel, demande « Entre dans l’appel et indique la fonction du nouvel arrêt »,
puis « Sors de cette fonction et donne l’adresse de retour ». Le relevé inclut le nom et le
décalage lorsque l’adresse correspond à un symbole ou se trouve dans sa plage connue.
Si un point d’arrêt est posé à l’adresse de retour, un pas au-dessus peut atteindre les deux
à la fois. Demande « Quel point d’arrêt ai-je atteint et combien de passages a-t-il enregistrés ? ».
Le compteur inclut les passages pour lesquels la condition du point était fausse.
Pour comparer les registres, demande « Fais un pas entrant et donne les registres qui ont
changé, avec leurs valeurs avant et après ». DollyDbg compare les registres généraux et les
drapeaux lorsque le pas se termine sur le même thread.
Tu peux aussi cibler un drapeau précis, par exemple « Fais un pas entrant et donne les
valeurs de CF et ZF avant et après ». L’assistant dispose des valeurs mesurées des neuf
drapeaux affichés dans la vue des registres, y compris ceux dont la valeur reste identique.
Si un signal interrompt le pas, tu peux demander « Quel signal a interrompu le pas et à
quelle adresse ? ». Pour un défaut d’accès mémoire, l’assistant dispose aussi de l’adresse
mémoire fautive lorsque le système la fournit, y compris si elle vaut zéro.

Sous Linux, si le programme est terminé de l’extérieur alors qu’il est en pause,
DollyDbg ferme la session et annule les confirmations en attente.
Si le processus recharge son ELF ou exécute un autre programme sous le même PID,
DollyDbg annule la confirmation en attente et retire les points d’arrêt de l’ancienne image.
Si le même ELF est rechargé, les modifications enregistrées dans sa session restent disponibles
pour une réapplication manuelle.

Un script Lua peut lancer le programme suivant depuis `dbg.onStop` lorsqu’il reçoit
`exited`. Le nouveau programme s’arrête à son propre point d’entrée. L’assistant
peut alors relire son PID, son adresse d’arrêt et ses registres avec `debug_state`.
Un rappel de condition passé à `dbg.breakpoint` appartient au point qui l’a reçu.
Si le point est restauré lors d’un lancement suivant, le script peut lui associer
une nouvelle fonction.

Sous Linux, avec `libdw` et Ghidra (testé en version 12.2), tu peux demander à l’assistant
« Quelle est la signature déclarée de la fonction arrêtée ? ». DollyDbg lance `analyzeHeadless`
en arrière-plan pour lire la déclaration DWARF du cadre sélectionné par l’assistant. Il détecte
Ghidra dans le `PATH` ou sous `/opt/ghidra`. Pour une autre installation, définis
`GHIDRA_INSTALL_DIR` sur sa racine. `DOLLYDBG_AI_NOGHIDRA=1` désactive cet outil.

Pour une vue d’ensemble, ouvre la cible dans DollyDbg et demande par exemple **« Étudie dollytest01 »**.
Ghidra analyse le fichier du module principal et relève son format, son architecture, ses bibliothèques,
ses imports et ses fonctions. Tu peux ensuite demander **« Et quelle taille fait `entry` ? »**,
puis **« Et pour `main` ? »**. DollyDbg lit la taille dans l’index de la cible et signale les
noms introuvables. Si plusieurs fonctions portent le même nom, réponds avec l’un des identifiants
proposés, par exemple `#12`. Sur un binaire sans symboles, Ghidra peut attribuer des noms
automatiques aux fonctions. Les listes de la vue d’ensemble sont des échantillons.

Pour le défi labyrinthe, ouvre `dollytest07` et demande **« Résous dollytest07 »**. L’outil
`maze_route` retrouve les lignes de la grille ASCII dans le module analysé et calcule un plus
court chemin du coin supérieur gauche au coin inférieur droit. Le test
`python3 tests/assistant/maze_solution.py /chemin/vers/dollydbg_tests_suite` contrôle la réponse
finale avec le validateur du niveau. Ajoute `--runs 3 --output /tmp/dolly-07` pour ouvrir
trois sessions indépendantes et garder leurs appels d’outils, réponses et verdicts dans un nouveau dossier.

Pour évaluer les réponses finales aux sept niveaux sous Linux, lance
`python3 tests/assistant/grade_answers.py /chemin/vers/dollydbg_tests_suite reponses.json`.
Dans le fichier JSON, associe chaque niveau à sa réponse texte. Pour `dollytest03`, fournis
un objet avec les champs texte `user` et `serial`. Omets les niveaux sans réponse.
Le rapport indique les réponses acceptées, refusées, absentes ou impossibles à évaluer dans
l’environnement courant. Le script compile les validateurs de la suite avec `cc` et `c++`.
Pour tester la version Tigress du niveau 06, ajoute `--cm6 tigress` (par défaut, `plain`).

Pour examiner un plantage après la fin du processus, clique sur **Ouvrir un core…** dans
le panneau Assistant et choisis un core ELF x86 Linux non compressé. DollyDbg utilise GDB
avec Python pour lire le signal enregistré, le PID, le TID sélectionné et le nombre de threads.
**Fermer le core** ramène la conversation au débogueur. En Lua, utilise `ai.core(chemin)`,
`ai.tool("gdb_core_summary")` puis `ai.core(nil)`.

**Windows** (MSYS2, environnement UCRT64) :

```sh
pacman -S --needed git mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,qt6-base,qt6-svg,capstone}
cmake -S . -B build -G Ninja -DDOLLYDBG_BUNDLED_LUA=ON
cmake --build build
```

Options CMake : `DOLLYDBG_BUILD_TESTS`, `DOLLYDBG_WINDOWS_STUB` (trainers Windows depuis Linux avec MinGW),
`DOLLYDBG_BUNDLED_LUA` (Lua 5.4 compilé avec le projet), `DOLLYDBG_BUILD_EXAMPLE_PLUGINS`.
Pour compiler uniquement le moteur et ses tests sans Qt :
`-DDOLLYDBG_BUILD_GUI=OFF -DDOLLYDBG_ENGINE_TESTS_ONLY=ON`.

Les releases sont produites par le [workflow](.github/workflows/build.yml) : pousser une étiquette `v*`
(`git tag v0.5.10 && git push origin v0.5.10`) compile Windows et Linux et publie une release avec l'AppImage et
l'installateur et l'archive Windows. Il peut aussi être lancé à la main depuis l'onglet Actions (compilation seule, sans release).

## Architecture

```
src/engine     moteur sans Qt : processus, débogueur, symboles (ELF, DWARF, PDB), désassembleur,
               analyse statique, assembleur, recherche de valeurs et de pointeurs, scripts, trainers
src/app        Workspace : processus, débogueur, symboles, table de triche, session, console Lua
src/ui         fenêtre (panneaux ADS, pages, menus), thème, registre des outils
src/views      vues : désassembleur, hexa, registres, pile, table, scan, pointeurs…
src/tools      outils déclarés dans builtins.cpp (un outil = une entrée de menu = un panneau)
src/plugin     interface des greffons (dollydbgplugin.h)
src/speedhack  bibliothèque chargée dans le jeu (speedhack)
src/trainer    modèle de trainer autonome (X11 / Win32, musique libxm)
examples       jeu d'exemple et greffon d'exemple
tests          tests du moteur et des symboles PDB
```

**Ajouter un outil** : écrire une fonction `QWidget* (Workspace&)` et l'enregistrer dans
`src/tools/builtins.cpp`. Il apparaît dans le menu Affichage et peut être placé sur n'importe quelle page.

**Greffons** : une bibliothèque Qt qui implémente `DollyDbgPlugin` (`src/plugin/dollydbgplugin.h`) et déclare
ses outils avec `tools::add()`. Elle doit être construite avec les mêmes en-têtes et la même version de Qt
que DollyDbg (exemple : `examples/plugins/calculator`). Dossiers cherchés : `$DOLLYDBG_PLUGIN_PATH`,
`~/.local/share/DollyDbg/DollyDbg/plugins`, `<dossier de dollydbg>/plugins`, `<préfixe>/lib/dollydbg/plugins`.

La suite du travail est dans [todo.md](todo.md).

## Licence et crédits

DollyDbg est distribué sous licence [GPL-3.0](LICENSE).

Le moteur, la recherche de valeurs et les trainers viennent de [CheatMagic](https://github.com/Antidote1911/cheatmagic)
(MIT), intégré au projet. Le thème vient de [Hydra64](https://github.com/Antidote1911/Hydra64). DollyDbg
utilise Qt, Qt Advanced Docking System, Capstone, Lua, elfutils, raw_pdb et libxm : voir
[THIRD-PARTY.md](THIRD-PARTY.md). edb-debugger, ImHex et 010 Editor ont servi de références ; aucun code n'en est repris.

> Le logiciel s'appelait auparavant *Dollydebug* : au premier lancement, ses réglages et ses sessions
> (`~/.config/Dollydebug`, `~/.local/share/Dollydebug`) sont repris sous le nouveau nom.
