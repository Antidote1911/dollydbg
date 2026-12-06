# Dollydebug

**Débogueur x86 / x64 pour Linux et Windows**, dans l'esprit d'edb, avec une interface en panneaux
ancrables (Qt Advanced Docking System) au thème graphite et orange de Hydra64. C++20 / Qt 6, licence GPL-3.

Dollydebug intègre tout CheatMagic (moteur, recherche de valeurs, table de triche, scripts, trainers) : ce sont
des outils parmi d'autres, chacun dans un panneau utilisable sur n'importe quelle page. Le projet est
autonome : il ne dépend pas des sources de CheatMagic.

## État : étapes 1 à 5 de la feuille de route (le code 32 bits sous Wine reste à faire)

- Ouvrir un processus (Ctrl+O), le **lancer sous le débogueur** (Ctrl+L, arrêt au point d'entrée),
  attacher / détacher le débogueur sans arrêter le programme.
- Continuer (F9), Pause (F12), pas à pas détaillé (F7), principal (F8), sortant (Maj+F8), exécuter jusqu'au
  curseur (F4), points d'arrêt (F5) : logiciels, matériels, conditionnels, sur les données, « modifier les
  registres à cet endroit », trace.
- Outils : **CPU** (désassembleur annoté : symboles, flèches de saut, références croisées, recherche,
  modification et NOP, commentaires `;`, étiquettes `N`, marque-pages Ctrl+B), **Registres**, **Pile**,
  **Pile d'appels**, **Hexa**, **Points d'arrêt**, **Threads**, **Modules**, **Carte mémoire**, **Patchs**,
  **Notes**, **Journal**.
- **Signaux et exceptions** : arrêt sur SIGSEGV, SIGILL, SIGFPE… (Linux) ou violation d'accès, division par
  zéro… (Windows), avec l'adresse fautive ; réglage par signal (arrêter, transmettre) dans Débogage ›
  Signaux ; « Continuer sans le signal » (Maj+F9).
- **Pile d'appels** reconstruite sans informations de débogage (adresses de retour précédées d'un `call`) ;
  cadres confirmés quand l'appel direct vise la fonction du cadre précédent, relais PLT / imports suivis.
- **Session par programme**, enregistrée à la fermeture et rechargée à l'ouverture : commentaires,
  marque-pages, étiquettes, points d'arrêt (conditions comprises) et patchs (réappliqués à la demande, si le
  code d'origine n'a pas changé). Adresses relatives au module, donc valables malgré l'ASLR. Fichiers dans
  `~/.local/share/Dollydebug/sessions` (Linux).
- Outils de triche : **Recherche de valeurs** (premier scan, scan suivant, annuler ; entiers, flottants,
  textes, AOB), **Table de triche** (gel, groupes, scripts façon Auto Assembler, tables `.cmt` et import
  `.ct`), **Speedhack** ; menu Triche : scan de pointeurs, dissection de structures, régions mémoire,
  « qu'est-ce qui écrit / accède à cette adresse » (via le débogueur s'il est attaché), **générateur de
  trainers autonomes** Linux et Windows.
- **Analyse statique** du module (automatique pour le programme principal, Ctrl+Maj+A pour un autre ;
  ~0,1 s pour 300 000 instructions) : **Fonctions** (symboles et fonctions trouvées par leurs appels,
  `sub_XXXX`, taille, nombre d'appelants), **Chaînes** (ASCII / UTF-8 / UTF-16, littéraux Rust découpés
  d'après la longueur passée au code) et **Résultats**. Références croisées indexées (X : appels, sauts,
  lectures, écritures, cas de switch), « Accès au même champ (+0x190) » sur une instruction `[reg+décalage]`,
  « Rechercher dans cette fonction ». Le CPU annote les switchs (« switch : 6 cas », « cas 3 »), le nombre de
  références qui arrivent sur une instruction et les constantes flottantes (`40200000 = 2.5f`).
- **Modèles de patch** (clic droit) : inverser un saut conditionnel, toujours / jamais sauter ; en script pour
  la table (signature AOB unique, restauration à la désactivation) : NOP, sauts, injection de code et
  **capture d'un registre dans un pointeur** (`[p_13BFBD]+18C` : accès stable à une structure du jeu).
- **Graphe de la fonction** (G dans le CPU, Ctrl+Maj+G) : blocs de base, branches prises (vert) ou non
  (rouge), boucles, cas de switch ; zoom Ctrl+molette, double-clic : aller au code.
- **Rediriger un saut** vers une adresse choisie (patch direct ou script pour la table).
- **Historique des valeurs** (clic droit sur une valeur de la table) : courbe et liste horodatée des
  changements, relevé de 20 ms à 1 s. La dissection de structures surligne et compte les champs qui changent.
- La recherche de valeurs arrête le programme le temps de lire la mémoire quand le débogueur est attaché ;
  une valeur qui dépend d'un script inactif affiche « (script inactif) ».
- **Console Lua** : mémoire (`readInteger`, `writeFloat`…), symboles, désassemblage, table de triche,
  débogueur (`dbg.breakpoint`, `dbg.onBreak(function(r) … return true end)` pour reprendre sans arrêt),
  analyse (`functions`, `xrefs`, `fieldUses`), minuteurs (`every`). `help()` liste l'API.
- **Lignes de code source** (DWARF, avec elfutils) dans le CPU : `testgame.cpp:54  switch (kind) {`, y compris
  depuis un fichier de débogage séparé (`/usr/lib/debug/.build-id`).
- **Symboles PDB** des programmes Windows, natifs ou sous Wine (lecture avec *raw_pdb*) : fonctions avec leur
  taille et lignes de code source dans le CPU. Le PDB est trouvé par l'enregistrement CodeView du module
  (identifiant vérifié) : chemin d'origine (converti en chemin Linux sous Wine), dossier du module, dossiers de
  Analyse › Dossiers de symboles PDB et `_NT_SYMBOL_PATH`, à plat ou au format symstore. Le journal indique
  le PDB chargé.
- **Programmes Windows sous Linux** : Ctrl+L sur un `.exe` le lance par Wine et s'arrête à son point d'entrée.
  Un programme qui en lance un autre en se remplaçant (script `exec wine jeu.exe`, wine lui-même) reste
  débogué : Dollydebug suit le nouveau programme (nom, modules, symboles, analyse).
- Expressions : un nom de module avec des tirets s'écrit sans guillemets (`chenille-neon+13EE78`) ; une
  fonction se désigne par son nom lisible (`tally`, `Game::update+10`).
- **Greffons** : bibliothèques Qt qui ajoutent des outils (voir plus bas) ; Aide › Greffons les liste.
- Interface en **français ou anglais** (Affichage › Langue, ou `--lang en`).
- **Pages** en bas de l'écran (Débogage, Mémoire, Triche, Analyse), chacune avec sa disposition, enregistrée à la fermeture.
- Ligne de commande : `dollydebug --attach <pid>` ou `--run <programme>`, `--table <fichier.cmt>`,
  `--lang fr|en|auto`, `--no-plugins`.

## Construire

```sh
sudo pacman -S --needed qt6-base qt6-svg capstone cmake ninja git
# facultatifs : lua (sinon Lua 5.4 est téléchargé et compilé), elfutils (lignes DWARF)
# facultatif, pour les trainers Windows : mingw-w64-gcc
cmake -S . -B build -G Ninja
cmake --build build
./build/dollydebug
ctest --test-dir build      # tests du moteur sur le jeu d'exemple (build/testgame) ; test PDB si clang,
                            # lld et MinGW sont installés (sous Wine si wine est présent)
```

La construction produit aussi `libcmspeed.so` (speedhack) et les modèles de trainers dans `build/stubs`
(`trainer-stub-linux`, et `trainer-stub-windows.exe` si MinGW est installé). Options CMake :
`DOLLYDEBUG_BUILD_TESTS`, `DOLLYDEBUG_WINDOWS_STUB`, `DOLLYDEBUG_BUNDLED_LUA` (Lua 5.4 compilé avec le
projet), `DOLLYDEBUG_BUILD_EXAMPLE_PLUGINS`.

Sous Linux, s'attacher à un processus déjà lancé demande `ptrace_scope = 0` ou les droits `CAP_SYS_PTRACE` ;
lancer le programme depuis Dollydebug (Ctrl+L) fonctionne sans réglage. Un programme Windows (`.exe`) est
lancé par Wine automatiquement (`wine` du PATH, ou `$DOLLYDEBUG_WINE`) et s'arrête au point d'entrée du `.exe`,
pas à celui de Wine.

## Architecture

```
src/engine   moteur sans Qt (repris de CheatMagic) : processus, débogueur, symboles, désassembleur,
             analyse statique, assembleur, recherche, pointeurs, scripts, speedhack, trainers
src/speedhack  bibliothèque chargée dans le programme débogué (speedhack)
src/trainer  modèle de trainer autonome (X11 / Win32, musique libxm)
src/app      Workspace : processus, débogueur, symboles, table de triche, session ; signaux partagés par les outils
src/ui       fenêtre (ADS, pages, menus), thème, registre des outils, ouverture de processus
src/views    vues et fenêtres reprises de CheatMagic (désassembleur, hexa, table, scan, pointeurs…)
src/tools    outils déclarés dans builtins.cpp (un outil = une entrée = un panneau)
src/plugin   interface des greffons (dollydebugplugin.h)
third_party  libxm
examples, tests  jeu d'exemple et tests du moteur
```

Ajouter un outil : écrire une fonction `QWidget* (Workspace&)` et l'enregistrer dans
`src/tools/builtins.cpp`. Il apparaît dans le menu Affichage et peut être placé sur n'importe quelle page.

### Greffons

Un greffon est une bibliothèque Qt qui implémente `DollydebugPlugin` (`src/plugin/dollydebugplugin.h`) et
déclare ses outils avec `tools::add()`. Il reçoit le `Workspace` (processus, débogueur, symboles, analyse,
table) et appelle directement l'application : il doit être construit avec les mêmes en-têtes et la même
version de Qt. Dans l'arbre : `dollydebug_add_plugin(nom sources…)` (exemple : `examples/plugins/calculator`,
placé dans `build/plugins`). Dossiers cherchés : `$DOLLYDEBUG_PLUGIN_PATH`, `~/.local/share/Dollydebug/Dollydebug/plugins`,
`<dossier de dollydebug>/plugins`, `<préfixe>/lib/dollydebug/plugins`.

## Feuille de route

1. ~~Socle : ADS, thème, pages, registre d'outils, débogage de base.~~
2. ~~Parité avec edb : pile d'appels, signaux et exceptions, session de projet.~~
3. ~~Analyse statique : fonctions, références croisées, accès aux champs, switchs, chaînes, blocs de base, graphe.~~
4. ~~Outils de triche : recherche de valeurs, pointeurs, structures, scripts, speedhack, trainer, historique.~~
5. ~~Lignes DWARF, symboles PDB, console Lua, greffons, interface anglaise.~~ Reste : code 32 bits sous Wine
   (nouveau WoW64). Détails dans [todo.md](todo.md).

Voir [THIRD-PARTY.md](THIRD-PARTY.md) pour les composants tiers et leurs licences.
