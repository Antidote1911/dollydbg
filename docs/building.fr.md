# Compiler DollyDbg

[← README](../README.fr.md) · [English](building.md) · **Français**

## Linux

### Arch Linux

```sh
sudo pacman -S --needed base-devel cmake ninja git qt6-base qt6-svg capstone
# facultatifs : lua (sinon Lua 5.4 est téléchargé), elfutils (lignes DWARF),
#               mingw-w64-gcc (trainers Windows), clang lld wine (test PDB)
cmake -S . -B build -G Ninja
cmake --build build
./build/dollydbg
ctest --test-dir build
```

Pour une construction locale rapide, le script [`build.sh`](../build.sh) configure et compile automatiquement :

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

## Windows

Avec MSYS2, dans l’environnement UCRT64 :

```sh
pacman -S --needed git mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,qt6-base,qt6-svg,capstone}
cmake -S . -B build -G Ninja -DDOLLYDBG_BUNDLED_LUA=ON
cmake --build build
```

## Options CMake

`DOLLYDBG_BUILD_TESTS`, `DOLLYDBG_WINDOWS_STUB` (trainers Windows depuis Linux avec MinGW),
`DOLLYDBG_BUNDLED_LUA` (Lua 5.4 compilé avec le projet), `DOLLYDBG_BUILD_EXAMPLE_PLUGINS`.
Pour compiler uniquement le moteur et ses tests sans Qt :
`-DDOLLYDBG_BUILD_GUI=OFF -DDOLLYDBG_ENGINE_TESTS_ONLY=ON`.

## Releases

Les releases sont produites par le [workflow](../.github/workflows/build.yml) : pousser une étiquette `v*`
(`git tag v0.5.14 && git push origin v0.5.14`) compile Windows et Linux et publie une release avec l'AppImage et
l'installateur et l'archive Windows. Il peut aussi être lancé à la main depuis l'onglet Actions (compilation seule, sans release).

## Évaluation de l'assistant

Ces scripts vérifient l'assistant sur les niveaux des défis de débogage `dollydbg_tests_suite` (`dollytest01` à `dollytest07`).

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

## Architecture

```
src/engine     moteur sans Qt : processus, débogueur, symboles (ELF, DWARF, PDB), désassembleur,
               analyse statique, assembleur, recherche de valeurs et de pointeurs, scripts, trainers
src/decompiler moteur de Ghidra dans un processus à part (third_party/ghidra), renseignements fournis, types saisis
src/app        Workspace : processus, débogueur, symboles, table de triche, session, console Lua
src/ui         fenêtre (panneaux ADS, pages, menus), thème, registre des outils
src/views      vues : désassembleur, hexa, registres, pile, table, scan, pointeurs…
src/tools      outils déclarés dans builtins.cpp (un outil = une entrée de menu = un panneau)
src/plugin     interface des greffons (dollydbgplugin.h)
src/speedhack  bibliothèque chargée dans le jeu (speedhack)
src/trainer    modèle de trainer autonome (X11 / Win32, musique libxm)
examples       programmes des tutoriels (testgame, crackme, jeu Chenille Néon en Rust : cargo build --release
               --manifest-path examples/chenille-neon/Cargo.toml) et greffon d'exemple
tests          tests du moteur et des symboles PDB
```

**Ajouter un outil** : écrire une fonction `QWidget* (Workspace&)` et l'enregistrer dans
`src/tools/builtins.cpp`. Il apparaît dans le menu Affichage et peut être placé sur n'importe quelle page.

**Greffons** : une bibliothèque Qt qui implémente `DollyDbgPlugin` (`src/plugin/dollydbgplugin.h`) et déclare
ses outils avec `tools::add()`. Elle doit être construite avec les mêmes en-têtes et la même version de Qt
que DollyDbg (exemple : `examples/plugins/calculator`). Dossiers cherchés : `$DOLLYDBG_PLUGIN_PATH`,
`~/.local/share/DollyDbg/plugins` (ou l'ancien `~/.local/share/DollyDbg/DollyDbg/plugins`), `<dossier de dollydbg>/plugins`, `<préfixe>/lib/dollydbg/plugins`.

La suite du travail est dans [todo.md](../todo.md).
