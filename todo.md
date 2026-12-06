# TODO — Dollydebug

Ce qui reste de la feuille de route et des manques relevés en construisant la table de chenille-neon.

## Patchs et triche
- [x] **Rediriger un saut** vers une adresse choisie (patch direct et script pour la table).
- [x] **Pause pendant un scan** : le jeu est arrêté le temps de lire la mémoire quand le débogueur est attaché.
- [x] **Valeurs dépendant d'un script** : « (script inactif) » au lieu de « ?? » quand un symbole n'est pas encore enregistré.
- [x] **Historique des valeurs** : relevé horodaté d'une entrée de la table, graphe et liste des changements.
- [x] **Dissection de structures** : les champs qui changent sont surlignés et comptés.

## Analyse statique
- [x] **Blocs de base** d'une fonction.
- [x] **Graphe de la fonction** (dock), navigation vers le CPU.

## Scripts
- [x] **Console Lua** : mémoire, symboles, table, débogueur (`dbg.onBreak`), analyse, minuteurs, journal.

## Interface
- [x] **Interface en anglais** : traducteur branché sur `i18n_en.inc` (`--lang`, Affichage › Langue), `check_i18n.py` sur les dossiers de Dollydebug, toutes les chaînes traduites.

## Symboles et plateformes
- [x] **DWARF** : fichier et ligne source dans le CPU (libdw, fichier de débogage séparé par identifiant de build).
- [x] **Noms lisibles dans les expressions** : `tally`, `Game::update+10` dans « Aller à », les points d'arrêt et Lua.
- [x] **Greffons** : outils chargés depuis des bibliothèques partagées (`src/plugin/dollydebugplugin.h`, exemple : calculatrice).
- [x] PDB (Windows), Wine / WoW64 : évalués (ci-dessous).

## Docs
- [x] `docs/infos.html` : pas-à-pas de la table de chenille-neon dans Dollydebug, avec captures.

## Suite proposée
- [x] **PDB** : symboles et lignes des fichiers PDB avec *raw_pdb*, sous Windows et sous Wine (testé sous Wine avec
      un exécutable clang/lld ; sous Windows, moteur compilé avec MinGW mais pas essayé). Suivi des `execve` (script → wine → .exe).
- [x] **Lancer un .exe directement** (Ctrl+L, `--run jeu.exe`) : wine automatique, arrêt au point d'entrée du .exe.
- [ ] **Noms C++ MSVC** (`?fonction@@YAXH@Z`) des symboles publics PDB : à décoder (les fonctions détaillées sont déjà lisibles).
- [ ] **Code 32 bits sous Wine (nouveau WoW64)** : le programme est un processus 64 bits qui exécute du code
      32 bits (sélecteur de code 0x23). Il faut choisir le mode du désassembleur selon le segment de code du thread
      arrêté, et lire les registres 32 bits. Le code 64 bits sous Wine fonctionne déjà (ptrace sur le processus Wine).
- [ ] **Greffons sous Windows** : construits et liés à la bibliothèque d'importation de l'exécutable, pas encore essayés.
- [ ] **Graphe** : modifier une instruction depuis le graphe, bloc courant surligné à l'arrêt.
- [ ] **Lua** : complétion dans la console, scripts lancés au démarrage.
