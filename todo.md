# TODO — DollyDbg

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
- [x] **Interface en anglais** : traducteur branché sur `i18n_en.inc` (`--lang`, Affichage › Langue), `check_i18n.py` sur les dossiers de DollyDbg, toutes les chaînes traduites.

## Symboles et plateformes
- [x] **DWARF** : fichier et ligne source dans le CPU (libdw, fichier de débogage séparé par identifiant de build).
- [x] **Noms lisibles dans les expressions** : `tally`, `Game::update+10` dans « Aller à », les points d'arrêt et Lua.
- [x] **Greffons** : outils chargés depuis des bibliothèques partagées (`src/plugin/dollydbgplugin.h`, exemple : calculatrice).
- [x] PDB (Windows), Wine / WoW64 : évalués (ci-dessous).

## Docs
- [x] `docs/infos.html` : pas-à-pas de la table de chenille-neon dans DollyDbg, avec captures.

## Suite proposée
- [x] **PDB** : symboles et lignes des fichiers PDB avec *raw_pdb*, sous Windows et sous Wine (testé sous Wine avec
      un exécutable clang/lld ; sous Windows, moteur compilé avec MinGW mais pas essayé). Suivi des `execve` (script → wine → .exe).
- [x] **Lancer un .exe directement** (Ctrl+L, `--run jeu.exe`) : wine automatique, arrêt au point d'entrée du .exe.
- [x] **Noms C++ MSVC** (`?fonction@@YAXH@Z`) : décodeur maison (`demangle_msvc.cpp`) pour les symboles publics PDB
      et les exports — fonctions, constructeurs, opérateurs, modèles, variables, vftable, RTTI ; noms C 32 bits
      `_f@8` / `@f@8`. Vérifié contre llvm-undname sur des noms produits par clang (32 et 64 bits).
- [x] **Code 32 bits sous Wine (nouveau WoW64)** : Wine relance le .exe 32 bits dans un nouveau processus
      (start.exe, double fork) ; la session suit les processus créés par Wine et bascule sur celui qui exécute le
      .exe. Détection déterministe (PTRACE_SYSCALL jusqu'au prctl(PR_SET_NAME) de Wine, avant le point d'entrée).
      Désassemblage 32 ou 64 bits selon le module (Process::codeIs64), registres et pile en 32 bits.
- [x] **WoW64, suite** : arrêté dans le code 64 bits de Wine (ntdll.so, libc…), un programme 32 bits a ses
      registres et sa pile affichés en 64 bits (segment de code du thread), et la pile d'appels traverse le passage
      32 → 64 bits grâce au contexte 32 bits sauvegardé dans la zone WOW64_CPURESERVED du TEB 64 bits (testé :
      pause pendant un Sleep, remontée jusqu'au code du .exe).
- [ ] **Ancien WoW64** (wine32 séparé, processus 32 bits Linux) : validation externe requise ; Wine n'est installé
      ici qu'en nouveau WoW64.
      WoW64.
- [x] **Greffons sous Windows** : essayés avec l'archive Windows de la release v0.2.0 lancée sous Wine — le greffon
      d'exemple est chargé (Aide › Greffons) et son panneau fonctionne. Même essai pour le moteur de débogage Windows
      (Debug API) : lancement de testgame.exe, symboles et lignes PDB, point d'arrêt, pile d'appels. Reste à essayer
      sur un vrai Windows.
- [x] **Graphe** : clic droit sur une instruction (modifier F2, NOP, restaurer, patch du saut, point d'arrêt F5,
      exécuter jusqu'ici F4, afficher dans le CPU) ; code modifié en rouge / orange comme dans le CPU ; à l'arrêt,
      bloc courant encadré en vert, triangle sur rip, « Suivre rip » d'une fonction à l'autre ; le graphe reste
      devant le CPU à l'arrêt quand il est affiché.
- [x] **Lua** : complétion (Tab, Ctrl+Espace) des globales, champs de tables, méthodes (`s:`) et mots-clés ;
      scripts de démarrage (dossier `autorun`, option `--script`, menu « Démarrage » de la console).
- [x] **Lua en anglais** : le texte de help() et les messages d'erreur de l'API Lua passent par la
      table de traduction.

## Éditeur hexadécimal

- [x] **Éditeur hexa complet** (page Hexa, Maj+5), inspiré de 010 Editor et d'ImHex sans en reprendre de code :
      fichiers (insertion, suppression, enregistrement sûr) et mémoire du processus, annuler / rétablir, signets,
      inspecteur de données modifiable, modèles (langage commun 010 / ImHex), recherche avec jokers et
      remplacement, entropie, histogramme, sommes, comparaison, opérations sur la sélection, copie en C / Python /
      Rust / Java / Base64. Tests : `hex_test`.
- [x] **Modèles** : `#include` relatif au fichier du modèle.
- [x] **Modèles** : fonctions à expression de retour (`fn doubleSize(n) { return n * 2; }`) et structures
      paramétrées (`struct Bloc(n) { u8 data[n]; }; Bloc blocs(doubleSize(2))[3];`).
- [x] **Modèles** : exporter l'arbre en JSON / CSV.
- [x] **Gros fichiers** : lecture paginée en lecture seule au-delà de 256 Mio (le fichier n'est plus chargé
      entièrement en mémoire).

## Greffons livrés

- [x] **Traceur d'appels** (`plugins/calltrace`) : points d'arrêt « journal » (non bloquants) sur des fonctions
      choisies ; heure, thread, arguments décodés (System V / Windows x64, pile en 32 bits) et appelant résolu ;
      jeux par défaut POSIX et Windows. Double-clic : aller à l'appelant.
- [x] **Fiche de sécurité** (`plugins/checksec`) : protections ELF (PIE, NX, RELRO, canari, FORTIFY, CET) et PE
      (ASLR, haute entropie, DEP, CFG, SEH, signature) lues dans les en-têtes ; segments du module avec droits et
      entropie. Double-clic sur un segment : vue hexa.
- [x] **Gadgets ROP** (`plugins/gadgets`) : balayage arrière du code exécutable avec cache d'une instruction par
      position (`cm::decodeFast`, sans allocation ni texte) ; filtre, octets interdits, export Python ; recherche
      en arrière-plan. Terminé par ret (et éventuellement syscall).
- [x] **Gadgets** : option « jmp/call reg » (gadgets JOP), tri par longueur, dédoublonnage par texte.
- [x] **Traceur d'appels** : valeur de retour et profil de fréquence par fonction.
- [x] **Traceur d'appels** : profil détaillé des arguments par fonction (valeurs observées).
- [x] **Traceur d'appels** : typage automatique prudent dans le profil (null, chaîne ASCII, pointeur lisible,
      entier 32/64 bits ; la valeur hexadécimale reste toujours affichée).

## Idées d'amélioration à planifier

### Débogueur et navigation

- [x] **Autocomplétion des symboles** dans « Aller au symbole ou à l'adresse », avec fonctions, modules et historique.
- [x] **Historique global du débogueur** : journal persistant (2000 événements) avec arrêts, exceptions,
      points d'arrêt, threads actifs et chargement/déchargement des modules.
- [ ] **Points d'arrêt avancés** : compteur, conditions d'expression et journal personnalisé réalisés ; conditions
      Lua directement évaluées dans le moteur restent à concevoir.
- [x] **Désassembleur** : recherche d'instructions et références croisées, avec navigation précédent / suivant
      dans les résultats et ouverture directe de l'instruction.

### Trace et données

- [x] **Traceur d'appels** : exporter le journal en CSV / JSON.
- [x] **Traceur d'appels** : exporter le profil agrégé en CSV / JSON.
- [x] **Comparaison hexadécimale** : visualisation différentielle par blocs et navigation entre différences.
- [x] **Favoris de fichiers hexadécimaux** : fichiers récents, signets persistants et recherche conservée.
- [ ] **Gros fichiers** : projection mémoire ou édition paginée des fichiers volumineux, sans perdre
      l'annulation et l'édition des fichiers compatibles (refonte du modèle d'édition nécessaire).

### Interface

- [x] **Dispositions personnalisées** : enregistrer et recharger une disposition depuis un fichier.
- [x] **Guide intégré** : tutoriel accessible depuis le menu Aide et installé avec le logiciel.
- [x] **Documentation intégrée** : aide contextuelle par <kbd>F1</kbd> dans les panneaux documentés, avec renvoi
      vers les sections CPU, points d'arrêt, hexa, modèles, graphe, traceur et journal.
- [x] **Accessibilité** : taille de police configurable.
- [x] **Accessibilité** : contraste renforcé.
- [x] **Navigation clavier** : F1 ouvre l'aide du panneau. Ctrl+Tab et Ctrl+Maj+Tab passent entre les contrôles
      des panneaux visibles et retrouvent le dernier contrôle utilisé quand il est encore disponible.
- [x] **Contrôles accessibles** : noms des boutons à icône des outils intégrés, des éditeurs CPU, hexa, Lua et
      de modèles. Champs de recherche, de remplacement et de comparaison hexa reliés à leurs libellés.
- [ ] **Accessibilité** : poursuivre l'audit dans les dialogues et vérifier le parcours avec un lecteur d'écran.
- [x] **Greffons** : activation / désactivation individuelle mémorisée pour le prochain lancement ; le
      déchargement à chaud reste volontairement exclu (les panneaux utilisent le code du greffon).

### Qualité et extension

- [x] **Tests d'interface et de greffons** : smoke test Qt hors écran (`ui_plugins`) construisant la fenêtre et
      chargeant les greffons ; les scénarios interactifs détaillés restent à étendre.
