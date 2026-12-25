# TODO — DollyDbg

Ce qui reste de la feuille de route, ce qui est fait, et les manques relevés en route (table de Chenille Néon,
défis de rétro-ingénierie, séances de l'assistant, tutoriels).

## En cours et prochains chantiers
- [x] **Tutoriels** (`docs/tutoriels/`) : dix pas-à-pas sur les programmes de `examples/`, captures produites par
      script (`scripts/tutorial-captures.sh`, table Lua `ui`) : premiers pas, table de triche, patch et patcher
      autonome, analyse statique, crackme, programme compressé, assistant, Lua, éditeur hexa, Wine. En ligne.
- [x] **Tutoriels en anglais** (`docs/tutorials/`) : les dix pages, captures refaites avec l'interface anglaise
      (`TUTO_LANG=en scripts/tutorial-captures.sh`) ; le site, le guide et le menu Aide ouvrent la bonne langue.
- [x] **UPX fourni** : exécutable officiel (empreinte SHA-256 vérifiée) joint au zip, à l'installateur et à
      l'AppImage ; cherché à côté de `dollydbg`, puis dans le PATH ; licence dans `THIRD-PARTY.md`.
- [x] **Compresser les patchers, loaders et trainers** avec UPX : case décochée par défaut (faux positifs des
      antivirus sous Windows), vérification par `upx -t`, version non compressée gardée en cas d'échec.
- [x] **Télécharger UPX** quand il est introuvable (compilation maison, paquet de distribution) : version fixée,
      empreinte vérifiée, rangé dans le dossier de données de l'utilisateur ; Windows et Linux.
- [x] **Modèles gratuits de l'assistant** (`LocalModels`) : Qwen4 35B, sa version compacte, MiniCPM5 15B et Ornith 1.5 9B installés
      et lancés par DollyDbg (llama-server b13338, Vulkan, CUDA ou processeur), reprise, empreintes, conseil selon la machine.
- [ ] **Modèles gratuits sous Windows** : à essayer sur un vrai Windows (extraction des zip, carte reconnue, arrêt du serveur).

- [x] **Fonctions de HexaTrio dans l'éditeur hexa** : outil « Reporter des changements » (A original, B modifié, C
      cible : changements de A vers B retrouvés dans C d'après les octets voisins, appliqués un par un), comparaison de
      trois fichiers (octet minoritaire surligné, taux par paire, recopie de la sélection), recherche par similitude,
      dans tous les fichiers ouverts, et blocs communs. Cœur : `src/hex/hexreport.cpp` ; tests : `hex_test`,
      `testHexReport`, `testHexSimilarSearch`.
- [x] **Pages Mémoire, Triche, Analyse, Hexa et Labo plus lisibles** : carte mémoire et modules tenus à jour (bibliothèques
      chargées après l'ouverture) et triés par valeur, graphe et fonction du Labo proposés dès l'arrivée sur la page,
      colonnes qui tiennent dans le cadre à 1280 px, opérandes et commentaires coupés proprement (texte entier en
      infobulle), panneaux vides qui disent comment les remplir (`EmptyHint`), table d'exemple par symbole (`g_world`).
- [x] **Page Débogage plus lisible** : bandeau d'erreur (cause, adresse fautive, bouton vers l'appel dans le programme),
      rip en tête et indicateurs toujours visibles, sauts nommés (`ja tally+30`), points d'arrêt nommés, onglets réduits
      à leur icône plutôt que coupés, colonnes du CPU et octets par ligne de l'hexa adaptés à la largeur, accueil sans
      programme, registres colorés seulement quand c'est instructif. Test : `testDebugPage`.

## Résolution automatique des défis (« Trouve le mot de passe »)

Un bouton, pour qu'un débutant obtienne la réponse d'un défi de rétro-ingénierie, vérifiée dans le vrai programme et
expliquée pas à pas. Chaque attaque part des résultats des précédentes, de la moins chère à la plus lourde. Mesure des
progrès : une échelle de défis écrits exprès (`tests/assistant`), jamais la suite dollytest.

- [ ] **1. Solveur qui suit l'exécution** (cœur, à faire en premier) : exécuter avec un essai, ne garder que les
      instructions qui dépendent des octets de l'entrée, les traduire en équations (description des instructions de
      Ghidra, déjà dans l'émulateur), puis chercher avec Z3 l'entrée qui fait basculer la décision ; recommencer avec
      cette entrée jusqu'à la réussite. Couvre XOR, additions, rotations, tables et machines virtuelles (la mécanique de
      la machine disparaît, il reste le calcul). Dépendance : Z3 (licence MIT).
      Fait : `lab.solve` (exécution simulée de l'émulateur, recherche par générations), échelle `tests/solver/ladder.c`
      (XOR, équations, table de substitution, FNV, machine virtuelle, décalage + `strcmp`, comptage) résolue en -O0, -O2
      et 32 bits. Recherche guidée quand la décision finale ne peut pas basculer : le noyau insatisfiable de Z3 désigne
      les décisions en cause (classe d'un caractère : chiffre ou lettre), celles du même octet sont basculées en gardant
      les autres, et la bascule finale possible passe en tête (3 fois par saut). Les octets dont aucune condition ne parle
      restent ceux du parent. Numéro de série hexadécimal à séparateurs : 16 essais au lieu d'un échec.
      Reste : Z3 dans les CI (Ubuntu, MSYS2) pour que les versions officielles l'incluent.
- [ ] **2. Machine virtuelle** : premier objectif du solveur, sur une petite machine virtuelle écrite pour l'occasion ;
      enregistrement nettoyé de ce qui ne dépend pas de l'entrée.
- [ ] **3. Code chiffré ou qui se modifie** : enregistrer le code réellement exécuté, donc déjà déchiffré, au lieu du code
      du fichier (cache de décodage de l'émulateur invalidé quand une page de code est réécrite).
- [ ] **4. Chef d'orchestre** : trouver l'entrée (mot repère tapé dans la console, les arguments ou un champ de fenêtre,
      puis repéré en mémoire), trouver la décision (message d'échec, puis le saut qui choisit), essayer les attaques dans
      l'ordre (textes cachés, comparaisons, recherche caractère par caractère, solveur), vérifier en relançant le vrai
      programme, et ne rien annoncer sans réussite constatée.
      Fait (premier lot) : `lab.crack` (`src/app/crack.cpp`) : messages reconnus à leurs mots, saisie simulée (fgets, scanf
      « %s », getchar, read) et argv dans le solveur, but = affichage de la réussite (aussi quand le message est choisi
      sans saut), vérification hors du débogueur ; défis `tests/solver/crack_*.c` en -O0, -O2, 32 bits.
      Fenêtres Qt : texte d'un champ (`QLineEdit::text` → `toStdString`) et `QLabel::setText`, relais de signal ou lambda,
      messages littéraux ou convertis par `QString::fromUtf8`, vérifié en simulation (défis `crack_window*.cpp`) ; textes UTF-16 accentués et emoji reconnus par l'analyse.
      Nombres : `scanf`/`sscanf` (`%d %i %u %x %o %s %c`, tailles, `%*`, texte littéral), `atoi`, `strtol`… avec la règle
      de dépassement de la bibliothèque C ; chiffres, signe, blancs et littéraux sont des décisions du chemin. Fonctions de
      libc inconnues exécutées dans la vraie libc (entrée PLT résolue par nom, sélecteur IFUNC appelé une fois, vrai bloc
      du fil sous Linux 64 bits) ; fonctions de texte et de caractères modélisées (`strchr`, `strrchr`, `strstr`,
      `strpbrk`, `strspn`, `toupper`, `isalpha`…), dont libc a des versions vectorielles que le solveur ne suit pas. Après
      vérification, la réponse est raccourcie au plus court début que le vrai programme accepte. Défis `crack_number`,
      `crack_sscanf`, `crack_atoi`, `crack_hash`, `crack_vm`, `crack_ptrace`, `crack_libc`.
      Reste : 32 bits sous Linux, bloc du fil (base de `gs` à lire par `PTRACE_GET_THREAD_AREA`) ; instructions AVX2 des
      fonctions de libc non modélisées ; `sscanf` lent (plusieurs centaines d'essais) ; C++ (`std::cin`), autres conversions Qt (`toUtf8`, `toLatin1`,
      `QString::operator==`), autres bibliothèques de fenêtres (Win32 `GetWindowText`, GTK), vérification dans la vraie
      fenêtre, et les autres attaques quand l'émulation s'arrête (comparaisons du Labo, textes cachés, recherche
      caractère par caractère).
- [ ] **5. Bouton et récit** : un bouton « Trouve le mot de passe », une explication cliquable de chaque étape, et un mode
      « indice » qui aide sans donner la réponse. D'abord les programmes en console, puis ceux à fenêtres.
      Fait : question « Quel est le mot de passe ? » en tête du Labo, récit affiché au fil de la recherche, sans bloquer
      l'interface (test `testCrackButton`). Reste : étapes cliquables (message, saut décisif), mode « indice ».
- [ ] **6. Hachages** : petit hachage maison, CRC, FNV par le solveur ou la force brute (toute entrée acceptée convient) ;
      MD5, SHA-1, SHA-256 reconnus à leurs constantes, puis dictionnaire et force brute (hashcat). Un long mot de passe
      aléatoire derrière un vrai hachage ne se retrouve pas : le dire, et montrer ce que fait le programme après.
- [ ] **7. Anti-débogage automatique** : contre-mesures de DollyDbg, puis comparer deux exécutions (avec et sans débogueur)
      pour trouver le test qui les distingue, et le neutraliser.
      Fait (solveur) : la simulation vit dans un environnement sans débogueur : `ptrace(PTRACE_TRACEME)` réussit, `getenv`
      ne trouve rien (ni `LD_PRELOAD`, ni `LINES`/`COLUMNS` de gdb), `IsDebuggerPresent` et `CheckRemoteDebuggerPresent`
      disent non, PEB factice à zéro, appels système d'identité (getpid, getppid, getuid…) rendus (défi `crack_ptrace`).
      `/proc/self/status` simulé (`TracerPid: 0`, par `open`/`openat`, `read`, `pread64`, `close`), horloges
      (`clock_gettime`, `gettimeofday`, `time`) à une nanoseconde par instruction : une boucle chronométrée paraît rapide
      et la page vvar du vDSO n'est plus lue (défi `crack_window_serial`). Reste : fichier lu par `fopen`/`fgets`
      (le modèle de `fgets` lit toujours l'entrée).
- [ ] **8. Nom et numéro de série** : générateur de clés à partir de l'équation trouvée par le solveur.
- [ ] **10. Fuzzing en complément** (idée reprise d'une discussion avec ChatGPT) : quand les équations deviennent trop
      grosses pour le solveur, essayer très vite beaucoup d'entrées dans les doubles du Labo ou l'émulateur, guidé par la
      couverture du code ; les entrées qui ouvrent un nouveau chemin repartent au solveur.
- [ ] **11. Solveur remplaçable** : Z3 derrière une interface simple, pour essayer Bitwuzla (souvent plus rapide sur ces
      équations). Triton écarté pour l'instant : sa description des instructions x86 doublerait celle de Ghidra, déjà
      partagée par le décompilateur et l'émulateur ; à reconsidérer si trop d'instructions manquent.
- [ ] **9. Relais par l'assistant** : quand une attaque bloque, l'assistant reprend avec tout ce qui a été trouvé.
- Limites annoncées : long mot de passe aléatoire derrière SHA-256 ; protections commerciales (VMProtect, Themida), dont
  les équations peuvent être trop grosses.

## Cohérence et outils manquants (revue du 16 décembre 2026)
Comparaison avec x64dbg, Cheat Engine, IDA, Ghidra, Binary Ninja, ImHex et pwndbg. Absences vérifiées dans le code.

**Lot 1 : voir plus vite, dans les vues existantes**
- [x] **Pointeurs suivis** dans les registres et la pile, sur plusieurs niveaux (`rbx → joueur → "Heros"`) ;
      `describeValue` s'arrête au premier.
- [x] **Arguments de l'appel** sur le point d'être exécuté : `strcmp("abc", "Labo!7")`.
- [x] **Aperçu au survol** d'une adresse : début de la fonction ou contenu de la mémoire, sans s'y déplacer.
- [x] **Octets changés depuis l'arrêt précédent**, colorés dans l'hexa et la pile.
- [x] **« Avancer » dans le CPU** (seul « retour » existe) et liste des endroits visités.
- [x] **Menu Mémoire** : régions, dissection de structures et scan de pointeurs sont rangés dans Triche.

Fait : `valuepreview`, `callarguments` ; test `testReadingAids`.

**Lot 2 : panneaux à ajouter**
- [x] **Expressions surveillées** (`[rbx+10]`, `g_world`), réévaluées à chaque arrêt : registres, mémoire, variables locales et
      globales avec leur type ; ajout depuis le CPU, le source et les variables locales ; enregistrées dans la session
      (`watchexpression`, `watchestool`, `evaluate()` en Lua).
- [x] **Imports et exports** du module, point d'arrêt en un clic (`importstool`, `imports()` et `exports()` en Lua) : renvois et
      numéros des DLL, imports pas encore liés, fonctions choisies au chargement (IFUNC). Tests : `imports_*`.
- [x] **Vue du code source** (`sourcetool`) : suit l'instruction courante, points d'arrêt dans la marge (dans chaque copie de la
      fonction : `.constprop`, fonctions intégrées), sources déplacées. Test : `testProgramPanels`.
- [x] **Pas à pas par ligne de source** (F10, F11, `DebugSession::stepLine`) : récursion, appels terminaux, souches PLT,
      fonctions sans source franchies. Variables locales des ELF 32 bits corrigées au passage. Tests : `linestep`, `linestep_32`.
- [x] **`joueur->vie` dans les expressions** : `.`, `->`, `[i]`, `*`, `&`, conversion `((Player*)rdi)->vie`, champs hérités et
      unions sans nom (`PathParser`). Au passage : pointeurs de 4 octets dans les ELF 32 bits, globales des programmes Clang
      (`DW_OP_addrx`). Tests : `members*`.
- [x] **DWARF des programmes MinGW** (`DebugFile`) : les sections `.debug_*` du `.exe` sont présentées à libdw dans un ELF en
      mémoire ; lignes, variables, types, déroulement 32 bits. Tests : `linestep_mingw*`, `members_mingw*`.
- [x] **Champs de bits C et C++** (DWARF et PDB) dans les variables locales, les expressions et les types de structures
      du décompilateur. Signe, lecture sur plusieurs octets et refus de la prise d’adresse couverts par `members*`.
- [x] **Fichiers de débogage séparés de MinGW**. Lecture de `.gnu_debuglink` et vérification du CRC32 à côté du
      programme ou dans `.debug/`. Tests `debuglink_mingw` et `debuglink_mingw32`, y compris un fichier périmé.
- [x] **Imports différés des DLL** dans le panneau Imports et exports et en Lua (`delayed`, `pending`).
      Tests `testDelayedImport`, `delay_import_mingw` et `delay_import_mingw32` avant et après le premier appel sous Wine.
- [ ] Suite possible : DWARF de MinGW sous Windows (libdw n'y est pas).

**Lot 3**
- [x] **Décompilateur** (F6) : moteur C++ de Ghidra 12.2 intégré (`third_party/ghidra`, `src/decompiler`), dans un
      processus à part, sous Linux et Windows ; types des informations de débogage et de la libc / de Windows ; types,
      prototypes et structures de l'utilisateur ; `decompile()` en Lua. Ghidra complet facultatif. Test : `testDecompiler`.
- [x] **Décompilateur** : valeur au survol des globales, des arguments et des locales identifiables du cadre
      courant. Les renommages conservent la valeur. Test `testDecompiler`.

**Ensuite**
- [ ] **Contrôle du tas** (`heapCheck`) dans l’interface.
- [x] **Classes Delphi** dans le panneau Classes. Recherche par objet ou VMT, unité et chaîne d’héritage.
      Test `testDelphiClasses` sur des tables synthétiques PE32 et PE32+ sous Wine.
- [x] **Étude Ghidra** sous Linux. Panneau Analyse, index filtrable, tailles et prototypes, navigation vers le CPU,
      annulation et cache partagé avec `ghidra_program`. Tests `testProgramStudy` et `ghidra_program`.
- [x] **Vue du tas** : blocs occupés et libres, tri, filtre et ouverture dans l'hexa. Tas principal glibc
      (les blocs en cache peuvent rester marqués occupés) et Toolhelp sous Windows. Tests `heap` et
      `testOtherPages`. Lecteur Windows compilé avec MinGW, essai sur un vrai Windows à faire.
- [x] **Bande de navigation** du CPU : régions du module, sélection, instruction courante, points d'arrêt et
      marque-pages. Le glissement rejoint le code ou les données en un seul geste. Test `testReadingAids`.
- [x] **Code déjà exécuté** : instructions observées aux arrêts et dans les traces, en turquoise dans le CPU,
      le graphe et la bande du module. Effacement au menu du CPU et au changement de processus. Test `testReadingAids`.
- [x] **Arbre des appels** : appelants et fonctions appelées du module, dépliage à la demande sur plusieurs
      niveaux, cycles signalés, sites d'appel et navigation vers le CPU. Test `testOtherPages`.
- [x] **Comparaison de deux états de la mémoire** sur une plage (16 Mio au plus), adresse ou sélection hexa,
      différences avant/après, double-clic dans l'hexa, B devient A. Test `testOtherPages`.
- [x] **Traceur d'appels plus visible** dans Débogage (Ctrl+Maj+T) et par clic droit dans Fonctions.
      Le choix prépare la liste sans lancer la trace. Test `testOtherPages`.
- [ ] **Greffons courants plus visibles** : protections du programme, gadgets ROP.
- [ ] **Retour en arrière dans l'exécution** : gros chantier, en dernier.

## Emprunts à Ghidra (inventaire du 16 décembre 2026)
Ghidra 12.2 est sous licence Apache-2.0 : son code et ses données peuvent être repris, avec mention dans `THIRD-PARTY.md`.
Ordre conseillé ; les deux premiers sont faits.

- [x] **1. Function ID** : les fonctions de Visual C++ liées dans un `.exe` sans symboles reprennent leur nom
      (Visual Studio 1998 à 2019, depuis 2005 en 64 bits), `main` / `WinMain` compris.
  - Bases compactées par `scripts/functionid/BuildFunctionId.java` (11 Mo, `resources/functionid`) ; empreintes d'après les
    tables SLEIGH (`src/decompiler/sleightable`, `fingerprint`), choix des noms (`functionid`), application au module
    (`functionfinder`).
  - Liste des fonctions : bouton qui cache la bibliothèque ; en Lua, champ `library` de `functions()`.
  - Tests : `library_functions_*` (lanceurs MSVC de pip et setuptools, si Wine et les fichiers sont là).
- [x] **2. Débuts de fonctions et fonctions sans retour** : motifs de Ghidra (`src/engine/functionstarts`), listes réunies
      aux nôtres (`src/engine/noreturn`). Test : `core_test`.
- [x] **Rust sans symboles** (pas un emprunt, même besoin) : fonctions nommées d'après le fichier et la ligne que gardent
      les messages d'erreur (`app.rs:212`), bibliothèques mises à part, `rust_main` (`src/engine/rustsources`).
      Test : `rust_functions`.
- [x] **Décompilateur pour l'assistant** : outil `decompile`, avec l'adresse de chaque ligne.
- [x] **Noms appris** (Analyse › Noms appris…) : retenir les fonctions d'un programme qui a ses symboles, pour les
      reconnaître ailleurs (`src/decompiler/learnedfunctions`, `learnFunctions()` en Lua). Test : `learned_functions`.
- [ ] **3. BSim** (effort moyen) : reconnaître les fonctions qui se ressemblent, pour reporter noms, types et notes sur la
      nouvelle version d'un programme. Le calcul des signatures (`signature.cc`) est déjà dans notre copie.
- [x] **4. Émulateur** : `lab.emulate()`, et **Analyse › Textes cachés**, qui rejoue les appels du programme pour lister les
      textes qu'il ne contient que chiffrés (`src/decompiler/emulator`, `emulation`). Outils `emulate` et `hidden_strings` de
      l'assistant. Tests : `hidden_texts*`.
- [x] **Textes cachés : décodage recopié dans la fonction** (inliné) : corps des fonctions qui transforment des octets
      simulé chemin par chemin, boucles exécutées pour de vrai (`walk` dans `src/decompiler/emulator.cpp`). Formes AVX sur
      16 octets comprises. Tests : `hidden_inline*`.
- [ ] Émulateur, suite possible : registres AVX de 32 octets, page dans l'interface.
- [x] **5. Classes C++** : classes, héritage, méthodes virtuelles et taille des objets d'après le RTTI, formats Itanium et Visual
      C++ (`src/engine/cppclasses`, réécrit) ; panneau Classes, `this` typé dans le décompilateur, objets en mémoire, outil
      `cpp_classes` de l'assistant. Tests : `classes_*`.
- [x] **Constructeurs C++** repérés par leur nom qualifié dans les symboles. Surcharges distinctes dans Classes,
      Lua et l’assistant. Tests `class_details` et `class_details_32`.
- [x] **Arguments C++** du décompilateur. Types qualifiés des pointeurs et références dans les signatures
      des méthodes virtuelles et des constructeurs. Tests `class_details` et `class_details_32`.
- [x] **Champs C++ déduits** des accès directs à `this` dans le premier bloc des méthodes virtuelles et des
      constructeurs identifiés. Décalages, largeurs et méthodes distinctes, sans les chevauchements ambigus.
      Tests `class_details*` et `testClassDetails`.
- [ ] **6. Autres processeurs** (effort élevé) : ARM, MIPS… en lecture seule, sans débogage.

Défauts vus au passage :
- [x] Analyse de `/usr/bin/gdb` : 27 s pour 30 000 fonctions, ramenées à 2,5 s.
- [x] **Comparaisons signées** dans le décompilateur. La combinaison du débordement et du bit de signe de la même
      soustraction se lit directement `a < b`, ou `a <= b` avec le test d’égalité. Tests `signed_compare_*`.
- [x] **Décompilateur dans les tutoriels** 01, 04 et 08, en français et en anglais. Captures des deux exemples
      de F6 reproductibles avec `scripts/tutorial-captures.sh docs/tutoriels/captures/04-decompilateur.lua`.
- [ ] Essai du décompilateur sur un vrai Windows.

## Labo : expérimenter sur le programme

Nouvelle page (Maj+6). À l'arrêt, le processus est cloné ; chaque clone reçoit une modification, tourne isolé et son
résultat est comparé. Le programme d'origine n'est jamais touché. Linux, programmes 64 et 32 bits, .exe sous Wine compris.

- [x] **Moteur de clones** (`src/engine/lab`) : clone modèle, appels système extérieurs bloqués, mémoire partagée
      protégée, durée limitée, trace facultative ; tests.
- [x] **Page Labo** : outil central, disposition, « Envoyer au Labo » depuis le désassembleur et la liste des fonctions.
- [x] **Résultats du Labo**. Le changement de programme efface le tableau, la réponse et l'adresse des octets étudiés,
      même si un essai se termine après la fermeture. En cas de saisie incorrecte, « Copier en Lua » indique que le
      presse-papiers est inchangé. La copie de l'appel corrigé efface l'erreur. Cas couverts par `testLab`.
- [x] **Que donne cet appel ?** Appel isolé avec 0 à 12 arguments (entiers, adresses, textes UTF-8, octets et un
      tampon de sortie), retour en décimal et en hexa, texte à l'adresse renvoyée et mémoire avant/après.
      « Copier en Lua » produit un appel `lab.call` rejouable. Test `testLab` en 64 et 32 bits.
- [x] **Prototypes des appels**. Reprise des signatures du décompilateur et suggestions modifiables dans le Labo.
- [x] **Comparer A et B**. Deux doubles du même arrêt, premier écart et premier saut différent, tampons, registres,
      mémoire et chemins colorés dans le graphe. Tests dans `lab_test` et `testLab`.
- [x] **Quelle fonction transforme ceci en cela ?** : un ou plusieurs exemples entrée → sortie, toutes les fonctions
      d'un module essayées, résultats qui ne dépendent pas de l'entrée écartés.
- [x] **Où agit chaque octet ?** : première instruction touchée, premier saut qui bascule, effet sur le résultat.
- [x] **Que calcule cette fonction déguisée ?** : expression retrouvée par essais, vérifiée sur d'autres valeurs.
- [x] **Quelle entrée va le plus loin ?** : escalade octet par octet des contrôles qui s'arrêtent à la première erreur.
- [x] **Lua et assistant** : table `lab` (call, whatIf, formula, influence, climb, find) et outils `lab_*` de l'assistant,
      sans accord à donner (le programme n'avance pas) ; `lab_what_if` reprend la fonction en cours avec un registre ou
      une variable changés. Tests : `lab_lua`, `assistant_lab_session`.
- [x] **Influence dans le CPU** : instructions touchées marquées dans la marge du désassembleur, avec les octets.
- [x] **Programmes 32 bits** et **.exe sous Wine** (64 et 32 bits) : arguments sur la pile, registres `eax…esp`, appels
      système i386 filtrés selon leur propre numérotation (y compris `int 0x80` depuis du code 64 bits). Le détournement
      des appels système par Wine 11 est suspendu pendant ceux de DollyDbg. Tests : `lab_lua32`, `lab_wine64`, `lab_wine32`.
- [x] **Arguments en registres des programmes 32 bits** (`thiscall`, `fastcall`, `regparm`) : reconnus d'après les
      registres que la fonction lit sans les avoir écrits ; case de la page, ou `stack = true` en Lua et pour l'assistant, pour s'en passer.
- [x] **« Et si… ? » sur la page** : registre, entier, texte ou octets changés depuis l'arrêt ; saut qui bascule, mémoire
      modifiée et textes apparus, comparés à la suite normale (`labWhatIf`, `labDifferences`, `labTexts`). « S'arrêter à »,
      aussi pour « Où agit chaque octet ? ». Envoi par clic droit depuis les registres, les variables, l'hexa et le CPU.
      Lua : `texts = true` ; l'assistant reçoit les textes que le changement fait apparaître.
- [x] **« À quoi l'entrée est-elle comparée ? »** : tests d'égalité qui dépendent de l'entrée (octet, blocs de 8 ou 16,
      `memcmp`, `strcmp`, longueur), valeur attendue remise dans l'entrée pour atteindre la comparaison suivante ; XOR octet
      par octet résolu (`src/engine/labcompare.cpp`). Relais de « Quelle entrée va le plus loin ? ». Lua `lab.compare`,
      outil `lab_compare`.
- [x] **Textes Qt et `std::string`** : `QtPrivate::equalStrings` et autres reconnues par leur signature, objet retrouvé ou
      construit (pointeur et taille modifiés ensemble), fonctions appelées du même module suivies en second passage. Tests :
      `lab_text0`, `lab_text2`.
- [ ] Comparaisons, suite possible : registres ymm en entier, `QString` de Qt 5, `std::string` de Visual C++, textes Rust.
- [ ] **Windows** : pas d'équivalent simple du clonage ; essayer la restauration de la mémoire après chaque essai.

## Défauts connus
- [x] **`dbg.kill()` et changement de programme**. Lua et l’interface signalent la demande de fin au même endroit.
      Le contrôle d’identité ignore le PID concerné jusqu’à sa fermeture. La session suivante reprend les contrôles.
- [x] **Fermeture par `quit()`**. Une seule sortie différée liée à la durée de vie de l’espace de travail.
      Le premier code est conservé et les rappels de débogage et de minuteur cessent. `lua_lifecycle` vérifie 32
      exécutions indépendantes, immédiates ou différées. Les deux incidents historiques n’ont pas été reproduits.
- [x] **Étiquette dans une fonction sans symbole** (`sub_…`) : s'arrête à la fin de la fonction trouvée par l'analyse
      (`SymbolTable::setFunctionRanges`) ; un symbole sans taille au milieu de `.text` ne nomme plus le remplissage
      qui le suit. Avant la fin de l'analyse : symbole suivant, 64 Kio au plus. Test : `core_test`.

## Fait récemment
- [x] **Calculatrice de programmeur** : bases 2, 8, 10 et 16, largeur de 8 à 64 bits, opérations logiques,
      rotations, bits cliquables et historique. Tests `calculator` et `testCalculator`.
- [x] **Console Lua** : conserver le script et la sélection après exécution, ouvrir et enregistrer un fichier,
      protéger les modifications à la fermeture. Tests `testLuaConsole` et `testLuaFiles`.
- [x] **Symboles COFF des .exe et .dll MinGW** : fonctions et variables, y compris internes (`static`), sans export ni
      PDB ; ignorés si le fichier a changé depuis le lancement. Tests : `lab_wine64`, `lab_wine32`.
- [x] **Tables de sauts dans le code** (Visual C++) : sautées par le balayage de l'analyse ; décodées comme des
      instructions, elles pouvaient masquer le début de la fonction suivante selon l'adresse de chargement
      (`msvc_switch32` échouait environ une fois sur deux).
- [x] **`ui_plugins` sans stub Windows** : ne reste plus bloqué sur le message « Stub introuvable ».
- [x] **Sortie du programme** (Linux) : sorties standard et d'erreur du programme lancé sur un pseudo-terminal, dans
      le panneau « Sortie du programme » (séquences de terminal et messages de Wine retirés) ; `dbg.output()` en Lua.
- [x] **Défauts relevés par les tutoriels** (31) : modules de données (`ld.so.cache`), code de sortie, raison d'un
      lancement refusé, `offscreen` non transmis, code UPX en memfd (points d'arrêt, patchs, F8, Ctrl+F9) ; taille
      des fonctions et de `_fini`, tableaux bornés, chaînes stables et sans doublon, noms `@plt` et symboles de
      données partout, étiquettes bornées, symboles Wine (`module!symbole`, priorité aux DLL) ; étiquette (N) sans
      saut du CPU, X dans Chaînes et Fonctions, Ctrl+S de l'éditeur hexa, `hexTemplate` sur la mémoire, scripts de
      saut en `module+décalage`, PNG des trainers, chemins `~` dans les générateurs, colonne Fonction, libellés ;
      `--clean-settings`, `--ai-url`, `--ai-model`, dossier autorun, API Lua (patchs, `dbg.restart`/`terminate`, noms
      complets, triche et recherche de valeurs, Résultats et filtres), assistant du panneau piloté depuis Lua, langue
      de la relecture, `ai.ask` qui attendait sans fin un accord.
- [x] **Exécution conditionnelle** : jusqu'au ret (Ctrl+F9), au prochain saut (Ctrl+F8), au code du programme
      (Alt+F9), jusqu'à une condition (Maj+F4) ; Lua `dbg.runToRet/runToBranch/runToUser/runUntil`, action `step`
      de l'assistant.
- [x] **Session enregistrée au fil des modifications** (patchs, points d'arrêt, notes ; octets patchés gardés si le
      programme meurt). **Relancer** (Ctrl+F2), **Terminer** (Alt+F2) ; Fermer tue un programme lancé par DollyDbg.
- [x] **Listes Fonctions et Chaînes sans gel** (modèle de données, tri sur les valeurs) ; indicateur d'analyse dans
      la barre d'état. Corbeille dans Notes.
- [x] **Modules sous Wine** : un fichier projeté deux fois (`.nls`) n'englobe plus l'exe. Mode furtif sous Wine
      (attente de 100 µs quand les appels système sont suivis).
- [x] **Assistant en ligne** : OpenRouter, OpenAI, Anthropic, DeepSeek avec clé d'API ; coût affiché, cache des
      modèles Claude, liste des modèles par fournisseur avec filtre ; réflexion en puces dépliables ; bouton Copier ;
      journal d'observation ; 48 appels d'outils en ligne (réglable) ; outils `run_script`, `jump_table`,
      `memory_uses`, action `apply_patch`.
- [x] **Table Lua `ui`** : `ui.page`, `ui.show`, `ui.code`, `ui.data`, `ui.graph`, `ui.resize`, `ui.screenshot`.
- [x] **Installateur Windows** : entrée du menu Démarrer et raccourci sur le bureau au choix, choix gardés par les
      mises à jour. À propos : description de DollyDbg.
- [x] **Programmes d'exemple** : jeu Chenille Néon (Rust) et `crackme` dans `examples/`, joints aux releases avec
      `crackme.upx` et `testgame`.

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
- [x] Pas-à-pas de la table de Chenille Néon avec captures (`docs/infos.html`, devenu le tutoriel 02).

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
- [x] **Points d'arrêt avancés** : compteur, conditions d'expression, journal personnalisé ; conditions Lua :
      `dbg.breakpoint(a, matériel, function(regs) … end)`, fausse → le programme repart sans arrêt visible (erreur
      dans la fonction : arrêt). testgame, `(rdi & 3) == 2` sur tally : arrêts à rdi 2, 6, 2. Dans le dialogue
      Condition… : `lua: regs.rdi % 4 == 3` (ou des instructions avec `return`) ; Lua : `dbg.condition(a, texte)`.
- [x] **Désassembleur** : recherche d'instructions et références croisées, avec navigation précédent / suivant
      dans les résultats et ouverture directe de l'instruction.

### Trace et données

- [x] **Traceur d'appels** : exporter le journal en CSV / JSON.
- [x] **Traceur d'appels** : exporter le profil agrégé en CSV / JSON.
- [x] **Comparaison hexadécimale** : visualisation différentielle par blocs et navigation entre différences.
- [x] **Patcher autonome** : bouton « Générer un patcher… » de la comparaison hexadécimale, même stub que les trainers.
- [x] **Favoris de fichiers hexadécimaux** : fichiers récents, signets persistants et recherche conservée.
- [x] **Gros fichiers** : modification, annulation et enregistrement au-delà de 256 Mio sans charger le fichier
      (arbre de morceaux, `src/hex/piecetree`) ; enregistrement sur place si la taille n'a pas changé ; recherche
      et comparaison en arrière-plan ; exportation sans limite de taille. Restent limités : copie et opérations sur
      la sélection (256 Mio), remplissage (64 Mio), « Tout remplacer » (100 000 occurrences).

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
- [x] **Noms accessibles automatiques** : à l'affichage d'une fenêtre ou d'un panneau, un contrôle sans nom ni
      libellé associé prend celui de son entourage (libellé voisin, texte indicatif, infobulle courte, groupe,
      titre du panneau ou du dialogue). `--self-test` ouvre les 14 dialogues des entrées « … » des menus et
      échoue si un contrôle visible reste sans nom, fenêtre principale comprise. `DOLLYDBG_A11Y_DUMP=1` écrit
      les noms déduits.
- [x] **Audit avec un processus** : `--self-test` relance l'audit avec testgame arrêté au point d'entrée (variable
      `TESTGAME`, fournie par ctest) : 20 dialogues inspectés, testgame tué à la fin.
- [x] **Boutons d'ADS en français** : traducteur des 21 libellés des panneaux ancrables (Fermer le groupe,
      Liste des onglets, Épingler sur…), contextes `ads::` et `QObject`, installé avec l'interface française.
- [x] **Correctif d'ADS, panneau épinglé sur un bord** : `AutoHideSideBar.cpp` appelait un contrôleur de focus
      absent (option `FocusHighlighting` désactivée) ; trouvé avec ASan dans le projet Imagine, corrigé par un
      second correctif dans `cmake/patch-qtads.cmake`. Prend effet à la prochaine compilation.
- [x] **Correctif d'ADS, destruction du gestionnaire** : `~CDockContainerWidget()` appelait
      `removeDockContainer()` sur le `CDockManager` déjà à moitié détruit (comportement indéfini signalé par UBSan).
      Le conteneur note à sa construction s'il est le gestionnaire et saute cet appel ; troisième correctif dans
      `cmake/patch-qtads.cmake`. Prend effet à la prochaine compilation.
- [x] **Parcours avec Orca** sous Linux. Vérification des annonces de focus, des onglets, des adresses et instructions
      du CPU dans le journal d’Orca sous Xvfb. Alt+Page précédente/suivante parcourt les onglets ouverts du panneau.
      Bande du module accessible par Tab, flèches, pages, Début/Fin, Entrée/Espace et Échap. Tests `ui_plugins`.
- [x] **Greffons** : activation / désactivation individuelle mémorisée pour le prochain lancement ; le
      déchargement à chaud reste volontairement exclu (les panneaux utilisent le code du greffon).

### Qualité et extension

- [x] **Tests d'interface et de greffons** : smoke test Qt hors écran (`ui_plugins`) construisant la fenêtre et
      chargeant les greffons ; les scénarios interactifs détaillés restent à étendre.

## Rétro-ingénierie : manques relevés sur la suite dollytests

Relevé fait en comparant chaque niveau de `dollydbg_tests_suite` (dollytest01 à 07) avec ce que DollyDbg sait
faire, par lecture du code. Les niveaux 1, 2, 3 et 7 se résolvent déjà ; les niveaux 4, 5 et 6 demandent ce qui
suit. Classé par ordre d'utilité.

### 1. Mode furtif contre l'anti-debug (dollytest04, dollytest05)

- [x] **Suivi des appels système** dans le moteur (`PTRACE_SYSCALL`, entrée / sortie par
      `PTRACE_GET_SYSCALL_INFO`), y compris en pas à pas et en trace sur une instruction `syscall`.
- [x] **`ptrace(PTRACE_TRACEME)`** : réussit la première fois, échoue ensuite, comme sans débogueur.
- [x] **`TracerPid`** : réécrit dans ce que `read` rend de `/proc/<pid>/status` (0, ou le PID du parent après
      un `PTRACE_TRACEME` du programme, comme sans débogueur).
- [x] **Option « Cacher le débogueur »** (menu Débogueur, `dbg.stealth()` en Lua, réglage enregistré), avec les
      corrections signalées au Journal. Tests : `examples/stealthprobe.cpp` dans `core_test` ; le contrôle de
      dollytest04 (`ad::token()` + `cm4::check`) accepte `07A5-D4A2` sous le débogueur.
- [x] **Arrêt sur appel système** (équivalent de `catch syscall`, menu Débogueur › Appels système…) : pour des
      appels choisis ou pour tous, arrêt à l'entrée puis à la sortie (`StopReason::Syscall`), ou ligne au
      journal `openat(AT_FDCWD, "/proc/self/status", O_RDONLY, 0) = 3`. Noms des 385 appels x86-64, arguments
      décodés pour les plus courants (`syscalls.cpp`). Lua : `dbg.catchSyscall`, `dbg.uncatchSyscall`,
      `dbg.syscallCatches`, `dbg.onSyscall(function(appel, regs) … end)`. Test : `core_test` sur stealthprobe.
- [x] **Drapeaux des appels système** décodés au journal : `O_RDONLY|O_CLOEXEC`, `PROT_READ|PROT_EXEC`,
      `MAP_PRIVATE|MAP_ANONYMOUS`, `PTRACE_TRACEME` (open, openat, mmap, mprotect, pkey_mprotect, ptrace).
- [x] **Appels système surveillés enregistrés** dans les préférences, rappelés au journal à chaque lancement
      ou attachement (`Appels système surveillés : openat (journal), ptrace (arrêt).`).
- [x] **Programmes Linux 32 bits** : arrêt au point d'entrée (vecteur auxiliaire lu en mots de 32 bits ; le
      programme filait jusqu'au bout) ; appels système surveillés et journalisés (table i386 tirée de
      `asm/unistd_32.h`, équivalent x86-64 d'après le nom pour la surveillance et les arguments ; `mmap2` décodé
      comme `mmap`, les autres appels propres à i386 en arguments bruts ; résultat sur 32 bits).
- [x] **Mode furtif pour les programmes 32 bits** : `ptrace(PTRACE_TRACEME)`, TracerPid, nom du parent,
      corrigés sur une vue x86-64 des registres (numéro traduit, arguments ebx… ebp), résultat réécrit dans eax.
      Sonde 32 bits : TRACEME 0 au lieu de -1, TracerPid 0.
- [x] **Temps caché pour les programmes 32 bits** : vecteur auxiliaire 32 bits (AT_SYSINFO_EHDR et AT_SYSINFO
      ignorés : la libc passe par int 0x80), `clock_gettime`, `clock_gettime64`, `gettimeofday`, `time` corrigés,
      rdtsc émulée. Sonde 32 bits arrêtée 2 s : 0 ms vu par le programme.
- [x] **Filtre du noyau (seccomp) pour les appels non surveillés : écarté.** Mesuré : 7,1 µs par appel suivi, 0,26 µs
      avec le filtre. Mais sans débogueur, un appel filtré échoue en `ENOSYS` : enfants non suivis (`system`, `popen`)
      et programme détaché cassés, et le filtre ne s'enlève pas ; il se voit aussi dans `/proc/self/status`.
- [x] **Appels système, suite** : ~~échéances absolues des programmes 32 bits~~ (`clock_nanosleep`, `futex`, `timerfd_settime`,
      `timer_settime`, `mq_timed*`, formes anciennes et time64 : attente de 1 s après un arrêt de 2 s, 0,00 s →
      1,00 s).
- [x] **Temps caché** (Débogueur › Cacher le temps passé à l'arrêt, `dbg.hideTime()`, `setHideTime`) : pour un
      programme lancé, le temps passé à l'arrêt, en pas à pas, en trace et dans les arrêts internes du débogueur
      est retranché de ses horloges. vDSO retiré au lancement (`AT_SYSINFO_EHDR`) : `clock_gettime`,
      `gettimeofday` et `time` passent par le noyau et sont corrigés ; `rdtsc` / `rdtscp` rendues fautives
      (`PR_SET_TSC`) et émulées, threads compris ; échéances absolues (`clock_nanosleep`, `futex`,
      `timerfd_settime`, `timer_settime`) décalées dans l'autre sens. Test (`examples/timeprobe.cpp`) : boucle
      tracée 1,5 s réelle → moins d'une milliseconde pour le programme, attentes de 50 ms intactes.
      La boucle de `ad::timingAnomaly()` est la même ; dollytest04 lui-même (fenêtre Qt) reste à essayer.
- [x] **Trace** : cadence d'attente courte pendant une trace (elle avançait à 1 ms par instruction hors mode
      furtif ; environ 50 µs maintenant).
- [ ] **Temps caché, suite** : ~~processus auquel on s'attache~~ (64 bits : fonctions d'horloge du vDSO remplacées
      par de vrais appels système, remises au détachement ; arrêt de 2 s invisible ; 32 bits aussi, fonctions `__vdso_*` remplacées par
      `int 0x80`), ~~activation pendant une session~~, Wine ;
      une paire de `rdtsc` consécutifs coûte encore ~20 000 tops (essai de compensation abandonné : coût d'une faute
      mesuré de 15 000 à 33 000 tops, plus que le travail entre deux lectures, et déjà en partie caché comme arrêt
      interne ; il faudrait savoir à quel moment la faute a lieu) ; l'horloge fait un bond au détachement ;
      (`futex_waitv` : échéance absolue corrigée, attente de 1 s vue 0,00 s → 1,00 s.) (`/proc/uptime` lu par
      read / pread64 : corrigé, 2,01 s → 0,00 s ; dates des fichiers en 64 bits, `stat` / `fstat` / `lstat` /
      `newfstatat` / `statx`, et en 32 bits `stat64` / `lstat64` / `fstat64` / `fstatat64` / `statx` : écart de deux
      fichiers écrits de part et d'autre d'un arrêt de 2 s, 2,01 s → moins d'une milliseconde.)
- [x] **Nom du parent** : en mode furtif, ce que le programme lit de `/proc/<débogueur>/comm`, `cmdline`,
      `status` (ligne Name) et `exe` (readlink) devient l'interpréteur de commandes de l'utilisateur (`$SHELL`),
      comme s'il était lancé depuis un terminal. Test : stealthprobe (`parent=zsh` au lieu de `core_test`).
- [x] **TracerPid lu par `readv`** (`preadv`, `preadv2`) : tampons rassemblés, corrigés et répartis de nouveau,
      64 et 32 bits. (Les fichiers de `/proc` ne se projettent pas par `mmap` : pas d'indice de ce côté.)
- [x] **Mode furtif sous Windows** (64 et 32 bits, programme lancé ou attaché) : `BeingDebugged` et `NtGlobalFlag`
      remis à 0, tas ordinaire au lancement, `NtQueryInformationProcess` (port, objet, drapeaux) et
      `NtSetInformationThread(ThreadHideFromDebugger)` détournées dans le ntdll du programme, exception de
      `CloseHandle` absorbée. Essayé sous Wine (`win_stealth_test`, sonde `stealthprobe_win`) ; `BeingDebugged` y reste
      à 1, Wine en a besoin pour transmettre les points d'arrêt. Passe aussi sur un vrai Windows (CI, 10.0.26100, 64 bits)
      depuis deux corrections : `VirtualProtectEx` y est refusé sur la page du PEB (écriture directe), et `NtClose`
      est détournée, ntdll ne montrant plus l'exception au débogueur quand `BeingDebugged` vaut 0.
- [ ] **Mode furtif Windows, suite** : 32 bits sur un vrai Windows (essayé sous Wine seulement) ; exceptions lancées par le
      programme (`throw`), peut-être plus visibles qu'à la seconde chance, à vérifier ; temps caché ; contrôles par `NtQueryInformationThread`, `NtQueryObject` et `int 2D`.
      (`int3` et sommes de contrôle du code : lecture sous un point d'arrêt signalée, « Qu'est-ce qui lit ce code ? ».)

### 2. Décompression manuelle (dollytest05)

- [x] **Image ELF en mémoire** : un programme décompressé (UPX : en-tête ELF d'origine dans une zone anonyme,
      code dans `memfd:upx`) devient le module `nom.mem`, module principal du processus ; il est analysé dès
      qu'il apparaît (`Process::mainModule`, `addMemoryImages`). Vérifié sur dollytest05 : 40 fonctions.
- [x] **Exécuter jusqu'au programme décompressé** (menu Débogueur, `dbg.runToUnpacked()`) : appels système
      suivis jusqu'à l'apparition de l'image, point d'arrêt matériel interne à son point d'entrée. UPX 5 (memfd)
      et UPX 4 (mémoire anonyme, chargeur intermédiaire laissé passer) ; la CI teste UPX 4.2.2.
- [x] **Enregistrer le module en ELF** (menu Analyse, `dumpModule(a, chemin)`) : segments replacés à leur
      décalage de fichier, `.dynamic` et cases de la GOT remises dans leur état d'origine, table des sections
      retirée. Sur dollytest05, code et données en lecture seule identiques à `upx -d`, et le fichier se relance.
      Test : `testgame.upx` dans `core_test` (si upx est installé).
- [x] **Greffon UPX Unpack** : signature `UPX!` modifiée reconnue dans l'en-tête de fin d'un ELF, réparée sur
      une copie, puis `upx -d`. Méthode vérifiée à la main sur dollytest05 (`CMK!`) ; le greffon lui-même reste
      à essayer dans l'interface.
- [x] **Symboles lus en mémoire** (`loadElfMemory`, par `PT_DYNAMIC`) pour un module sans fichier ou sans
      table des sections (sstrip) : imports (cases de la GOT) et fonctions exportées.
- [x] **Analyse** : souches PLT nommées `fonction@plt` dans la liste des fonctions ; fonctions atteintes par
      pointeur (cibles de `lea`, pointeurs rangés dans les données) ; `main` reconnue par l'appel à
      `__libc_start_main`. dollytest05 : 45 fonctions dont 37 nommées (`ptrace@plt`, `read@plt`, `main`…).
- [x] **Point d'entrée** nommé (`_start`, d'après `e_entry` lu dans l'en-tête ELF en mémoire) dans la liste des
      fonctions, quand aucun symbole ne le nomme. Test : image décompressée de `testgame.upx`.
- [x] **Code décompressé sans en-tête ELF** : pendant « Exécuter jusqu'au programme décompressé », une zone
      anonyme rendue exécutable (mprotect, ou mmap anonyme exécutable) est gardée non exécutable ; sa première
      exécution arrête le programme, les droits rendus. Sonde : arrêt sur `mov eax, 0x2a` écrit en mémoire, le
      programme finit ensuite normalement (42).
- [x] **Programmes 32 bits** : UPX 32 bits (statique) décompressé jusqu'à `_start` ; zone anonyme exécutable
      créée par `mmap2` gardée comme en 64 bits (sonde 32 bits : arrêt sur `mov eax, 0x2a` ; avant, le programme
      allait jusqu'au bout).
- [x] **Assistant et programmes compressés** : UPX signalé au modèle (signature modifiée comprise), outil confirmé
      `run_to_unpacked` qui attend l'analyse de l'image. Tests : `assistant_packed`, défi `c13_packed`.
- [x] **Assistant, données par enregistrements** : `decode_table` applique une formule à chaque enregistrement d'une
      table (petit bytecode, structures) ; `read_memory` signale la taille d'enregistrement visible. Contexte réel
      annoncé par llama.cpp utilisé à la place du réglage.
- [x] **Signature UPX modifiée dans un PE** : en-tête UPX reconnu à sa somme de contrôle, même signature effacée ;
      signature et noms de sections réparés sur une copie, puis `upx -d` (`repairUpxHeader`, partagé avec la détection
      de l'assistant). EXE et DLL, 32 et 64 bits ; aucune DLL de Wine prise pour un fichier UPX. Test : `testUpxRepair`.

### 3. Trace d'exécution (dollytest05, dollytest06)

- [x] **Accès mémoire dans la trace** : opérande mémoire de chaque instruction (adresse, valeur avant, valeur
      après pour une écriture) et sommet de pile pour push / pop / call / ret ; octets de l'instruction
      enregistrés à son exécution (code qui se modifie).
- [x] **Fenêtre de trace** : colonne Mémoire, valeurs des registres modifiés, filtre par texte, export CSV des
      lignes visibles, onglet « Adresses les plus exécutées » (le répartiteur d'une machine virtuelle ou d'un
      flot de contrôle aplati ressort en tête).
- [x] **Lua** : `dbg.trace(n[, sansEntrer])`, `dbg.traceLog([premier[, nombre]])`. Essayé sur la machine
      virtuelle de dollytest05 (`beast::run` en ligne de commande) : répartiteur en tête des adresses, et
      `cmp eax, ecx` qui montre la valeur calculée face à la valeur attendue.
- [x] **Opérandes `fs:` / `gs:`** : adresse calculée avec la base du segment (registres `fs_base` / `gs_base`),
      dans la trace et les commentaires du CPU (`mov rax, fs:[0x28]` : valeur du canari de pile).
- [x] **Second accès mémoire** dans la trace : source de `movs` / `cmps`, pile de `push [mem]`, `pop [mem]` et
      `call [mem]` ; colonne Mémoire, filtres `mem`, suivi de données, `traceLog` (`mem2`) et outils de l'assistant.
- [x] **Accès SSE / AVX dans la trace** : taille réelle gardée (16, 32, 64 octets) pour le suivi de données,
      le filtre `mem:ADRESSE` et `traceLog` (`size`) ; valeur relevée sur ses 8 premiers octets, marquée « …(16) ».
- [x] **Valeur complète des accès SSE / AVX** : 16, 32 ou 64 octets relevés avant et après l'écriture, rangés à
      part (`TraceEntry::wide`, partagé) ; colonne Mémoire et `trace_read` en ordre mémoire par groupes de 4,
      `traceLog` : `mem.bytes`, `mem.bytesAfter`.
- [x] **`fs:` / `gs:` sous Windows** : base du TEB (64 bits : annoncé à la création du thread ; 32 bits : second TEB,
      à `WowTebOffset`), dans la trace et les commentaires du CPU. Vérifié par `win_stealth` (Wine, 64 et 32 bits).
- [x] **Fin d'un programme Windows par un thread caché** (`ThreadHideFromDebugger`) : Windows n'envoie alors pas
      d'événement de fin et DollyDbg restait attaché à un processus mort ; la fin est maintenant constatée. Vu sur un
      vrai Windows (CI), Wine n'ayant pas ce comportement.
- [x] **Trace limitée à un module** (troisième mode de « Tracer… », `dbg.trace(n, sansEntrer, true)`) : un appel
      ou un saut hors du module est franchi d'un coup jusqu'à son retour (liaison paresseuse comprise) ; la
      trace s'arrête quand l'exécution quitte le module par un `ret`. Sur la VM de dollytest05 : 687
      instructions de `main` à son `ret`, avec les 15 comparaisons calculé / attendu.
- [x] **Filtres structurés** dans la fenêtre de trace, cumulables avec le texte : `reg:rax` (le registre
      change), `mem`, `mem:r`, `mem:w`, `mem:ADRESSE`, `addr:A-B`, `type:call|jmp|jcc|ret|<mnémonique>`.
- [x] **Suivi de données dans la trace** (`traceSlice`, `dbg.traceSlice(i[, {backward, address, size, addresses}])`,
      clic droit dans la fenêtre de trace) : vers l'avant, les instructions qui dépendent de ce qu'une instruction
      écrit (ou d'octets de mémoire) ; vers l'arrière, celles dont dépend ce qu'elle lit. Registres lus / écrits par
      Capstone, drapeaux compris. Sur dollytest06 (Tigress) : 29 039 instructions → 246, où l'on lit directement
      `xor` clé, `rol`, `add` table, `cmp`, `sete`, `and` sur le drapeau de validité.
- [x] **Dépendances de contrôle** dans le suivi vers l'avant (clic droit « …sauts conditionnels compris »,
      `dbg.traceSlice(i, {control = true})`) : corps d'un `if` dont la condition dépend de la valeur, jusqu'à la
      jonction ; `else` quand le `jmp` qui le saute figure dans la trace ; fonctions appelées comprises. Sur
      `if (argc != 5) { y = 7; z++; }` : `y`, `z` et leurs lectures pour `printf` entrent dans le suivi.
- [x] **Boucles** : un saut conditionnel vers l'arrière pris, qui dépend de la valeur suivie, rend dépendant le
      tour suivant (de sa cible jusqu'après le saut) ; la suite après la sortie de boucle ne l'est pas.
- [x] **Dépendances de contrôle en arrière** : « Remonter à l'origine, sauts conditionnels compris » (Lua
      `control` avec `backward`, `trace_slice` de l'assistant) : sauts qui ont décidé de l'exécution d'une entrée
      retenue (if, tour de boucle), puis l'origine de leur condition. 200 000 instructions : 0,11 s. Dans une
      boucle principale, presque tout en dépend : à utiliser sur une trace courte.
- [x] **`else` sans son « then » dans la trace** : le `jmp` qui saute le `else` est lu dans le code du processus,
      juste avant la cible du saut conditionnel (jmp court ou proche). `if (argc == 5) {…} else { y = 3; z += 2; }`
      lancé sans arguments : le corps du `else` et ses lectures pour `printf` entrent dans le suivi (avant : rien
      après le saut).
- [x] **Grandes traces** : modèle paresseux (le texte d'une ligne n'est calculé qu'à son affichage) ; un
      million d'instructions s'ouvrent en 16 ms ; « Tracer… » accepte jusqu'à 2 000 000 d'instructions (100 000
      avant). Test hors écran dans `--self-test`. Correction au passage : registres modifiés affichés
      `rax=2A` (et non `rAX=2A`).
- [x] **Journal des points d'arrêt avec expressions** : `{rax}`, `{[rbp-8]}`, `{[rsi]:1}`, `{ecx:d}`,
      `{[rdi]:s}` ; `{address}` et `{rip}` en hexadécimal. Vue CPU › Point d'arrêt journal… ; sur le `jmp` d'un
      switch, « Journaliser le cas pris à chaque passage… » propose `cas {rdi:d}` (registre d'indice relevé par
      l'analyse). Lua : `dbg.logpoint(a, texte)`. Sur tally() de testgame : cas 0, 1, 2, 3…
- [x] **Journal regroupé** (clic droit dans le Journal) : lignes identiques, l'heure retirée, comptées avec leur
      première apparition, de la sélection ou de tout le journal ; « Effacer le journal ». Avec un point d'arrêt
      journal sur un répartiteur : fréquence de chaque opcode.
- [x] **Cas journalisé relié à son bloc** : sur un `jmp reg` de switch, la suggestion devient
      `cas {rdi:d} → {rax}` (destination du cas) ; dans « Regrouper les lignes identiques… », double-clic sur une
      ligne « … → adresse » : le graphe centré sur ce bloc (menu : graphe ou CPU). testgame : cas 0 → tally+50,
      cas 1 → tally+60…

### 4. Lua

- [x] `dbg.stealth()`, `dbg.runToUnpacked()`, `dumpModule()`, `dbg.trace()`, `dbg.traceLog()`.
- [x] **Scripter un niveau entier** : `regions()`, `launch(chemin)`, `dbg.kill()`, `dbg.watch(a[, taille[, "w" |
      "rw"]])` / `dbg.unwatch(a)` (points d'arrêt sur les données), `dbg.onStop(function(ev) … end)` pour tout
      arrêt et la fin du programme, `quit([code])`. Option `--headless` : fenêtre hors écran, `print()` et le
      journal sur la sortie standard. Test : `tests/lua_headless.lua` (CTest `lua_headless`).
- [x] **Variables globales par leur nom** (`g_world`, symboles de données ELF) dans les expressions : « Aller
      à », points d'arrêt, `dbg.watch("g_world", 8)`.
- [x] **`--headless` isolé** : les réglages de l'utilisateur sont lus (copie dans un dossier temporaire) mais
      rien n'y est écrit (journal, disposition) ; sessions ni restaurées ni enregistrées (points d'arrêt).
- [x] **`dbg.signal(nom | code[, {stop, pass}])`** : politique des signaux en Lua (`"segv"`, `"SIGUSR1"`, 11),
      enregistrée comme celle du dialogue ; `dbg.signal()` les liste.
- [x] **Arguments et entrée standard** du programme lancé : Fichier › Lancer avec des arguments… (Ctrl+Maj+L,
      valeurs mémorisées), `launch(chemin, {arg1, …, stdin = "fichier"})` en Lua. Entrée standard depuis un
      fichier : Linux seulement.

### 5. Analyse, moins prioritaire

- [x] **Constantes connues** (Analyse › Constantes connues, commentaire dans le CPU, `constants([a])` en Lua) :
      valeurs immédiates (FNV-1a, djb2, CRC32, TEA, xxHash, Murmur, MD5, SHA-1, SHA-256, générateurs
      congruentiels, Mersenne Twister, ChaCha, Blowfish, SipHash) et tables dans les données (CRC32, CRC32C,
      S-box AES, constantes MD5 et SHA-256, alphabet Base64). Sur dollytest03 : `mov r8d, 0x1505` (djb2),
      `mov r9d, 0x811c9dc5` et `imul r9d, r9d, 0x1000193` (FNV-1a), rien d'autre.
- [x] **Tables de données** (Analyse › Tables de données, commentaire dans le CPU, `dataTables([a])` en Lua) :
      accès indexés dont la base est une adresse de données, fixe ou chargée par `lea [rip+X]` plus haut (registre
      d'indice compris, forme `-O0`) ; taille d'élément, nombre estimé (jusqu'à la donnée désignée suivante).
- [x] **Tableaux parcourus par un pointeur** : registre chargé par `lea`, lu par `[reg + k]` et avancé par
      `add` / `sub` / `inc` / `lea reg, [reg + n]` ; table à la plus petite adresse lue. Taille bornée par celle
      du symbole de données quand il existe (`PROG` : 13 octets à -O1 comme à -O0).
- [x] **Table ouverte avec un modèle** : clic droit sur une table dans les Résultats, « Ouvrir avec un modèle dans
      l'éditeur hexa » : mémoire sur la table, `u32 K[8] @ 0;` appliqué avec elle pour base (nom du symbole de
      données s'il existe). Lua : `dataTables()[i].template`, `hexTemplate(a, texte)`. (Résultats : une adresse de données s'ouvre dans l'éditeur
      hexa, où « Copier comme › Tableau C » existe déjà.)
- [x] **Points d'arrêt matériels par défaut** (menu Débogueur, réglage enregistré) : F5 et le clic posent un
      point d'arrêt matériel, le code n'est pas modifié ; au-delà de quatre, int3 avec une ligne au journal.
- [x] **Lectures du code dans la trace** : filtre `mem:code` de la fenêtre de trace ; `trace_summary` de
      l'assistant signale un programme qui lit son propre code (recherche de `0xCC`, somme de contrôle).
- [x] **Dépendances à travers `read`** : la tranche de trace compte les octets que le noyau écrit pour
      `read`, `pread64` et `recvfrom` (64 bits ; taille d'après le résultat, 4 Kio au plus).
- [x] **Qu'est-ce qui lit ce code ?** (vue CPU) : surveillance matérielle en lecture sur les 8 octets alignés
      de l'instruction, l'exécution ne la déclenche pas ; essayé sur un programme qui cherche `0xCC` dans une
      de ses fonctions (arrêt sur la lecture, à chaque tour).
- [x] **Code relu sous un int3, signalé** (Linux) : les registres de débogage libres surveillent en lecture
      l'octet de chaque point d'arrêt logiciel ; une lecture par le programme est journalisée une fois, avec
      l'instruction qui l'a faite et le conseil d'un point d'arrêt matériel. Les points d'arrêt matériels de
      l'utilisateur passent avant. Sonde qui somme son code : 1271 au lieu de 1208, lecture signalée.
- [ ] **Programmes qui vérifient leur code**, suite : ~~au-delà de 4 points d'arrêt~~ (Linux, processeur avec
      clés de protection : pages sous les int3 de l'utilisateur rendues illisibles par une clé allouée dans le
      programme, `pkey_mprotect` ; une lecture fait une faute, la page est rendue lisible et ses int3 retirés le temps
      d'un pas, le programme lit les octets d'origine. Actif quand des int3 échappent aux registres de surveillance,
      ou dès qu'un registre a vu le programme lire son code. Sonde qui somme six fonctions sous six int3 : 1961 →
      1835, comme sans débogueur ; avec deux int3, première somme encore fausse puis juste. Pas pour Wine.)
      ~~Écritures dans ces pages~~ (l'octet écrit par-dessus un int3 devient son octet d'origine, la protection
      actuelle de la page relue : code modifié par le programme après son `mprotect`, `g=7`, point d'arrêt sur `g`
      toujours atteint). Deux threads, l'un qui somme le code 300 fois pendant que l'autre passe 18 fois sur six int3 : toutes
      les sommes justes. Restent : les autres threads qui tournent pendant le pas (un int3 de la page peut leur
      échapper à cet instant), lectures d'autres octets du code.
- [ ] **Exécution symbolique ou émulation** (Unicorn, Triton) pour les MBA et prédicats opaques de dollytest06 :
      gros chantier, à évaluer en dernier.

## Assistant (modèle de langage local)

- [x] **Panneau Assistant** (Affichage › Assistant ; onglet des pages Débogage et Analyse) : questions à un
      modèle local servi par Ollama (`http://localhost:11434`, réglable), rien ne sort de la machine. Le modèle
      interroge DollyDbg par sept outils en lecture seule : `debug_state`, `disassemble`, `list_functions`,
      `list_strings`, `xrefs`, `read_memory`, `known_constants`. Boutons « Expliquer la fonction » et
      « Pourquoi cet arrêt ? ». Lua : `ai.ask`, `ai.tool`, `ai.model`, `ai.context`, `ai.clear`.
      Essayé sur dollytest03 avec `qwen2.5-coder:14b` : trouve djb2 et FNV-1a par `known_constants` et situe
      les boucles ; `mimo-v2.6:9b` s'y perd (réflexion sans réponse).
- [x] **Fonctions sans symboles découpées** : une fonction dont la taille n'est pas connue est coupée à chaque
      adresse alignée sur 16 octets qui suit un `ret` ou un `jmp` et du remplissage, si aucun de ses sauts ne
      l'enjambe. Sur dollytest03, le bloc de 1712 octets devient le code de démarrage (quatre petites
      fonctions) et la lambda de vérification (1472 octets). L'assistant nomme aussi les fonctions importées
      (`snprintf@plt`).
- [x] **Outils de trace de l'assistant** : `trace_summary` (instructions par fonction, adresses les plus
      exécutées, écritures hors pile avec première et dernière valeur), `trace_read` (lignes, filtrées par
      instruction ou par adresse mémoire), `trace_slice` (suivi de données vers l'arrière ou l'avant). La trace
      est celle que l'utilisateur a enregistrée. Avec `qwen2.5-coder:14b` sur `testgame` : il cite les fonctions
      et les adresses écrites, sans interpréter les valeurs.
- [x] **Texte dans les valeurs immédiates** : le désassemblage rendu à l'assistant annote
      `movabs rdx, 0x617365536e65704f` par `ASCII "OpenSesa"` (mot de passe de dollytest01 comparé par blocs
      de 8 octets). Appel d'outil annoncé après une phrase (bloc ```json) reconnu. Modèle conseillé :
      `qwen3-coder:30b` (appels d'outils natifs, plusieurs par tour, environ 80 jetons/s, 15 Go) — il trouve
      seul la fonction de vérification de dollytest01 et les deux morceaux du mot de passe.
- [x] **Méthode et texte reconstitué** : le message système indique de partir des textes affichés (toutes les
      chaînes, puis `xrefs`) et de suivre jusqu'au rappel qui fait le travail ; les outils de trace ne sont
      proposés que s'il y a une trace ; `disassemble` assemble les blocs ASCII comparés ou écrits à des
      décalages d'un même registre (`"OpenSesa"` en +0 et `"same2024"` en +6 : `"OpenSesame2024"`).
      Sur dollytest01 avec `qwen3-coder:30b`, depuis le point d'entrée : bonne fonction et bon mot de passe
      quatre fois sur quatre, en 3 à 11 s.
- [x] **Outil `decode_bytes`** : transforme une suite d'octets (XOR glissant, César add/sub) et montre le texte,
      sans exécuter le programme. Les octets sont donnés en hexadécimal ou en immédiats petit-boutistes
      étiquetés (`q:` `d:` `w:` `b:`). Sur dollytest02 (mot de passe chiffré par XOR glissant, clé 0x5a, pas 7),
      `qwen3-coder:30b` lit les immédiats, appelle l'outil et donne « x0r_1s_w34k_42 » (deux fois sur deux). Le
      modèle ne calcule plus de tête (il inventait « dollytest02 »).
- [x] **Secret chiffré décodé dans le désassemblage** : `disassemble` relève les octets constants écrits à la
      suite (immédiats, y compris par un registre) et, si la fonction contient une clé XOR glissante
      (`mov ecx, K` … `xor edx, ecx` … `add ecx, N`), ajoute le texte décodé. Le modèle, qui préférait calculer
      de tête (et se trompait : « x0r_1sw »), n'a plus qu'à le citer. Consignes : ne jamais calculer à la main,
      réponse courte d'abord, dans la langue de la question. dollytest02 : « x0r_1s_w34k_42 » trois fois sur
      trois avec `qwen3-coder:30b`. Aucune note sur testgame, dollytest03 et dollytest05.
- [x] **Banc d'essai de l'assistant** (`tests/assistant/run.sh [essais] [modèle] [défi…]`, serveur Ollama
      requis, hors CTest) : cinq petits programmes à déboguer (pointeur nul, division par zéro, débordement de
      pile, blocage, débordement d'entier), une question et des mots attendus pour chacun. Avec
      `qwen3-coder:30b`, trois essais par défi : 2/5 au départ, 9/15 avec le code source et les variables
      nommées, 15/15 avec la passe de vérification (environ 14 s par réponse au lieu de 5).
  - `disassemble` intercale les lignes du code source (DWARF) ; la pile d'appels de `debug_state` donne
    fichier, ligne et texte de chaque appel ; les variables globales sont nommées (`SymbolTable::variableAt`) ;
    `xrefs` dit `WRITE` / `read` et la ligne source.
  - Passe de vérification : après sa première réponse, le modèle doit vérifier avec les outils ce qui reste
    supposé, puis redonner la réponse entière ; le premier jet est retiré du panneau
    (`DOLLYDBG_AI_NOVERIFY=1` la désactive).
- [x] **Outil `hash_text`** (djb2, djb2-xor, sdbm, FNV-1, FNV-1a, CRC32 d'un texte) ; `disassemble` dit quelle
      variante le code utilise et dans quel registre ; notes placées en tête. dollytest03, serial d'ANTIDOTE :
      juste deux fois sur trois avant la passe de vérification (non remesuré depuis).
- [x] **Test de la boucle de l'assistant** (autotest `--self-test`, sans Ollama) : un faux serveur local rejoue
      une conversation : appel d'outil déclaré, appel écrit en JSON dans le texte, premier jet puis passe de
      vérification, erreur du serveur (modèle absent).
- [x] **Réponse mise en forme** : à la fin de la réponse, le panneau remplace le texte brut par sa mise en
      forme (titres, listes, **gras**, `code`, blocs de code), sans les marques Markdown (`insertMarkdown`,
      testé dans l'autotest). Taille du contexte (8 k à 64 k jetons) choisie dans le panneau, sous « Arrêter ».
- [x] **Arguments et variables locales** dans `debug_state` (DWARF, `SourceLines::variablesAt`) : nom, type
      écrit comme en C et valeur pour les quatre premiers cadres qui ont des informations de débogage
      (entiers, booléens, flottants, pointeurs, chaînes, tableaux de valeurs simples). Base du cadre déduite
      de l'emplacement de l'adresse de retour du cadre appelé. Banc d'essai : 23/24.
- [x] **Panneau « Variables locales »** (onglet de la page Débogage, à côté de la pile d'appels) : arguments et
      variables des huit premiers cadres qui ont des informations DWARF, valeurs changées depuis l'arrêt précédent
      en rouge, double-clic vers la mémoire. Calcul partagé avec l'assistant (`readFrameVariables`).
- [x] **Texte ASCII des valeurs immédiates dans le CPU** : `movabs rdx, 0x617365536e65704f` commenté
      `"OpenSesa"` (`cm::immediateAscii`, partagé avec l'assistant).
- [x] **Relance de l'assistant** quand sa réponse finit par une action annoncée sans appel d'outil (« Let me
      check the caller: », « Je vais lire main. ») : deux fois au plus par question. Testé avec le faux serveur.
- [ ] **Assistant, suite** :
  - ~~outils sur les types~~ : membres des structures dans les variables, et `type_layout` (taille, membres avec
    décalage, taille et type, d'après le DWARF du programme) ;
  - banc d'essai : ~~défis plus durs~~ (c9 tas corrompu, c10 threads et taille en octets ; `debug_state` vérifie le
    tas de la glibc et situe une adresse fautive par rapport au gros bloc malloc le plus proche : c9 0/3 → 3/3,
    c10 1/3 → environ 2/3). Pour c2 et c4, contrôle des champs exacts et des observations du débogueur
    à la place des mots-clés (cadres, calcul, valeurs, piles de threads et indicateur d’attente).
    Test `assistant_benchmark` avec serveur local simulé, deux diagnostics et treize contre-exemples.
    Étendre le contrôle aux autres défis de débogage ;
  - ~~programme sans symboles (défi 8)~~ : `debug_state` relit l'emplacement de pile où le code a rangé le
    résultat du dernier appel (« holds 0 now: the call returned NULL ») ; adresse fautive 0 déduite de
    l'opérande (strlen(NULL)) ; banc 16/16 sur deux passes ;
  - variables : ~~membres des structures~~ (fait : `{x = 3, y = 4.5, name = 0x… "abc", tab = {1, 2, 3}}`,
    et pour un pointeur vers une structure `0x… → {…}`, un niveau), ~~variables des programmes optimisés~~
    (fait : registre + décalage, constante, petit calcul DWARF terminé par `DW_OP_stack_value` ;
    -O2 : `p`, `total`, `scaled = rdx*4+1` lus) ; ~~registres des cadres appelants~~ (CFI de .eh_frame :
    rsp = CFA, registres sauvegardés relus dans la pile, rbx / rbp / r12-r15 inchangés sinon ; -O2 : `acc` de
    main lu deux cadres plus haut, comme gdb) ; ~~`DW_OP_entry_value`~~ (valeur d'entrée d'un argument mort,
    retrouvée au site d'appel de l'appelant, `DW_AT_call_value`, avec ses registres déroulés : `n = 21` comme
    gdb) ; ~~variables des PDB~~ (`pdbvars.cpp` : arguments, locales, statiques, structures, `type_layout`, sous
    Windows et sous Wine ; registres des appelants par `.pdata` en 64 bits, par `ebp` en 32 bits ; testé avec clang,
    optimisé ou non). ~~Registres XMM~~ (DWARF et PDB, cadre courant, tests `registervars` et
    `registervars_msvc` avec un float et un double). ~~Structures réparties sur plusieurs registres~~
    (`DW_OP_piece`, registres entiers et XMM, champs connus surveillables même quand une partie manque,
    tests `registervars` et `registervars_clang`. Lecture des sous-champs
    CodeView lorsqu’ils correspondent à un membre entier). ~~Locales x86 sur pile réalignée~~ (règles FPO basées sur EBP,
    décalage puis alignement de VFRAME, arguments sur EBP, tests `pdb` et `pdb_aligned` sous Wine).
    ~~Validation de `S_REGREL32`~~ (PDB de test générés avec LLVM, symboles CodeView injectés pour un
    argument et une locale sur EBP en x86 et RSP en x64, tests `pdb_regrel_x86` et `pdb_regrel_x64` sous Wine).
    À recouper avec un PDB produit par cl.exe sur Windows natif.
    ~~Typage des cadres appelants~~ (énumérations signées ou non et noms des valeurs en DWARF et PDB,
    constantes entières DWARF sans emplacement, champs CodeView répartis sur la pile, tests `callertypes`
    et `callertypes_msvc` en -O2) ;
  - ~~trace~~ : `record_trace` (nombre, sans entrer dans les appels, module seul) fait avancer le programme après
    accord de l'utilisateur (dialogue du panneau ; `ai.allowActions(true)` dans un script, refusé sinon) ;
  - ~~étiquette, commentaire~~ : `set_label`, `set_comment` (annotations seulement, relues par `disassemble`
    en « note: ») ; ~~outils qui agissent~~ : `run_to` (adresse ou nom) et `step` (into / over / out), après
    accord, pause au bout de 10 s (30 s pour `record_trace`) ; `set_breakpoint` (condition facultative, vérifiée
    avant de demander) et `continue` ;

