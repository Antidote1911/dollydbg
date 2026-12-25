# Guide de DollyDbg

[← README](../README.fr.md) · [English](user-guide.md) · **Français**

Toutes les fonctions de DollyDbg en détail. Pour le compiler, voir [building.fr.md](building.fr.md).

- [Débogage](#débogage)
- [Analyse](#analyse)
- [Triche](#triche)
- [Éditeur hexadécimal](#éditeur-hexadécimal)
- [Programmes Windows](#programmes-windows)
- [Assistant](#assistant)
- [Lua, greffons et interface](#lua-greffons-et-interface)
- [Installation](#installation)
- [Raccourcis et ligne de commande](#raccourcis-et-ligne-de-commande)

## Débogage

- Lancer un programme sous le débogueur (arrêt au point d'entrée) ou s'attacher à un processus en cours,
  sans l'arrêter.
- Continuer, pause, pas à pas détaillé, principal et sortant, exécuter jusqu'au curseur.
- La **bande du CPU** représente le module affiché. Le bleu indique le code, le violet les données modifiables,
  le gris les données en lecture seule et les hachures les zones inaccessibles. Le trait indique la sélection,
  le triangle orange l'instruction courante, les repères rouges les points d'arrêt actifs et les verts les marque-pages.
  Survolez la bande pour lire l'adresse, la section et le symbole disponibles. Cliquez ou faites glisser pour rejoindre le code ou ouvrir
  les données dans l'hexa. Alt+Gauche revient à l'emplacement précédent dans le CPU.
  Avec Tab, placez le focus sur la bande. Gauche et Droite déplacent le curseur, Haut et Bas sautent entre les
  repères, Page précédente et Page suivante entre les zones lisibles. Début et Fin rejoignent les bornes du module.
  Entrée ou Espace ouvre la destination. Échap revient au désassembleur sans se déplacer.
- Les **marques turquoise** du CPU, de la bande et du graphe indiquent les instructions rencontrées aux arrêts
  et dans les traces. Une exécution libre ne renseigne pas les instructions entre deux arrêts. Clic droit dans
  le CPU puis **Effacer les marques d'exécution** pour repartir de zéro. La trace reste consultable.
- Bandeau d'erreur quand le programme plante : cause, adresse fautive, bouton vers l'appel fautif dans votre code.
- Points d'arrêt logiciels, matériels, conditionnels, sur les données, « modifier les registres ici », trace.
- Signaux et exceptions (SIGSEGV, violation d'accès…) avec l'adresse fautive, réglables un par un.
- L'essentiel se lit sans cliquer : **arguments de l'appel** qui va se faire (`strcmp ▶ ("abc", "Labo!7")`), pointeurs
  suivis sur plusieurs niveaux dans les registres et la pile (`→ "Heros"`), valeurs changées depuis l'arrêt précédent
  en rouge (registres, pile, hexa), et **aperçu au survol** d'un appel, d'une adresse ou d'un pointeur.
- **Expressions surveillées** (panneau Expressions) : registres, mémoire (`[rbx+10]`) ou variables du programme par leur
  nom, relus à chaque arrêt. Voir [plus bas](#expressions-imports-et-code-source).
- **Code source** (Analyse › Code source) à côté du CPU, quand le programme a des informations de débogage.
- Registres, pile, pile d'appels reconstruite sans informations de débogage, threads, modules, carte mémoire.
- Session par programme : commentaires, étiquettes, marque-pages, points d'arrêt et patchs enregistrés,
  valables malgré l'ASLR. Elle est enregistrée au fil des modifications : un plantage ne fait rien perdre.
- **Débogage › Exécution › Relancer** (Ctrl+F2) relance le programme avec les mêmes arguments ;
  **Terminer le programme** (Alt+F2) le tue. **Fermer le processus** termine un programme lancé depuis DollyDbg,
  mais laisse tourner un processus auquel le débogueur s'est attaché.
- Depuis l'onglet Patchs, **patcher ou loader autonome** Linux ou Windows : le patcher reporte les patchs dans le
  fichier du module, le loader lance le programme et les écrit en mémoire (programme compressé, plusieurs
  modules), seulement si les octets d'origine y sont.
- Clic droit dans l'onglet Patchs › **Ajouter à la table de triche** (ou **Tout ajouter**) : chaque patch devient un
  script de la table, retrouvé par une signature du code d'origine, qui applique le patch à l'activation et remet le
  code d'origine à la désactivation ; un trainer l'active alors par une touche. Le patch quitte la liste : un patch
  appliqué reste en place, repris par son script.

### Tas

**Mémoire › Tas** relève les blocs à l'ouverture du panneau et à chaque arrêt visible. Filtrez les blocs
occupés ou libres, triez-les par taille et double-cliquez sur une ligne pour voir ses données dans l'hexa.
Si le processus tourne sans débogueur, utilisez le bouton de rafraîchissement. Les données peuvent alors évoluer
pendant la lecture. Le panneau signale un relevé incomplet ou la limite de 200 000 blocs.

Sous Linux, la vue couvre le tas principal `[heap]` de la glibc. Les tailles incluent les en-têtes.
Les blocs libérés mais conservés dans un cache peuvent encore apparaître comme occupés. Les autres arènes
et les allocations séparées par `mmap` sont hors de cette vue. Sous Windows, les blocs viennent de Toolhelp.

### Comparer la mémoire

Dans **Mémoire › Comparer la mémoire**, indiquez une adresse ou une expression et un nombre d'octets en décimal
(jusqu'à 16 Mio). Le bouton Hexa reprend la sélection de la vue mémoire. Cliquez sur **Capturer A**, effectuez
une action dans le programme, puis cliquez sur **Comparer à A**. Pour des relevés stables, mettez le programme
en pause à chaque capture. Le second relevé lit la même adresse, même si l'expression a changé de valeur.

Chaque ligne réunit jusqu'à 16 octets modifiés consécutifs. Double-cliquez pour les sélectionner dans l'hexa.
Vous pouvez comparer plusieurs fois à A ou choisir **B devient A** pour prendre le dernier relevé comme référence.
La corbeille libère la plage pour une autre capture. Fermer le processus efface les relevés.

## Analyse

- Analyse statique du module en une fraction de seconde : fonctions, chaînes, références croisées.
- Désassembleur annoté : flèches de saut, switchs et leurs cas, constantes flottantes, références entrantes,
  lignes de code source.
- « Accès au même champ (+0x190) » : toutes les lectures et écritures d'un champ de structure.
- Graphe de fonction : blocs de base, branches prises ou non, boucles.
- **Analyse › Arbre des appels** prend la fonction du CPU comme racine. Vous pouvez aussi partir du clic droit
  sur une fonction. Choisissez **Appelées** ou **Appelants**, puis dépliez les branches. L'arbre présente les
  appels directs trouvés dans le module. Une branche s'arrête en cas de récursion. Le nombre après × indique
  plusieurs sites d'appel. Le clic droit permet de les ouvrir ou de changer de racine. Double-cliquez sur
  une fonction pour la voir dans le CPU.
- Dans le CPU, les flèches ← → (Alt+Gauche, Alt+Droite, boutons latéraux de la souris) reviennent et avancent ; la
  liste à côté donne les endroits visités.
- **Décompilateur** (F6) : la fonction montrée par le CPU, traduite en C. Voir [plus bas](#décompilateur).
- Sous Linux, pour un exécutable MinGW avec une section `.gnu_debuglink`, placer le fichier de débogage à côté du
  `.exe` ou dans son sous-dossier `.debug/`. DollyDbg vérifie le CRC32 avant de lire les lignes et les variables.
- Symboles ELF et COFF (`.exe` MinGW), lignes, variables et types DWARF (ELF, et `.exe` MinGW sous Linux), symboles, lignes, variables locales et types **PDB** ; noms Rust et C++ lisibles.
- Programmes **Delphi et C++Builder** sans symboles : classes et méthodes retrouvées dans la RTTI (TClasse.Methode),
  classe d'un objet, exceptions Delphi transmises sans arrêt.
- Programmes sans symboles, **Visual C++ et Rust** compris : voir [juste après](#programmes-sans-symboles).

![Page Analyse : liste des fonctions et graphe d'une fonction](screenshot-analysis-fr.webp)

### Programmes sans symboles

DollyDbg retrouve les fonctions d'un programme livré sans symboles par les appels, les tables de déroulement et les
débuts de fonctions connus des compilateurs. Le code des bibliothèques est ensuite mis à part, pour que la liste des
fonctions montre d'abord celui du programme.

- **Visual C++** : les fonctions de la bibliothèque d'exécution liées dans l'exécutable (`memcpy`, `_malloc_base`,
  `std::string`…) reprennent leur nom, de Visual Studio 1998 à 2019 (2005 à 2019 en 64 bits). `main` ou `WinMain` est
  trouvé d'après le code de démarrage.
- **MinGW-w64** (GCC sous Windows) : `main` est trouvé, et les fonctions de son code de démarrage sont mises à part.
- **Rust** : un programme Rust garde, pour ses messages d'erreur, le fichier et la ligne de beaucoup d'instructions.
  Une fonction sans nom s'appelle alors d'après eux : `app.rs:212` pour le programme, `egui/context.rs:2023` pour une
  bibliothèque. Le vrai début de `main` s'appelle `rust_main`. Une fonction qui ne peut échouer nulle part ne laisse
  pas cette trace et reste sans nom.
- Dans le panneau **Fonctions**, le bouton en forme de livres cache ou montre les fonctions de bibliothèque ; elles
  sont en bleu, et l'infobulle donne la bibliothèque et les lignes du source. Le filtre cherche aussi dans ces deux
  informations : `egui`, `board.rs`.
- **Noms appris** : **Analyse › Noms appris…** retient les noms d'un programme qui a ses symboles (et vos étiquettes),
  puis les redonne aux mêmes fonctions dans un programme qui ne les a plus : autre version, ou autre programme bâti avec
  la même bibliothèque et le même compilateur. Une base est un fichier, que l'on peut copier. Une fonction dont le code a
  changé n'est pas reconnue ; deux fonctions au code identique peuvent être prises l'une pour l'autre. En Lua :
  `learnFunctions("nom")`.
- Ces noms s'utilisent partout où une adresse est attendue : `app.rs:212` dans « Aller à » ou `address("app.rs:212")`
  en Lua. Pour votre propre programme, gardez plutôt ses symboles : sous Windows, Visual C++ et Rust les écrivent dans un
  fichier `.pdb` à côté de l'exécutable (`target\release` pour Rust). Laissez-le à côté du `.exe`, ou ajoutez son dossier
  dans **Analyse › Dossiers de symboles PDB…** : tous les noms reviennent.

### Décompilateur

**Analyse › Décompiler la fonction** (F6) ouvre, à côté du CPU, la fonction reconstruite en C. Le moteur est celui de
[Ghidra](https://ghidra-sre.org), intégré à DollyDbg sous Linux comme sous Windows : il n'y a rien à installer. Il lit la
mémoire du programme ; vos patchs et le code d'un programme décompressé en mémoire y figurent donc.

- Les deux vues se suivent : un clic dans le C sélectionne l'instruction, et l'inverse. La ligne de l'instruction courante
  est surlignée, celles des points d'arrêt sont en rouge ; F5 et « Exécuter jusqu'ici » s'utilisent depuis le C.
- Les noms, les structures et les prototypes viennent des informations de débogage (DWARF, PDB) quand elles existent, et
  d'une base des fonctions de la libc et de Windows.
- À l'arrêt, **survolez une variable** pour lire sa valeur. Les globales conservent aussi leur aperçu mémoire.
  Les arguments et les locales sont lus dans la fonction en cours. Si l'emplacement est inconnu ou si vous
  regardez une autre fonction, l'infobulle le signale. Renommer une variable conserve le lien avec sa valeur.
- **N** renomme une fonction, une variable globale (c'est une étiquette, visible partout) ou locale. Double-clic : aller à
  la fonction, ou à la variable dans l'hexa.
- **Y** change le type d'une variable ou le prototype d'une fonction, écrit en C : `Joueur *`, `int[8]`,
  `int lire(char *nom, int taille)`. Un texte vide rend le type d'origine.
- **Types…** contient les structures, unions, énumérations, `typedef` et prototypes du programme. Les erreurs sont
  signalées pendant la frappe, avec leur ligne ; la taille de chaque type s'affiche dessous.
- **Créer une structure d'après l'usage de…** (clic droit sur un pointeur) déduit les champs des accès faits par la
  fonction. La structure rejoint **Types…**, où ses champs se renomment et se complètent.
- Noms et types sont enregistrés dans la session. En Lua, `decompile(adresse)` rend le texte C.
- **Ghidra complet** (Linux) confie l'analyse de tout le fichier au Ghidra installé sur la machine, cherché dans
  `GHIDRA_INSTALL_DIR`, le `PATH` et `/opt/ghidra`. C'est plus long (des minutes pour un gros fichier), avec ses bases de
  signatures ; il lit le fichier du disque, sans vos patchs. Le résultat est gardé dans `~/.cache`.

Ce C est une reconstruction : noms et types sont devinés quand le programme n'a pas d'informations de débogage, et le
compilateur a pu réarranger le code.

## Triche

- Recherche de valeurs : entiers, flottants, textes, signatures d'octets ; scans successifs et annulation.
- Table de triche : gel des valeurs, groupes, scripts façon Auto Assembler (`.cmt`, import `.ct`).
- Scan de pointeurs, dissection de structures, historique des valeurs, « qu'est-ce qui écrit ici ? ».
- Modèles de patch : NOP, inverser ou rediriger un saut, injection de code, capture d'un registre dans un
  pointeur, signature unique générée automatiquement.
- Speedhack (jeux Linux 64 bits) et générateur de **trainers autonomes** Linux et Windows.
- **Compresser avec UPX** (trainers, patchers, loaders) : exécutable deux à trois fois plus petit, vérifié par
  `upx -t` (en cas d'échec, le fichier reste non compressé). Décochée par défaut : sous Windows, des antivirus
  signalent à tort les programmes compressés par UPX.
- **UPX** est fourni avec les versions officielles (archive Windows, installateur, AppImage). Introuvable (version
  compilée soi-même…), DollyDbg propose de le télécharger : version 5.3.1 de la release officielle, empreinte
  SHA-256 vérifiée, rangée dans `~/.local/share/DollyDbg/upx` (`%LOCALAPPDATA%\DollyDbg\upx` sous Windows). Rien
  n'est téléchargé sans ton accord.

## Labo

La page Labo (Maj+6, Linux ; programmes 64 et 32 bits, `.exe` sous Wine compris) répond à des questions en **faisant des essais**. Le programme doit être
arrêté sous le débogueur : il est dupliqué, et chaque expérience tourne dans un double jetable. Le programme lui-même
n'avance pas et sa mémoire ne change pas. Clic droit › « Étudier cette fonction dans le Labo » depuis le CPU, ou
« Étudier dans le Labo » depuis la liste des fonctions.

- **Quel est le mot de passe ?** Tout seul, pour un programme en console : messages de réussite et d'échec repérés,
  code qui les affiche simulé avec une entrée inconnue, réponse demandée au solveur, puis vérifiée en lançant une copie
  du programme hors du débogueur. Les étapes s'affichent au fil de la recherche ; la réponse n'est donnée que si la
  réussite s'est affichée. Détails : `lab.crack` plus bas.
- **Que donne cet appel ?** Sélectionnez une fonction, réglez le nombre d'arguments (0 à 12) et choisissez le type de
  chacun. Un **entier** se saisit en décimal ou en hexadécimal (`0x2A`). Une **adresse** peut aussi être un symbole ou
  un registre de l'arrêt. Le double reçoit une copie des **textes** (UTF-8 terminé par un zéro) et des **octets**
  (par exemple `41 00 FF`). Pour une sortie, choisissez **Tampon de sortie** et indiquez combien d'octets relire.
  Si la fonction attend une longueur, ajoutez-la séparément comme entier.

  Quand un prototype est disponible dans les informations de débogage, les déclarations C du décompilateur ou
  les fonctions de bibliothèque reconnues, le Labo affiche la signature et propose les arguments et le retour.
  Vérifiez les types proposés, en particulier le rôle des pointeurs. Vous pouvez tout corriger à la main.
  Pour une fonction à nombre variable d'arguments, ajoutez vous-même les arguments facultatifs.

  Pour essayer `upper` dans `examples/labtarget.c`, choisissez un seul argument **Texte** et tapez `bonjour` sans
  guillemets. Choisissez **Aucun (void)** comme retour, puis **Appeler la fonction**. Le tableau montre `bonjour`
  avant l'appel et `BONJOUR` après. Changez le texte et relancez l'appel pour refaire l'essai depuis le même arrêt.

  **Automatique** affiche le registre de retour en décimal et en hexadécimal, ainsi que le texte s'il pointe vers
  une chaîne UTF-8 lisible. Pour un `int` qui peut être négatif, choisissez **Entier signé 32 bits**. Le tableau
  compare les tampons et la mémoire modifiée dans le double. L'appel dure trois secondes au plus.
  **Copier en Lua** copie l'appel dans le presse-papiers pour le rejouer dans la console. Une adresse tirée d'un
  registre garde sa valeur au moment de la copie. Le résultat Lua contient la valeur brute dans `result`, les
  arguments relus dans `buffers` (par numéro d'argument) et le tampon de sortie éventuel dans `output`.

  Pour comparer deux essais, cliquez sur **Garder comme A** après l'appel de `upper("bonjour")`. Remplacez le
  texte par `Bonjour`, puis cliquez sur **Comparer A et B**. Le Labo rejoue les deux appels sur deux copies du
  même arrêt. Tous deux produisent `BONJOUR`. A modifie sept octets, B en modifie six. Le tableau indique le
  premier écart observé dans les registres, les drapeaux ou une écriture en mémoire, puis le premier saut
  différent. Un double-clic sur le saut ou sur une destination ouvre le CPU à cette adresse. Les écarts de
  mémoire du programme s'ouvrent dans l'éditeur hexadécimal.

  **Graphe** colore les instructions et les flèches empruntées par A, par B ou par les deux. Une boucle peut
  emprunter une même flèche à des tours différents. Le suivi se limite à 50 000 instructions par appel dans la
  fonction étudiée. Le Labo signale une trace incomplète. **Retour au Labo** retrouve le tableau et les deux
  appels. La référence et les couleurs disparaissent si vous cliquez sur **Retirer A**, changez de fonction
  ou reprenez l'exécution.
- **Que calcule cette fonction ?** Pour une fonction à un, deux ou trois arguments entiers : la formule la plus courte
  qui donne les mêmes résultats (`f(x, y) = x + y`), même si le code est déguisé. Sans formule courte, le Labo dit si le
  résultat est un mélange de bits par XOR (CRC, xorshift) ou s'il ressemble à un hachage. La formule est vérifiée sur
  des dizaines de valeurs : très probable, mais pas démontrée.
- **Où agit chaque octet ?** Chaque octet de l'entrée est changé à son tour : instruction qui le lit, première
  instruction qu'il influence, saut qu'il fait basculer, effet sur le résultat. On donne l'entrée, ou on part de l'arrêt
  actuel avec l'adresse des octets (`rdi`, par exemple) ; l'exécution va alors jusqu'au retour de la fonction, ou
  jusqu'à l'adresse choisie dans « S'arrêter à ». Trois
  valeurs au plus sont essayées par octet : « sans effet » vaut pour celles-là. Les instructions touchées sont marquées
  dans le CPU, avec les numéros des octets (`◆ octets 0-3`) ; clic droit › « Effacer les marques du Labo ».
- **Quelle entrée va le plus loin ?** Pour une fonction qui compare un texte caractère par caractère et s'arrête à la
  première erreur : le texte attendu se découvre caractère par caractère, dans n'importe quel ordre. Si la comparaison
  se fait d'un bloc, le Labo passe de lui-même à la question suivante.
- **À quoi l'entrée est-elle comparée ?** Chaque test d'égalité qui dépend de l'entrée, avec la valeur attendue : octet par
  octet, par blocs de 8 ou 16 octets, par `memcmp`, `strcmp`, `QString` (Qt 6) ou `std::string`, et la longueur attendue. Le Labo met la valeur attendue
  à la place des octets comparés et recommence, pour atteindre la comparaison suivante. Une valeur transformée octet par
  octet (XOR) est résolue ; celle d'un hachage est montrée, sans chercher l'entrée qui la donne. Si la fonction elle-même
  ne suffit pas, celles du même module qu'elle appelle sont suivies aussi. Depuis l'arrêt, donnez l'adresse d'un
  `QString` ou d'un `std::string` (ou de ses caractères) : il est reconnu, et sa longueur peut changer. Pour appeler la
  fonction, choisissez `f(const QString&)` ou `f(const std::string&)` : le Labo construit l'objet.
- **Quelle fonction transforme ceci en cela ?** Une entrée et le résultat attendu (texte, octets ou nombre) : toutes les
  fonctions du module analysé sont essayées avec plusieurs ordres d'arguments. Un deuxième exemple écarte les
  coïncidences ; une clé ou une graine se donne dans « Autres arguments ».
- **Et si… ?** Le Labo continue depuis l'arrêt avec une autre valeur dans un registre ou en mémoire, et compare avec la
  suite normale : premier saut qui bascule dans la fonction, mémoire modifiée, **textes apparus**. Sans rien changer, il
  montre ce qui va se passer ; un texte que la fonction déchiffre sur place s'affiche ainsi tel quel. « S'arrêter à »
  choisit où finit l'essai : utile quand la fonction ouvre une fenêtre ou écrit un fichier avant de se terminer, car
  l'essai serait arrêté là. Seul compte l'état à la fin : un texte écrit puis effacé entre-temps n'apparaît pas.

On remplit ces champs d'un clic droit : « Essayer une autre valeur dans le Labo » sur un registre ou une variable locale,
« Étudier ces octets dans le Labo » dans l'éditeur hexa, « Que se passe-t-il jusqu'ici ? » dans le CPU.

**Depuis un script Lua**, la table `lab` fait les mêmes essais (l'interface attend la fin de chacun, 30 s au plus ;
`timeout = secondes` change cette limite) :

```lua
lab.call("fnv1a", {"hello", 5}).result            -- appelle la fonction dans un double
lab.call("encode", {lab.output, "ABC", 3}, {out = 3}).output -- relit 3 octets du tampon de sortie
lab.whatIf({registers = {rdi = 0}})               -- continue depuis l'arrêt avec rdi = 0 : plante-t-elle encore ?
lab.whatIf({memory = {counter = string.pack("<i4", 5)}})
lab.whatIf({stop = 0x401234, texts = true}).texts -- textes écrits d'ici là : {{address, text, wide}…}
lab.formula("mba_add", 2)                         -- "x + y"
lab.influence("check", "LabX!7", {mark = true})   -- mark : marque les instructions touchées dans le CPU
lab.climb("check", {length = 6})
lab.compare("licence", "abc")                     -- {{address, value, expected, offset…}…}, entrée qui passe, résultat changé
lab.compare("verifie", "abc", {as = "QString"})   -- ou "std::string" ; depuis l'arrêt : lab.compare({address = "rdi"})
lab.find({{"hello", 0x4F9F2CAB}})[1].name         -- "fnv1a"
```

`lab.call` et `lab.whatIf` rendent une table dont `status` vaut `returned`, `crashed` (avec `signal`, `fault` et `pc`),
`blocked` (appel système refusé : `syscall`), `shared`, `timeout` ou `lost`.

**L'assistant** dispose des mêmes essais quand le programme est arrêté : il peut appeler une fonction, reprendre la
fonction en cours avec un registre ou une variable changés, chercher une formule, l'effet de chaque octet ou une
fonction par l'exemple. Il vérifie ainsi une hypothèse au lieu de la supposer. Aucun accord n'est demandé, puisque le
programme n'avance pas.

Double-clic sur une adresse des résultats : elle s'affiche dans le CPU, ou en mémoire pour des données.

**Limites.** Un appel système qui agirait hors du double (fichier, réseau, autre processus) arrête l'expérience avant
d'être exécuté, et la mémoire partagée est en lecture seule. Seul le thread arrêté existe dans un double : un verrou
tenu par un autre thread fait dépasser le temps accordé. Dans un programme 32 bits, les
arguments sont passés par la pile, sauf si la fonction lit `ecx`, `edx` ou `eax` avant de les écrire (`thiscall`,
`fastcall`) : les premiers y sont alors mis, l'objet (`this`) d'abord. C'est une déduction d'après le code ; si elle
se trompe, cocher « Passer tous les arguments par la pile » sur la page, ou donner l'option `stack = true` en Lua. Un entier de 64 bits compte pour deux arguments, moitié basse
d'abord.

### Expressions, imports et code source

**Variables locales** affiche les arguments et les variables des cadres appelants avec leur propre type.
Pour une énumération, le nombre conserve le signe du type sous-jacent et le nom connu apparaît entre parenthèses,
par exemple `255 (Complete)`. Un champ optimisé sans emplacement connu reste affiché avec `?`.
Sous Windows et Wine, le lecteur PDB tient compte des règles FPO qui réalignent la pile x86 à partir d’EBP.

**Expressions** (page Débogage, à côté des variables locales). Écrire une expression et valider :

- `rax`, `rbx+10` : le nombre, et ce qu'il désigne. Les nombres sont en hexadécimal, `#16` pour le décimal.
- `[rbx+10]` : le contenu de la mémoire. Clic droit sur une instruction du CPU › « Surveiller [rbx+0x10] » l'écrit pour vous.
- `joueur`, `g_world` : une variable du programme, avec son type, s'il a des informations de débogage. Les registres
  passent avant les variables du même nom.
- `joueur->vie`, `monde.joueurs[2]->nom`, `*p`, `&monde.niveau` : comme dans le source, champs hérités compris. `->` et `.`
  se valent. L'indice est lui aussi en hexadécimal : `tab[#10]` pour le onzième élément.
- `((Player*)rdi)->vie` : quand seul un registre, ou une case mémoire (`((Player*)[rsp+8])->vie`), tient l'adresse.

Dans le code source, un clic droit sur `vie` de `joueur->vie` propose de surveiller l'ensemble. Les champs de bits de 1 à 64 bits
sont lus avec leur signe. On peut surveiller `joueur->flags.actif`, mais un champ de bits n’a pas d’adresse propre.

À l’arrêt, le cadre courant donne accès aux flottants des registres XMM. Si le compilateur répartit une structure
entre plusieurs registres, on peut lire ses membres disponibles avec `.`. Un `?` indique un champ manquant. Les registres
XMM du cadre courant ne sont jamais réutilisés pour deviner les variables d’un appelant.

La liste à droite du champ impose une lecture : `[rbx+10]` en Float, `rdi` en Texte (la chaîne à cette adresse). Une valeur
changée depuis l'arrêt précédent est en rouge. Pendant l'exécution, ce qui ne dépend pas des registres est relu deux fois
par seconde. Les expressions sont enregistrées avec la session.

**Imports et exports** (page Analyse). Un clic dans le rond de gauche pose ou retire un point d'arrêt sur la fonction. Clic
droit sur un import › « Appels dans ce module ». Sous Linux, un import « pas encore lié » le sera à son premier appel :
d'ici là, le point d'arrêt est posé sur la souche du module. Pour les DLL Windows à chargement différé, le panneau
indique « différé, en attente » tant que la case mène à la souche locale, puis « différé, lié » dès l’arrêt suivant
la résolution. En Lua, `imports([a])` expose `delayed` pour ce mode de chargement et `pending` pour l’état courant.
La liste des exports reste accessible avec `exports([a])`.

**Code source**. Le panneau suit l'instruction courante ; dans une bibliothèque, il montre l'appel qui y a mené. Un clic sur
une ligne montre son code dans le CPU, un clic dans la marge pose un point d'arrêt, dans chaque copie de la fonction si le
compilateur en a fait plusieurs. Les lignes au numéro gris n'ont pas de code. Si les sources ont changé de dossier depuis la
compilation, « Indiquer où est ce fichier… » suffit une fois pour tous les fichiers du même dossier.

**Pas à pas par ligne.** F10 va à la ligne de source suivante, F11 entre dans les fonctions appelées qui ont un source (les
autres, comme celles de la libc, sont exécutées en entier). À la fin d'une fonction, l'arrêt se fait dans l'appelant, sur la
ligne qui l'a appelée. Arrêté dans une bibliothèque, F10 continue jusqu'au retour dans du code qui a un source ; au point
d'entrée d'un programme, jusqu'à `main`. Dans un programme optimisé, les lignes peuvent se suivre dans le désordre. Pour un
`.exe` ou une DLL, il faut un PDB, ou une compilation MinGW avec `-g` (lue par DollyDbg sous Linux seulement). En Lua :
`dbg.nextLine()`, `dbg.stepLine()`, `sourceLine(a)`.

### Classes C++

Un compilateur C++ laisse dans le programme la description de ses classes à méthodes virtuelles, même sans symboles.
Le panneau **Classes** (page Analyse, ou **Analyse › Classes**) les liste, avec leurs classes de base et la taille d'un
objet quand elle est connue ; les classes Delphi y sont aussi. Ouvrir une classe montre ses méthodes virtuelles :
double-clic pour voir leur code. Formats reconnus : GCC, Clang, MinGW et Visual C++, en 32 et 64 bits.

Lorsque les symboles C++ sont disponibles, chaque constructeur apparaît avec sa signature avant les méthodes
virtuelles. Filtrez sur `Item::Item(int)` pour retrouver une surcharge. Un double-clic ouvre son code dans le CPU.
En Lua, `classes()` fournit les noms et adresses dans `constructors`.
Sans informations de débogage, le décompilateur peut retrouver dans la signature d’un constructeur ou d’une méthode
virtuelle les types des objets passés par pointeur ou par référence. Il affiche les références C++ sous forme de pointeurs C.

Le panneau regroupe les accès directs à `this` au début des constructeurs et des méthodes virtuelles.
Un champ comme `field_0xC` correspond au décalage 12 dans l’objet. La ligne donne sa largeur en octets et le
nombre de méthodes qui l’utilisent. Un double-clic ouvre le premier accès repéré dans le CPU. Les accès de tailles
incompatibles et les pointeurs de tables virtuelles sont écartés. Ces indices figurent aussi dans `classes()[i].fields`.
Les types de débogage et vos déclarations restent prioritaires dans le décompilateur.

Pour une classe Delphi, la colonne **Unité** précise où elle est définie. Le filtre accepte aussi l’unité et l’adresse
de la table des méthodes virtuelles (VMT). Saisissez l’adresse d’un objet ou de sa VMT dans le second champ et
appuyez sur **Entrée**. Le panneau sélectionne la classe du module choisi et montre ses parents jusqu’à la racine.
La VMT permet de distinguer deux classes de même nom.

- Une méthode sans nom porte celui de sa classe et sa place dans la table : `Player::virt_0x18` est celle qu'appelle
  `call [rax+0x18]`. Si elle redéfinit une méthode au nom connu, elle le reprend : `Player::what`. Ces noms s'utilisent
  partout ; la table s'appelle `Player::vtable`.
- Le décompilateur connaît l'objet : `this`, avec le type de la classe, dans ses méthodes virtuelles.
- Clic droit sur une classe › « Objets de cette classe en mémoire » : les objets présents, classes dérivées comprises. Un
  objet détruit peut y figurer encore.
- En Lua : `classes()`, `classOf(objet)`, `objects("Player")`.

Un programme compilé sans ces informations (`-fno-rtti`, `/GR-`) ne montre rien, une classe sans méthode virtuelle non plus.

### Textes cachés et exécution simulée

Beaucoup de programmes gardent leurs textes chiffrés et ne les déchiffrent qu'au moment de s'en servir : le panneau
Chaînes ne les montre pas. **Analyse › Textes cachés** simule les fonctions du programme, avec les arguments que le code
leur donne, et liste dans **Résultats** les textes obtenus, avec l'appel qui produit chacun. Les appels jamais exécutés
sont traités aussi. Quand le compilateur a recopié le déchiffrement dans la fonction qui utilise le texte, il n'y a pas
d'appel à rejouer : le corps de la fonction est alors simulé, chemin par chemin, et le résultat mène à la boucle de
déchiffrement. Clic droit › « Textes déchiffrés par cette fonction » se limite à une fonction. Les registres AVX de
32 octets ne sont pas encore simulés.

Le code est interprété par DollyDbg d'après la description des instructions de Ghidra : le programme n'avance pas, sa
mémoire ne change pas et aucun appel du système n'est fait. Cela fonctionne sous Linux et Windows, en 64 et 32 bits, même
si le programme n'est pas arrêté.

```lua
lab.emulate("decode", {lab.output, "\x04\x15", 2, "cle"}).output -- appelle la fonction en simulation
lab.emulate("build", {1}).text                                  -- texte à l'adresse rendue
lab.hiddenTexts("reveal")                                       -- textes produits par les appels de reveal
```

**Limites.** Un texte dont le déchiffrement dépend d'une valeur connue seulement à l'exécution (fichier, réseau, saisie)
n'est pas trouvé. Les instructions AVX, le code qui se modifie et les appels du système arrêtent la simulation ; `status`
et `error` le disent. Un message composé surtout de morceaux déjà visibles n'est pas listé.

### Trouver le mot de passe (`lab.solve`)

`lab.solve(f)` cherche le texte qui fait rendre à la fonction de vérification `f` autre chose que 0. La fonction est
simulée avec un texte dont les octets restent des inconnues : chaque test qui en dépend est noté sous forme d'équation, et
le solveur Z3 donne le texte qui prend l'autre chemin. Essai après essai, le solveur parcourt la fonction jusqu'à ce
qu'elle accepte. Comparaisons de caractères, XOR et additions, tables de substitution, hachages d'entrées courtes,
petites machines virtuelles, `strcmp`/`memcmp` sont traités ; la réponse est vérifiée en rejouant la fonction.

```lua
lab.solve("check")                                -- {status = "solved", input = "…", runs = n}
lab.solve("check", {size = 16, printable = false}) -- 16 octets au plus, tout octet permis
lab.solve("verify", {args = {"input", 8}})         -- verify(texte, 8)
lab.solve("main_loop", {goal = 0x401234})          -- le texte qui mène à cette adresse
```

`status` vaut `solved`, `exhausted` (tous les chemins essayés, aucun accepté) ou `limit` (temps ou essais épuisés).
Options : `size` (32 octets par défaut), `start` (premier texte essayé), `goal` et `avoid` (adresses), `runs`, `timeout`
(secondes). Le solveur est compris quand la bibliothèque Z3 est présente à la compilation ; sinon, `lab.solve` dit
qu'il manque. Les hachages solides (MD5, SHA) et les longs hachages sur toute l'entrée restent hors
de portée.

`from = "stdin"` fait de la ligne tapée l'inconnue (`fgets`, `scanf("%s")`, `getchar`, `read`) et `from = "argv"` du
premier argument du programme ; la fonction est alors appelée comme `main(argc, argv, envp)`. Pour un programme à fenêtre
Qt, `from = "window"` (relais d'un signal, `impl(1, objet…)`) ou `"window-object"` (méthode ou lambda, objet d'abord)
fait du texte d'un champ (`QLineEdit::text()` puis `toStdString()`) l'inconnue, et `QLabel::setText` affiche la réussite
(message littéral ou converti par `QString::fromUtf8`, `fromLatin1`, `fromLocal8Bit`). `success = true` donne
pour but l'affichage du message de réussite du programme, au lieu d'un résultat différent de 0.

### Trouver le mot de passe sans aide (`lab.crack`)

`lab.crack()` fait tout le travail sur le programme ouvert (programmes en console pour l'instant) :

1. il reconnaît les messages de réussite et d'échec à leurs mots (« Bravo », « Correct », « Access granted » ;
   « Raté », « Wrong », « Access denied »…) ;
2. il simule chaque fonction qui affiche la réussite, avec l'entrée venue du clavier, du premier argument du programme
   ou de l'argument de la fonction, et demande au solveur l'entrée qui l'affiche ;
3. il lance le vrai programme avec la réponse, hors du débogueur, et ne la garde que si la réussite s'affiche.

```lua
r = lab.crack()
print(r.found, r.input, r.from)          -- true  0rch3str  stdin
for _, etape in ipairs(r.story) do print(etape) end
```

Rien n'est annoncé sans réussite constatée. Pour un programme à fenêtre Qt (champ de saisie, bouton, label), la vraie
fenêtre n'est pas pilotée : la réponse est dite « vérifiée en simulation », car une exécution concrète de son code avec
cette réponse a affiché la réussite ; il reste à la taper dans le champ pour la confirmer. Le programme doit déjà être analysé ; `timeout` (secondes, 120 par défaut)
et `size` (réponse la plus longue, 32) peuvent être donnés.

Le solveur suit aussi les nombres (`scanf("%d")`, `%u`, `%x`, `sscanf`, `atoi`, `strtol`, avec la règle de dépassement
de la bibliothèque C), les fonctions de texte et de caractères courantes (`strchr`, `strstr`, `strpbrk`, `toupper`,
`isdigit`…) et exécute les autres fonctions de la bibliothèque C dans la vraie (Linux 64 bits). Le programme simulé se
croit lancé sans débogueur : `ptrace(PTRACE_TRACEME)` réussit, `getenv` ne trouve ni `LD_PRELOAD` ni `LINES`,
`IsDebuggerPresent` répond non. La réponse donnée est le plus court début de celle du solveur que le vrai programme
accepte.

## Éditeur hexadécimal

- Fichiers de toute taille et mémoire vivante du processus débogué : annuler / rétablir, modes insertion et
  remplacement, octets modifiés surlignés, signets, couleurs selon la valeur des octets.
- Les fichiers de plus de 256 Mio ne sont pas chargés : seules tes modifications occupent la mémoire, et supprimer
  plusieurs Gio s'annule comme le reste. Si la taille n'a pas changé, l'enregistrement écrit seulement les octets
  modifiés, directement dans le fichier (une coupure de courant à cet instant peut donc le laisser à moitié
  modifié). Sinon, une copie complète remplace le fichier : prévois la place sur le disque.
- Inspecteur de données : entiers de toutes tailles, flottants (16/32/64), caractères et chaînes, LEB128, dates
  (time_t, FILETIME, DOS), GUID, couleurs ; chaque valeur se modifie sur place.
- **Modèles** dans un langage proche du C qui réunit le meilleur de 010 Editor et d'ImHex : struct, union, enum,
  champs de bits, tableaux, placement `@`, conditions et boucles, attributs (`[[color]]`, `[[comment]]`…). Les
  champs sont colorés dans l'éditeur et modifiables depuis l'arbre ; exemples ELF, PE, PNG, BMP et WAV.
- Recherche : hexa avec jokers `??`, texte, UTF-16, nombres ; tout trouver, remplacer. Avec **Similitude** sous
  100 %, **Tout trouver** liste aussi les suites qui ressemblent au motif, et **Tous les fichiers ouverts** cherche
  dans chacun d'eux (voir plus bas).
- Graphe d'entropie, histogramme des octets, type de fichier, sommes CRC32 / MD5 / SHA ; comparaison de deux
  ou trois fichiers côte à côte, **report des changements** d'un fichier vers un autre (voir plus bas), et
  **patcher autonome** Linux ou Windows créé à partir de leurs différences (vérifie le
  fichier, garde une copie .bak, sait rétablir l'original ; `--apply` et `--restore` sans fenêtre).
- Opérations sur la sélection (remplir, XOR / AND / OR, addition, rotation, permutation), copie en C, Python,
  Rust, Java ou Base64.

![Éditeur hexa : modèle ELF, inspecteur de données et recherche](screenshot-hex-fr.webp)

### Comparer deux ou trois fichiers

Dans **Comparer**, choisis A et B, et si tu veux un troisième fichier C. Les vues défilent ensemble et les octets
différents à la même adresse sont surlignés. Avec trois fichiers, seul l'octet minoritaire l'est : celui qui diffère
des deux autres. Si les trois diffèrent, tous sont surlignés. Un octet absent (fichier plus court) compte comme une
différence.

La ligne sous la barre donne le nombre de plages et d'octets différents, puis le taux de **similitude** de chaque
paire (A/B, A/C, B/C) : les octets identiques à la même adresse, divisés par la taille du plus grand des deux
fichiers. **Recopier la sélection** écrit les octets sélectionnés dans un autre des fichiers comparés, à la même
adresse. Rien n'est écrit si la plage dépasse la fin du fichier d'arrivée. **Générer un patcher…** porte toujours sur
A et B.

### Recherche par similitude et blocs communs

Dans **Rechercher (hexa)**, trois réglages servent à rapprocher des fichiers :

- **Similitude** (50 à 100 %) : la part des octets du motif qui doivent être présents. Les jokers `??` ne comptent
  pas. À 75 %, un motif de quatre octets est trouvé là où trois concordent. **Tout trouver** classe les résultats par
  score, puis par adresse, et garde les 4 096 meilleurs par fichier. Une suite décalée est retrouvée, mais un octet
  inséré au milieu du motif ne provoque pas de réalignement.
- **Tous les fichiers ouverts** : le motif est cherché dans chaque fichier ouvert dans l'éditeur hexa. Pour chercher
  une plage ailleurs, sélectionne-la, fais **Ctrl+F** (le motif est rempli), puis coche la case.
- Type **Blocs communs aux fichiers ouverts** : tape une longueur minimale en octets (16 si le champ est vide).
  **Tout trouver** liste les suites identiques à la même adresse dans tous les fichiers ouverts. Un clic sur une
  ligne sélectionne le bloc dans chacun.

Avec l'un de ces réglages, **Suivant** et **Précédent** parcourent la liste des résultats. Ces deux réglages ne sont
pas mémorisés d'une session à l'autre.

### Reporter des changements dans un autre fichier

Tu as un fichier original, le même fichier modifié (un patch, un réglage), et une autre version de ce fichier où tu
veux refaire les mêmes modifications. Les adresses ne sont plus les mêmes. **Reporter des changements** (page Hexa,
ou menu Affichage) retrouve les bons endroits d'après les octets voisins.

| Fichier | Rôle |
| --- | --- |
| **A · original** | Avant modification, en lecture seule dans cet outil |
| **B · modifié** | Le même fichier après modification, en lecture seule dans cet outil |
| **C · cible** | Le fichier à adapter : lui seul est modifié |

Pour essayer, clique sur **Exemple** : trois petits fichiers s'ouvrent en mémoire, avec cinq changements entre A et
B. Le premier, à l'adresse `0x30` dans A, est proposé en `0x48` dans C : les octets à remplacer sont ceux de A et 31
des 32 octets voisins concordent. Clique sur **Appliquer à C**, puis **Ctrl+Z** dans la vue C pour annuler. Le
troisième est déjà présent dans C, le quatrième porte sur une valeur différente, et le cinquième a deux emplacements
de même score.

La liste de gauche montre chaque changement de A vers B avec la meilleure position trouvée dans C. Celle de droite
donne les emplacements proposés pour le changement choisi, jusqu'à douze. Les trois vues montrent chacune sa propre
zone. **Contexte ±** règle le nombre d'octets voisins examinés de chaque côté, de 4 à 128 (16 par défaut) : augmente-le
pour départager des suites répétées, réduis-le si les alentours du changement sont très différents dans C. Les
voisins qui changent eux-mêmes entre A et B ne comptent pas.

| État | Sens |
| --- | --- |
| Conforme à A | Les octets à remplacer sont ceux de A et le contexte concorde assez. |
| Déjà modifié | Le contenu de B est déjà à cette adresse. Il n'y a rien à appliquer. |
| Valeur différente | Le contexte désigne cet endroit, mais les octets ne sont ni ceux de A ni ceux de B. |
| Ambigu | Les deux meilleurs scores sont à cinq points ou moins l'un de l'autre. Compare les deux adresses. |
| À vérifier | Le contexte est court ou le score est faible. |
| Non localisé | Les indices ne suffisent pas. Essaie un autre contexte ou choisis l'adresse à la main. |

Pour choisir l'adresse toi-même, place le curseur dans la vue C et clique sur **Utiliser le curseur de C**.
**Appliquer à C** reporte un seul changement. Une confirmation est demandée pour une adresse choisie à la main, un
emplacement ambigu, incertain ou qui n'est pas le premier proposé, et quand la taille de C va changer (insertion ou
suppression, notée `∅` quand la plage est vide). Les positions sont recalculées après chaque modification de C. Le
fichier sur le disque ne change qu'à l'enregistrement.

Le score mesure une ressemblance d'octets : les voisins identiques comptent pour 80 points, la présence exacte des
octets de A ou de B pour 20. **Un score de 100 % ne garantit pas que la modification aura le même effet.** L'outil ne
connaît pas le format du fichier et ne recalcule ni longueurs, ni références internes, ni sommes de contrôle. Vérifie
la copie dans le programme qui l'utilise.

Limites : les trois fichiers doivent tenir en mémoire (256 Mio au plus chacun). Les 100 000 premiers changements sont
gardés. Quand A et B n'ont pas la même taille, la comparaison reprend à la première suite commune trouvée dans les
4 096 octets suivants ; une réorganisation complexe peut donc apparaître comme un seul gros changement. Au-delà de
64 Kio, la recherche dans C part de courts motifs exacts pris autour du changement, et certaines correspondances
approximatives peuvent lui échapper.

### Explorer un fichier ELF hors ligne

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

### Expliquer une instruction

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

## Programmes Windows

- Sous Windows, débogage natif (Debug API).
- Sous Linux, un `.exe` se lance directement : DollyDbg passe par Wine et s'arrête au point d'entrée du
  programme. Les `.exe` 32 bits sont suivis jusque dans le processus que Wine crée pour eux.
- Un nom de fonction sans module (`fflush`, dans « Aller à », un point d'arrêt ou `address()` en Lua) est cherché
  dans le programme, puis dans les DLL Windows, avant les bibliothèques Linux de Wine. `module!nom` désigne le
  module : `kernel32.dll!Sleep`, `kernel32!Sleep`, `libc.so.6!fflush`.

## Assistant

Le panneau Assistant relie DollyDbg à un modèle de langage, sur ta machine ou chez un service en ligne. Les actions qui modifient le programme demandent d'abord confirmation.

Sous Linux, si tu as configuré l'assistant avec ton compte, `sudo ./dollydbg` reprend ton serveur, ton modèle et
les clés associées aux adresses enregistrées. Les changements de réglages de l'assistant restent limités à cette
séance. Les modèles déjà installés tournent avec les droits de ton compte. Pour installer ou supprimer un modèle
ou enregistrer de nouveaux réglages, lance DollyDbg sans `sudo`. L'option `--clean-settings` ignore aussi ce profil.

Si tu as compilé DollyDbg, place-toi dans `build` et garde le `./` dans `sudo ./dollydbg`. La commande
`sudo dollydbg` cherche dans le `PATH` de `sudo` et peut ouvrir une autre version. Tu peux comparer les deux
avec `./dollydbg --version` et `sudo dollydbg --version`.

### Un modèle gratuit, sans rien d'autre à installer

Le bouton **Modèles gratuits…** propose des modèles libres que DollyDbg télécharge, vérifie (empreinte SHA-256) et lance
lui-même. La fenêtre indique lequel convient à ton ordinateur.

| Modèle | Téléchargement | Pour |
|---|---|---|
| Qwen4 35B | 35 Go | une bonne carte graphique et 32 Go de mémoire |
| Qwen4 35B compact | 27 Go | une mémoire plus petite |
| MiniCPM5 15B | 9 Go | une carte graphique de 12 Go, ou pas de carte graphique |
| Ornith 1.5 9B | 6 Go | une carte graphique de 8 Go |

- Un téléchargement interrompu reprend où il en était ; la fenêtre peut être fermée pendant ce temps.
- Le modèle se charge à la première question. Il s'arrête avec DollyDbg, ou après 15 minutes sans question, pour rendre
  la mémoire de la carte graphique.
- Il n'écoute que sur ton ordinateur, et rien n'est envoyé ailleurs.
- **Calcul** choisit le moteur : Vulkan convient à toutes les cartes ; CUDA est plus rapide sur une carte NVIDIA, mais
  pèse environ 670 Mo ; le processeur seul est lent.
- **Dossier…** range les modèles ailleurs, par exemple sur un autre disque. **Supprimer** rend la place.

### Un autre serveur

Le bouton **Serveur…** accepte un serveur Ollama ou compatible OpenAI (`llama-server` de llama.cpp, reconnu
automatiquement) : `http://hôte:port`, ou `unix:/chemin/du/socket` pour un socket local (Qt 6.8 ou plus).

La même fenêtre accepte une **clé d'API**, pour un `llama-server` lancé avec `--api-key` ou un service en ligne
compatible OpenAI : `https://openrouter.ai/api`, `https://api.openai.com`, `https://api.anthropic.com` ou
`https://api.deepseek.com`. La clé est rangée pour cette adresse seulement, dans un fichier à part lisible par toi
seul (`DollyDbg-keys.ini` à côté des réglages), et n'est envoyée à aucun autre serveur. La variable d'environnement
`DOLLYDBG_API_KEY`, si elle est définie, la remplace. Avec un service en ligne, le désassemblage, les octets et la
mémoire que lit l'assistant sont envoyés à ce service.

### Suivre une séance

- **Réflexion du modèle** : chaque phase de réflexion est une puce repliée, « ▸ réflexion du modèle (312 mots) », à sa
  place dans la conversation. Un clic la déplie juste en dessous, même pendant qu'elle s'écrit ; un second clic la
  replie. Le lien du résultat d'outil ouvert dans le volet du bas est surligné.
- **Modèles** : avec un service en ligne, la liste des modèles est classée par fournisseur, avec les derniers choisis
  en tête ; tape un fragment (« sonnet », « free ») pour la filtrer.
- **Copier** : le bouton à côté d'**Effacer** copie toute la conversation, avec le contenu des résultats d'outils et
  des réflexions.
- **Coût** : avec un service en ligne, la conversation affiche son coût (OpenRouter le donne), sinon le nombre de
  jetons consommés. Avec les modèles Claude, le début de la conversation est mis en cache, ce qui réduit fortement le
  coût des longues séances.
- **Journal d'observation** : la case du même nom écrit au fil de l'eau dans
  `~/.local/share/DollyDbg/assistant-session.log` les questions, la réflexion, chaque appel d'outil avec son résultat
  et les réponses (vidé au-delà de 50 Mo). Il contient tout ce que lit l'assistant : laisse-la décochée pour un
  programme confidentiel. La variable `DOLLYDBG_AI_LOG=fichier` choisit un autre fichier et passe avant la case.

Un modèle en ligne a droit à 48 allers-retours d'outils par question, un modèle local à 16 ; **Serveur…** permet de changer ce nombre (« Appels d'outils par question »). Une fois le budget épuisé, le modèle répond avec ce qu'il a trouvé : écrire « continue » lui donne un budget neuf, sans perdre ce qu'il a déjà lu.

### Travailler dans un dossier

Écris « ouvre le dossier /home/moi/projet » ou clique sur **Dossier…**, puis pose tes questions : « que fait ce
projet ? », « où est lue la configuration ? », « écris un script Python qui trie ces fichiers ». Aucun programme n'a
besoin d'être ouvert.

- **Lire** : l'assistant liste, lit et cherche dans les fichiers texte de ce dossier, sans demander.
- **Écrire** : il crée ou modifie un fichier après ton accord, différences affichées. La case **Autoriser les écritures
  (session)** supprime ces demandes pour ce dossier ; elle se décoche quand le dossier change ou se ferme. Dans la
  conversation, un clic sur l'appel d'outil montre ce qui a été écrit.
- **Annuler** rétablit le fichier d'avant la dernière écriture, sauf s'il a changé depuis. Les versions précédentes des
  fichiers modifiés restent dans `~/.local/share/DollyDbg/assistant-backups`.
- **Limites** : rien hors du dossier, même par `..` ou un lien symbolique. Les fichiers de secrets (`.env`, clés, mots de
  passe) reconnus à leur nom et le dossier `.git` ne sont ni lus ni écrits. Le dossier personnel entier ne peut pas être
  ouvert. L'assistant ne supprime aucun fichier et ne lance aucune commande : il te donne celle à taper.

Avec un service en ligne, les fichiers que lit l'assistant sont envoyés à ce service.

### Calculs et défis

Pour un défi (crackme, machine virtuelle, clé enchaînée d'un caractère à l'autre), l'assistant ne calcule pas de tête :
il écrit un court script Lua qui lit la mémoire du programme et fait le calcul exact (outil `run_script`). Ce script
ne peut que lire la mémoire et calculer : ni fichiers, ni système, ni débogueur, ni écriture, 3 secondes au plus.

Deux outils l'aident à lire un interpréteur ou un `switch` : `jump_table` donne chaque cas d'une table de sauts, avec
l'adresse et le code de son gestionnaire ; `memory_uses` dit quelles instructions d'une fonction écrivent, lisent ou
suivent un tampon (case de pile ou adresse globale), pour savoir quelle boucle utilise vraiment quelles données.

L'assistant lit aussi le C du décompilateur (`decompile`), avec l'adresse de chaque ligne : un clic sur une adresse y
mène dans le CPU. Dans la liste des fonctions, il voit d'abord celles du programme, et le nombre de celles qui viennent
d'une bibliothèque reconnue.

Si le programme cherche à détecter un débogueur (`ptrace`, `TracerPid`, `IsDebuggerPresent`…), l'assistant en est
averti : sous DollyDbg, une bonne réponse peut être refusée exprès. Active **Débogage › Cacher le débogueur** pour
masquer `ptrace` et `TracerPid` au programme ; sous Windows, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
`NtQueryInformationProcess` et `ThreadHideFromDebugger`.

### Patcher

Une fois le bug ou le contrôle trouvé, demande simplement « patch-le » ou « corrige le bug » : l'assistant propose le
nouveau code (en instructions ou en octets) et DollyDbg affiche le code avant et après. Le patch n'est écrit qu'après
ton accord ; il va dans l'onglet **Patchs** comme un patch fait à la main (désactivable, restaurable, exportable) et
reste dans la session. Une instruction coupée par le nouveau code est complétée par des `nop`, et un commentaire
rappelle la raison du patch à son adresse.

### Relevé automatique

Dans le panneau Assistant, active **Relevé automatique** pour afficher le thread, l’instruction
et la ligne source disponible à chaque arrêt, y compris après un pas à pas ou une pause.
Le relevé se masque pendant l’exécution. Pour un point de surveillance,
le relevé indique aussi la plage surveillée. Si tu as modifié l’instruction dans DollyDbg,
le relevé se met à jour dès l’édition ou la restauration pendant la pause. Il décode aussi
l’instruction d’origine si tous ses octets ont été enregistrés. Pour une sauvegarde partielle,
il indique l’adresse et les octets dont le changement est vérifiable.
Ce relevé fonctionne même sans modèle.

### Points d'arrêt, patchs et programmes compressés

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
UPX 4 place le code décompressé dans une mémoire partagée sans droit d’écriture (`/memfd:upx`) :
DollyDbg y pose quand même les points d’arrêt logiciels, les patchs et les arrêts temporaires du pas
par-dessus (F8) et du retour (Ctrl+F9), en ouvrant l’écriture le temps de les écrire, programme arrêté.
Si l’écriture reste impossible, le message propose un point d’arrêt matériel, et F8 devient un pas entrant
plutôt que de laisser le programme partir jusqu’au bout.

### Pas à pas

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

### Changements de processus et scripts Lua

Sous Linux, si le programme est terminé de l’extérieur alors qu’il est en pause,
DollyDbg ferme la session et annule les confirmations en attente.
Si le processus recharge son ELF ou exécute un autre programme sous le même PID,
DollyDbg annule la confirmation en attente et retire les points d’arrêt de l’ancienne image.
Si le même ELF est rechargé, les modifications enregistrées dans sa session restent disponibles
pour une réapplication manuelle.

À la fin du programme, le journal donne son code de sortie, ou le signal qui l’a tué. Pour un script
Lua, l’événement `exited` porte ce texte dans `ev.message`, le code dans `ev.code` (absent si le
programme a été tué) et le signal dans `ev.signal`. Un lancement refusé donne sa raison : fichier
introuvable, droits d’exécution manquants (`chmod +x`), format non reconnu.
Les programmes lancés depuis un DollyDbg `--headless` ne reçoivent pas le `QT_QPA_PLATFORM=offscreen`
qu’il pose pour lui-même (une valeur déjà présente dans l’environnement est transmise).

Un script Lua peut lancer le programme suivant depuis `dbg.onStop` lorsqu’il reçoit
`exited`. Le nouveau programme s’arrête à son propre point d’entrée. L’assistant
peut alors relire son PID, son adresse d’arrêt et ses registres avec `debug_state`.
Un rappel de condition passé à `dbg.breakpoint` appartient au point qui l’a reçu.
Si le point est restauré lors d’un lancement suivant, le script peut lui associer
une nouvelle fonction.

### Ghidra : signatures et vue d'ensemble

Sous Linux, avec `libdw` et Ghidra (testé en version 12.2), tu peux demander à l’assistant
« Quelle est la signature déclarée de la fonction arrêtée ? ». DollyDbg lance `analyzeHeadless`
en arrière-plan pour lire la déclaration DWARF du cadre sélectionné par l’assistant. Il détecte
Ghidra dans le `PATH` ou sous `/opt/ghidra`. Pour une autre installation, définis
`GHIDRA_INSTALL_DIR` sur sa racine. `DOLLYDBG_AI_NOGHIDRA=1` désactive cet outil.

Dans **Analyse › Étude Ghidra** sous Linux, clique sur **Analyser** pour étudier le fichier du programme principal.
Le panneau affiche le format, l’architecture, un extrait des bibliothèques et des imports, puis jusqu’à 8 192 fonctions.
Trie les fonctions par taille en octets ou filtre par nom, identifiant (`#12`) ou prototype. Un double-clic ou **Entrée**
ouvre le code dans le CPU si l’adresse est exécutable. Une étude partielle est signalée quand le délai est atteint.
**Relancer** demande une nouvelle analyse. **Annuler** conserve le dernier résultat affiché. L’assistant et le
panneau partagent le résultat tant que le même programme est ouvert et que son fichier n’a pas changé.

Pour une vue d’ensemble, ouvre la cible dans DollyDbg et demande par exemple **« Étudie dollytest01 »**.
Ghidra analyse le fichier du module principal et relève son format, son architecture, ses bibliothèques,
ses imports et ses fonctions. Tu peux ensuite demander **« Et quelle taille fait `entry` ? »**,
puis **« Et pour `main` ? »**. DollyDbg lit la taille dans l’index de la cible et signale les
noms introuvables. Si plusieurs fonctions portent le même nom, réponds avec l’un des identifiants
proposés, par exemple `#12`. Sur un binaire sans symboles, Ghidra peut attribuer des noms
automatiques aux fonctions. Les listes de la vue d’ensemble sont des échantillons.

### Fichiers core

Pour examiner un plantage après la fin du processus, clique sur **Ouvrir un core…** dans
le panneau Assistant et choisis un core ELF x86 Linux non compressé. DollyDbg utilise GDB
avec Python pour lire le signal enregistré, le PID, le TID sélectionné et le nombre de threads.
**Fermer le core** ramène la conversation au débogueur. En Lua, utilise `ai.core(chemin)`,
`ai.tool("gdb_core_summary")` puis `ai.core(nil)`.

### Calculatrice de programmeur

Ouvre **Affichage › Greffons › Calculatrice**. Tu peux faire un calcul sans ouvrir de programme.
Choisis **8, 16, 32 ou 64 bits** et une base de saisie. Seuls les nombres sans préfixe suivent cette base.
Le même nombre s’écrit `0x10`, `#16`, `0b10000` ou `0o20`. Chaque opération garde les bits de poids faible
selon la largeur choisie. En 8 bits, `0xFF + 1` donne donc zéro.

- En mode **HEX, 8 bits**, tape `80`, clique sur **XOR** et tape `A`. Laisse le compteur à **1 b** et clique
  sur **ROL**. Le résultat passe de `0x8A` à `0x15`. **ROR** effectue la rotation inverse. Le compteur à gauche
  de **ROL** est toujours décimal. Les boutons agissent sur la sélection ou sur la formule entière.
- Dans la formule, tu peux aussi écrire `rol(0x80 ^ 0xA, #1)`. Les décalages **SHL** et **SHR** insèrent des
  zéros, **SAR** conserve le signe. Les rotations réintroduisent les bits sortants à l’autre bout du mot.
  Les opérateurs `& | ^ ~ << >>`, les parenthèses, `+ - * / %`, `bswap(x)` et `popcnt(x)` sont disponibles.
  La division et le reste utilisent les valeurs non signées.
- La ligne **BIN** présente les bits du poids fort au poids faible. Clique sur un bit pour remplacer la formule
  par la valeur modifiée. **Ctrl+Z** restaure la formule. L’icône à droite de chaque ligne copie la valeur.
- **Entrée** ou **=** conserve le calcul dans **Historique**. Ce menu rappelle les 30 derniers calculs de la
  fenêtre avec leur base et leur largeur. Une formule rappelée est recalculée avec les registres actuels.
- À l’arrêt, **Registres** insère un nom dans la formule. Les expressions d’adresse comme `[rsp + 8]` restent
  disponibles. **CPU** et **Hexa** ouvrent le résultat dans la vue correspondante.

## Lua, greffons et interface

Dans l’éditeur de la **Console Lua**, **Ouvrir** (Ctrl+O) charge un fichier sans l’exécuter.
**Enregistrer** (Ctrl+S) écrit le script en UTF-8. La flèche du bouton propose **Enregistrer sous…**.
Saisis ton code en haut et clique sur **Exécuter** juste sous l’éditeur (Ctrl+Entrée).
Le code reste modifiable. Les résultats et les erreurs s’ajoutent en bas. **Effacer** vide uniquement la sortie.

- Console **Lua** : mémoire, symboles, désassemblage, table de triche, débogueur, analyse ; complétion par Tab,
  scripts de démarrage (dossier `autorun`, `--script`). La table `ui` pilote l'interface : `ui.page("analysis")`,
  `ui.show("functions")`, `ui.code(a)`, `ui.graph(a)`, `ui.resize(l, h)` et `ui.screenshot(fichier[, panneau])`, qui
  enregistre une capture de la fenêtre ou d'un panneau (aussi en `--headless`). Les captures des tutoriels sont
  produites ainsi : `scripts/tutorial-captures.sh`. `hexTemplate(a, modèle)` applique un modèle de l'éditeur hexa à
  la mémoire du processus, avec `a` pour base, même si un fichier est ouvert dans l'éditeur hexa.
  `help()` dans la console liste toute l'API.
- **Adresses** : un entier ou une expression (`chenille-neon+13EE78`, `[pgame]+18C`, `main+10`). Les noms complets
  du panneau Fonctions sont acceptés tels quels : `address("<chenille_neon::game::Game>::update")`,
  `"takeDamage(Player*, int)"+4` (entre guillemets si le nom contient `+` ou `-`).
- **Patchs** : `patch(a, "nop; nop")` (instructions), `patch(a, {0x90, 0x90})` ou `patch(a, {bytes = "90 90"})`
  modifie le code comme <kbd>F2</kbd> : le patch apparaît dans l'onglet Patchs et dans la session. `unpatch(a)` le
  désactive (il reste dans la liste), `repatch(a)` le réapplique, `unpatch(a, true)` l'oublie ; `patches()` rend la
  liste (`address`, `size`, `original`, `patched`, `active`).
- **Débogueur** : en plus des pas à pas et points d'arrêt, `dbg.restart()` relance le dernier programme lancé (mêmes
  arguments) et `dbg.terminate()` le termine, comme le menu Débogage.
- **Triche** : `loadTable(fichier)` ouvre une table (`.cmt` ou `.ct`), `saveTable(fichier)` l'enregistre,
  `addScript(description, script)` ajoute une ligne de script (inactive, `setActive` l'active). La table `scan`
  pilote le panneau Recherche de valeurs : `scan.first({value = 100, type = "int32"})` (ou `scan.first(100)`) puis
  `scan.next({compare = "decreased"})` rendent le nombre de résultats, `scan.results([max])` les adresses et valeurs,
  `scan.reset()` recommence. Types : `byte`, `int16`, `int32`, `int64`, `float`, `double`, `string`, `string16`,
  `bytes` ; comparaisons : `exact`, `greater`, `less`, `between` (avec `value2`), `unknown`, `increased`,
  `increasedBy`, `decreased`, `decreasedBy`, `changed`, `unchanged`.
- **Résultats et filtres** : `ui.references(a)` remplit le panneau Résultats avec les références à `a` (comme
  <kbd>X</kbd>), `ui.fieldAccesses(décalage[, a[, taille]])` avec les accès au même champ, `ui.results(titre, liste)`
  avec vos propres adresses ; `ui.filter("functions", "update")` règle le filtre des panneaux Fonctions, Chaînes et
  Résultats.
- **Assistant** : `ai.ask(question, function(réponse, erreur) … end)` interroge le modèle du serveur choisi dans le
  panneau. Sans personne pour confirmer, les actions qui font avancer le programme sont refusées au modèle (il le
  dit dans sa réponse) ; `ai.allowActions(true)` les autorise sans confirmation. Avec
  `ai.ask(question, fonction, {panel = true})`, la question est posée **dans le panneau Assistant** : réflexion,
  outils et demandes d'accord y sont visibles ; `onAction = function(description) return true end` répond aux
  demandes (faux : refus, nil : laisse la demande ouverte, `ai.confirm(true | false)` y répond plus tard ; sans
  fenêtre, la demande est écrite dans le journal). `timeout = secondes` abandonne une question trop longue.
  `ai.server([adresse])` et `ai.model([nom])` lisent ou choisissent le serveur et le modèle.
  `ai.folder(chemin[, {write = true}])` ouvre un dossier de travail pour `ai.ask` (lecture seule sans `write`).
- Les scripts `.lua` du dossier **autorun** s'exécutent à chaque démarrage (Console › Démarrage › Ouvrir le dossier
  des scripts de démarrage) : `~/.local/share/DollyDbg/autorun` sous Linux, `%LOCALAPPDATA%\DollyDbg\autorun` sous
  Windows. Les scripts de l'ancien dossier (`~/.local/share/DollyDbg/DollyDbg/autorun`, ou
  `%APPDATA%\DollyDbg\DollyDbg\autorun`) y sont déplacés au premier lancement.
- **Greffons** Qt qui ajoutent leurs propres panneaux. Les greffons fournis dépendent des options de compilation.
  - **Calculatrice** — opérations sur les bits et conversions, si le greffon d’exemple est activé.
  - **UPX Unpack** — choisir un exécutable compressé avec UPX pour obtenir une copie décompressée à côté
    de l’original (par exemple `jeu.unpacked.exe`). Utilise l'UPX fourni, téléchargé ou installé (voir plus haut).
    Une signature UPX modifiée (ELF, PE) ou effacée (PE) et des sections `UPX0` / `UPX1` renommées (PE), que `upx -d`
    refuse, sont réparées sur une copie.
  - **Traceur d'appels** — ouvrez **Débogage → Traceur d'appels** avec `Ctrl+Maj+T`. Dans **Fonctions**,
    un clic droit puis **Ajouter au traceur d'appels** propose l’adresse sélectionnée. La première sélection
    remplace la liste par défaut et conserve les noms saisis à la main. Cliquez sur **Tracer** pour enregistrer
    les appels, leurs arguments, leur valeur de retour et l’appelant.
  - **Fiche de sécurité** — les protections d'un module (PIE, NX, RELRO, canari, FORTIFY, CET ; ASLR, DEP, CFG,
    SafeSEH), et ses segments avec leurs droits et leur entropie.
  - **Gadgets ROP** — cherche les gadgets ROP du code exécutable, avec filtre, exclusion d'octets interdits et
    export Python.
- Pages Débogage, Mémoire, Triche, Analyse, Hexa et Labo, chacune avec sa disposition ; chaque outil est un panneau
  utilisable sur n'importe quelle page.
- Interface en **français** ou en **anglais**.

## Installation

**Windows : installateur.** Il installe DollyDbg pour toi seul, sans droits d'administrateur, et propose une entrée
dans le menu Démarrer et un raccourci sur le bureau. Ces choix sont retenus par les mises à jour.

**Windows : mises à jour.** Au démarrage (au plus une fois par jour), DollyDbg demande à GitHub la dernière release ;
si elle est plus récente, **Installer** la télécharge et vérifie son empreinte SHA-256. La version installée lance le
nouvel installateur en mode silencieux, qui remplace DollyDbg et le relance ; la version portable remplace ses propres
fichiers (son dossier doit être accessible en écriture). Menu Aide : *Rechercher les mises à jour…*, et une option
pour couper la vérification au démarrage.

**Linux : droits de débogage.** Lancer un programme depuis DollyDbg (Ctrl+L) fonctionne tel quel.
S'attacher à un processus déjà lancé demande `kernel.yama.ptrace_scope = 0`
(`sudo sysctl kernel.yama.ptrace_scope=0`) ou la capacité `CAP_SYS_PTRACE`.

> Le logiciel s'appelait auparavant *Dollydebug* : au premier lancement, ses réglages et ses sessions
> (`~/.config/Dollydebug`, `~/.local/share/Dollydebug`) sont repris sous le nouveau nom.

## Exécution conditionnelle

Le menu Débogage › Pas à pas propose, en plus des pas à pas classiques :

- **Exécuter jusqu'au ret** (Ctrl+F9) : les `call` sont exécutés en entier, et le programme s'arrête **sur** le
  `ret` de la fonction en cours, avant qu'il ne s'exécute. La valeur de retour (`rax`) est encore modifiable.
- **Exécuter jusqu'au prochain saut** (Ctrl+F8) : arrêt sur le prochain `jmp`, saut conditionnel ou `ret`, avant
  qu'il ne s'exécute. Les drapeaux disent s'il va sauter ; vous pouvez encore les changer.
- **Exécuter jusqu'au code du programme** (Alt+F9) : arrêté dans une bibliothèque (libc, DLL de Wine), DollyDbg
  cherche dans la pile l'adresse de retour vers le module principal et continue jusque-là.
- **Exécuter jusqu'à une condition…** (Maj+F4) : avance instruction par instruction jusqu'à ce qu'une expression
  soit vraie (`rax == 5`, `[rbp-0x14] == 1`, `rip == 0x401234`), au plus le nombre d'instructions choisi, en
  exécutant les `call` en entier ou non. C'est plus lent qu'un point d'arrêt conditionnel, mais la condition est
  vérifiée après chaque instruction, où qu'elle soit.

Les scripts Lua ont `dbg.runToRet()`, `dbg.runToBranch()`, `dbg.runToUser()` et
`dbg.runUntil(condition[, max[, parDessusLesCall]])`. L'assistant les utilise par l'action `step`
(`to_ret`, `to_branch`, `to_user_code`, `until`), toujours avec votre accord.

**Sortie du programme** (Linux) : ce qu'un programme lancé par DollyDbg écrit sur sa sortie standard et d'erreur
s'affiche dans le panneau du même nom, vidé à chaque lancement (couleurs du terminal retirées, messages de débogage
de Wine écartés). Le programme écrit dans un pseudo-terminal : il voit un terminal, et sa sortie arrive ligne par
ligne. En Lua, `dbg.output()` renvoie ce texte.

## Raccourcis et ligne de commande

| Action | Raccourci |
|---|---|
| Panneau visible suivant ou précédent | Ctrl+Tab / Ctrl+Maj+Tab |
| Onglet ouvert suivant ou précédent dans ce panneau | Alt+Page suivante / Alt+Page précédente |
| Palette de commandes / aide du panneau | Ctrl+K / F1 |
| Ouvrir un processus (un script dans l’éditeur Lua) / lancer un programme | Ctrl+O / Ctrl+L |
| Continuer / continuer sans le signal / pause | F9 / Maj+F9 / F12 |
| Pas à pas détaillé / principal / sortant | F7 / F8 / Maj+F8 |
| Ligne de source suivante / entrer dans la ligne | F10 / F11 |
| Exécuter jusqu'au curseur / point d'arrêt | F4 / F5 |
| Exécuter jusqu'au ret / au prochain saut / au code du programme | Ctrl+F9 / Ctrl+F8 / Alt+F9 |
| Exécuter jusqu'à une condition… | Maj+F4 |
| Références croisées / graphe / commentaire / étiquette (dans le CPU) | X / G / ; / N |
| Décompiler la fonction | F6 |
| Revenir / avancer dans le CPU | Retour arrière ou Alt+Gauche / Alt+Droite |
| Références à la ligne choisie (panneaux Fonctions et Chaînes) | X |
| Analyser le module du CPU (Analyse) | Ctrl+Maj+A |
| Ouvrir un fichier dans l'éditeur hexa / exécuter un modèle | Ctrl+Maj+H / F5 |
| Enregistrer le script dans l’éditeur Lua, le fichier dans l’éditeur hexa ou la table de triche ailleurs | Ctrl+S |

En ligne de commande : `dollydbg --run <programme>`, `--attach <pid>`, `--table <fichier.cmt>`,
`--script <fichier.lua>`, `--lang fr|en|auto`, `--no-plugins`, `--hex <fichier>` (ou simplement les noms de fichiers).

`--headless` exécute les scripts sans fenêtre (`print()` et le journal sur la sortie standard, le script finit par
`quit([code])`). En cas d’appels répétés, le premier code de sortie est conservé. Il lit les réglages de l'utilisateur (serveur et clé de l'assistant…) mais ce que le script change
part dans un dossier temporaire. `--clean-settings` part de réglages vierges (ni disposition, ni journal, ni serveur
ou clé de l'assistant, ni scripts autorun ou greffons de l'utilisateur), dans un dossier temporaire supprimé à la fin :
utile pour des captures ou des tests reproductibles. `--ai-url <adresse>` et `--ai-model <nom>` choisissent le serveur
et le modèle de l'assistant (avec `--headless` ou `--clean-settings`, pour cette exécution seulement).

Les [tutoriels](https://antidote1911.github.io/dollydbg/tutoriels/), installés avec DollyDbg (**Aide › Tutoriels…**),
reprennent pas à pas, captures à l'appui, les usages courants : premiers pas, crackme, patch et patcher, table de
triche, analyse statique, programme compressé, assistant, Lua, éditeur hexa et Wine. <kbd>F1</kbd> dans un panneau
ouvre son aide (`docs/aide.html`).
