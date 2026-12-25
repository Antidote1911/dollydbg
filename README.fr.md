<p align="center">
  <img src="https://raw.githubusercontent.com/Antidote1911/dollydbg/main/resources/icons/dollydbg.svg" width="96" alt="Icône de DollyDbg">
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
  <a href="https://antidote1911.github.io/dollydbg/"><img src="https://img.shields.io/badge/documentation-site-2ea44f" alt="Documentation"></a>
  <img src="https://img.shields.io/badge/C%2B%2B20-Qt%206-blue" alt="C++20 / Qt 6">
</p>

![DollyDbg arrêté sur un point d'arrêt](https://antidote1911.github.io/dollydbg/screenshot-debugger-fr.webp)

DollyDbg permet de regarder à l'intérieur d'un programme en marche : l'arrêter où l'on veut, voir ce qu'il fait,
le modifier, et garder ce qu'on a appris pour la fois suivante. Il fonctionne avec les programmes Linux et
Windows, avec ou sans leur code source.

## Ce que tu peux faire

**Déboguer un programme.** Lance un programme ou attache-toi à un programme déjà en marche, puis mets-le en pause,
avance pas à pas et arrête-toi sur des points d'arrêt. Registres, pile, mémoire et threads restent sous
les yeux. Tes commentaires, étiquettes et patchs sont enregistrés avec le programme.

**Comprendre du code sans ses sources.** DollyDbg trouve les fonctions, les chaînes et les références croisées en
une fraction de seconde, et dessine le graphe de chaque fonction. Il lit les symboles de débogage (DWARF, PDB)
quand ils existent, retrouve les classes des programmes Delphi et C++Builder, et reconnaît les fonctions de
bibliothèque des programmes Visual C++ et Rust livrés sans symboles.

**Trouver et modifier des valeurs en mémoire.** Retrouve une valeur comme un score ou un nombre de vies,
gèle-la dans une table de triche, suis les pointeurs, puis fais de tes modifications un trainer ou un patcher
autonome pour Linux ou Windows.

**Éditer des fichiers binaires.** L'éditeur hexa ouvre des fichiers de toute taille et la mémoire du programme
débogué. Il décode les formats de fichiers avec des modèles, inspecte les données, cherche et remplace, compare
deux ou trois fichiers côte à côte, et reporte les changements d'un fichier dans une autre version, même quand les
adresses ont bougé.

**Déboguer des programmes Windows sous Linux.** Ouvre directement un `.exe` : DollyDbg le lance avec Wine et
s'arrête à son point d'entrée. Sous Windows, le débogage est natif.

**Interroger l'assistant.** Installe en un clic un modèle gratuit qui tourne sur ta machine (Qwen4…), ou relie le
tien (Ollama, llama.cpp), pour expliquer une instruction, avancer pas à pas, poser des points d'arrêt ou résumer un programme. Toute action qui modifie le
programme est d'abord confirmée.

**Automatiser et étendre.** Une console et des scripts Lua pilotent le débogueur. Des greffons ajoutent leurs
propres panneaux : un décompresseur UPX, un traceur d'appels, une fiche de sécurité et un chercheur de gadgets ROP
sont fournis.

Chaque outil est un panneau qui se place n'importe où, sur six pages : Débogage, Mémoire, Triche, Analyse,
Hexa et Labo. L'interface est en français ou en anglais.

<p align="center">
  <img src="https://antidote1911.github.io/dollydbg/screenshot-analysis-fr.webp" width="49%" alt="Page Analyse : liste des fonctions et graphe d'une fonction">
  <img src="https://antidote1911.github.io/dollydbg/screenshot-hex-fr.webp" width="49%" alt="Éditeur hexa : modèle ELF, inspecteur de données et recherche">
</p>

## Télécharger

La dernière version est sur la page [Releases](https://github.com/Antidote1911/dollydbg/releases) :

| Système | Fichier | Utilisation |
|---|---|---|
| Linux x86-64 | `DollyDbg-<version>-x86_64.AppImage` | `chmod +x DollyDbg-*.AppImage`, puis l'exécuter |
| Windows x64 | `DollyDbg-<version>-windows-x64-setup.exe` | Installateur (sans droits d'administrateur) |
| Windows x64 | `DollyDbg-<version>-windows-x64.zip` | Version portable : décompresser, puis lancer `dollydbg.exe` |

Sous Windows, DollyDbg cherche les mises à jour au démarrage et les installe en un clic. Sous Linux, s'attacher à un programme déjà lancé demande un
réglage du système : voir les [notes d'installation](https://github.com/Antidote1911/dollydbg/blob/main/docs/user-guide.fr.md#installation).

## Premiers pas

1. **Ctrl+L** lance un programme, **Ctrl+O** choisit un processus en cours.
2. **F5** pose un point d'arrêt, **F9** continue, **F7** et **F8** avancent pas à pas.
3. **F1** ouvre le guide à la section du panneau en cours.

Dix [tutoriels](https://antidote1911.github.io/dollydbg/tutoriels/) pas à pas, captures à l'appui : premiers pas, crackme,
patch et patcher autonome, table de triche, analyse statique, programme compressé, assistant, Lua, éditeur hexa et
programmes Windows sous Wine. Ils utilisent les programmes d'exemple du dossier [`examples`](examples), dont le jeu
Chenille Néon.

## En savoir plus

- **[Site de documentation](https://antidote1911.github.io/dollydbg/)** : fonctions, téléchargements, premiers pas et tutoriels.
- [Guide de DollyDbg](https://github.com/Antidote1911/dollydbg/blob/main/docs/user-guide.fr.md) : toutes les fonctions en détail, l'assistant, les raccourcis et la
  ligne de commande.
- [Compiler DollyDbg](https://github.com/Antidote1911/dollydbg/blob/main/docs/building.fr.md) : compilation sous Linux et Windows, options CMake, architecture et
  greffons.

## Licence et crédits

DollyDbg est un logiciel libre sous licence [GPL-3.0](LICENSE), développé par
[Antidote1911](https://github.com/Antidote1911).

Le thème vient de [Hydra64](https://github.com/Antidote1911/Hydra64). DollyDbg
utilise Qt, Qt Advanced Docking System, Capstone, Lua, elfutils, raw_pdb et libxm : voir
[THIRD-PARTY.md](THIRD-PARTY.md). edb-debugger, ImHex et 010 Editor ont servi de références ; aucun code n'en est repris.
