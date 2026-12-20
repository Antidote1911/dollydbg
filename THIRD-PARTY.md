# Composants tiers

| Composant | Licence | Utilisation |
|---|---|---|
| [Qt 6](https://www.qt.io/) | LGPL-3.0 | Interface |
| [Qt Advanced Docking System](https://github.com/githubuser0xFFFF/Qt-Advanced-Docking-System) 5.1.1 | LGPL-2.1 | Panneaux ancrables (lié statiquement ; sources publiques, relinkable) |
| [Capstone](https://www.capstone-engine.org/) | BSD-3-Clause | Désassemblage x86 / x64 |
| [Lua](https://www.lua.org/) 5.4 / 5.5 | MIT | Console de scripts (bibliothèque du système, ou 5.4.7 téléchargé et compilé avec `DOLLYDBG_BUNDLED_LUA`) |
| [elfutils](https://sourceware.org/elfutils/) libdw / libelf | LGPL-3.0-or-later ou GPL-2.0-or-later | Lignes de code source DWARF (facultatif, lié dynamiquement) |
| [raw_pdb](https://github.com/MolecularMatters/raw_pdb) | BSD-2-Clause | Lecture des fichiers PDB (`third_party/raw_pdb`, copie non modifiée, voir `VERSION.txt`) |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12.2, décompilateur | Apache-2.0 | Traduction du code en C et exécution simulée : moteur C++ et description des processeurs x86 (`third_party/ghidra`, copie non modifiée, voir `VERSION.txt`, `LICENSE` et `NOTICE`) |
| Ghidra 12.2, données d'analyse | Apache-2.0 | Reconnaissance des fonctions de Visual C++ : bases « Function ID » converties par `scripts/functionid/BuildFunctionId.java` (`resources/functionid/*.fid`), calcul d'empreinte et choix des noms réécrits en C++ (`src/decompiler/fingerprint.cpp`, `functionid.cpp`) ; débuts de fonctions (`src/engine/functionstarts.inc`, produit par `scripts/functionid/function_starts.py`) ; fonctions sans retour (`src/engine/noreturn.cpp`, d'après ses listes) |
| [Z3](https://github.com/Z3Prover/z3) | MIT | Solveur de `lab.solve` (facultatif). L’AppImage lie statiquement la version 4.16.0 et contient sa licence dans `usr/share/licenses/dollydbg/z3`. |
| [zlib](https://zlib.net/) 1.3.1 | zlib | Fournie avec le décompilateur de Ghidra (`third_party/ghidra/zlib`) |
| En-têtes de [mingw-w64](https://www.mingw-w64.org/) et de la [glibc](https://sourceware.org/glibc/) | Domaine public, ZPL-2.1 ; LGPL-2.1-or-later | Noms et types des fonctions de Windows et de la libc, extraits par `scripts/make_prototypes.py` (`resources/decompiler/*.txt`) |
| [libxm](https://github.com/Artefact2/libxm) | WTFPL v2 | Musique des trainers (`third_party/libxm`) |
| [UPX](https://upx.github.io/) 5.3.1 | GPL-2.0 ou ultérieure, avec l'exception UPX | Exécutable séparé, fourni avec les versions officielles (`upx`, `upx.exe`) et téléchargé à la demande : compression des trainers, patchers et loaders, décompression sur disque. Licence dans `licenses/upx` |
| [llama.cpp](https://github.com/ggml-org/llama.cpp) b13338 | MIT | Programme séparé, non fourni : téléchargé à la demande (release officielle, Vulkan ou CUDA) pour lancer les modèles gratuits de l'assistant |
| [Qwen4 35B](https://huggingface.co/Qwen/Qwen4-35B-A3B) (conversion [Unsloth](https://huggingface.co/unsloth/Qwen4-35B-A3B-GGUF)), [MiniCPM5 15B](https://huggingface.co/openbmb/MiniCPM5-15B-A2.5B-GGUF), [Ornith 1.5 9B](https://huggingface.co/ornith-ai/Ornith-1.5-9B-GGUF) | Apache-2.0 ; MIT pour Ornith | Modèles de l'assistant, non fournis : téléchargés à la demande |
| [DejaVu Sans](https://dejavu-fonts.github.io/) | Licence Bitstream Vera / DejaVu (libre) | Police du jeu d'exemple Chenille Néon (`examples/chenille-neon/assets/font.ttf`) |
| [macroquad](https://github.com/not-fl3/macroquad), [gilrs](https://gitlab.com/gilrs-project/gilrs) | MIT ou Apache-2.0 | Jeu d'exemple Chenille Néon (dépendances Cargo, non incluses dans DollyDbg) |
| Thème de [Hydra64](https://github.com/Antidote1911/Hydra64) | GPL-3.0 | Palette, feuille de style, icônes (`src/ui/theme.*`, `resources/style`) |

edb-debugger (GPL-2.0) sert de **référence de lecture uniquement** : aucun code n'en est repris.
