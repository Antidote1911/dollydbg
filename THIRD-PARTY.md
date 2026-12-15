# Composants tiers

| Composant | Licence | Utilisation |
|---|---|---|
| [Qt 6](https://www.qt.io/) | LGPL-3.0 | Interface |
| [Qt Advanced Docking System](https://github.com/githubuser0xFFFF/Qt-Advanced-Docking-System) 5.1.1 | LGPL-2.1 | Panneaux ancrables (lié statiquement ; sources publiques, relinkable) |
| [Capstone](https://www.capstone-engine.org/) | BSD-3-Clause | Désassemblage x86 / x64 |
| [Lua](https://www.lua.org/) 5.4 / 5.5 | MIT | Console de scripts (bibliothèque du système, ou 5.4.7 téléchargé et compilé avec `DOLLYDBG_BUNDLED_LUA`) |
| [elfutils](https://sourceware.org/elfutils/) libdw / libelf | LGPL-3.0-or-later ou GPL-2.0-or-later | Lignes de code source DWARF (facultatif, lié dynamiquement) |
| [raw_pdb](https://github.com/MolecularMatters/raw_pdb) | BSD-2-Clause | Lecture des fichiers PDB (`third_party/raw_pdb`, copie non modifiée, voir `VERSION.txt`) |
| [libxm](https://github.com/Artefact2/libxm) | WTFPL v2 | Musique des trainers (`third_party/libxm`) |
| [UPX](https://upx.github.io/) 5.3.1 | GPL-2.0 ou ultérieure, avec l'exception UPX | Exécutable séparé, fourni avec les versions officielles (`upx`, `upx.exe`) et téléchargé à la demande : compression des trainers, patchers et loaders, décompression sur disque. Licence dans `licenses/upx` |
| [DejaVu Sans](https://dejavu-fonts.github.io/) | Licence Bitstream Vera / DejaVu (libre) | Police du jeu d'exemple Chenille Néon (`examples/chenille-neon/assets/font.ttf`) |
| [macroquad](https://github.com/not-fl3/macroquad), [gilrs](https://gitlab.com/gilrs-project/gilrs) | MIT ou Apache-2.0 | Jeu d'exemple Chenille Néon (dépendances Cargo, non incluses dans DollyDbg) |
| Thème de [Hydra64](https://github.com/Antidote1911/Hydra64) | GPL-3.0 | Palette, feuille de style, icônes (`src/ui/theme.*`, `resources/style`) |

edb-debugger (GPL-2.0) sert de **référence de lecture uniquement** : aucun code n'en est repris.
