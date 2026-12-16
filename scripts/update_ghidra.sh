#!/bin/sh
# Compare la copie du décompilateur de Ghidra (third_party/ghidra) à un clone du dépôt, ou la met à jour.
# Usage : scripts/update_ghidra.sh [--write] <clone de github.com/NationalSecurityAgency/ghidra>
# Seuls les fichiers déjà présents sont repris : un fichier ajouté par Ghidra se signale à la compilation.
set -eu
write=
[ "${1:-}" = --write ] && { write=1; shift; }
[ $# -eq 1 ] || { sed -n 3p "$0" >&2; exit 2; }
from=$(cd "$1" && pwd)
cd "$(dirname "$0")/../third_party/ghidra"
different=0
check() { # fichier, dossier d'origine
    cmp -s "$1" "$from/$2/$(basename "$1")" && return
    different=$((different + 1))
    echo "$1"
    [ -z "$write" ] || cp "$from/$2/$(basename "$1")" "$1"
}
for f in cpp/*; do check "$f" Ghidra/Features/Decompiler/src/decompile/cpp; done
for f in zlib/*; do check "$f" Ghidra/Features/Decompiler/src/decompile/zlib; done
for f in languages/*; do check "$f" Ghidra/Processors/x86/data/languages; done
for f in LICENSE NOTICE; do check "$f" .; done
echo "$different fichier(s) différent(s)${write:+, repris}"
[ -n "$write" ] || [ "$different" -eq 0 ]
