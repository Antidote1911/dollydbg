#!/usr/bin/env bash
# Écrit l'include NSIS des fichiers installés (macro RemoveInstalledFiles), à partir du dossier DollyDbg du zip :
# l'installateur s'en sert pour remplacer la version précédente, le désinstalleur pour ne supprimer que ce qu'il a
# installé (jamais tout le dossier choisi). Le dossier plugins, qui peut contenir des greffons de l'utilisateur,
# n'est vidé que de ses propres fichiers.
# Usage : filelist.sh <dossier DollyDbg> <sortie.nsh>
set -euo pipefail
src=$1
out=$2
win() { printf '%s' "$1" | tr '/' '\\'; }
{
    echo '!macro RemoveInstalledFiles'
    while IFS= read -r -d '' entry; do
        name=${entry#"$src"/}
        if [[ -d $entry && $name != plugins ]]; then
            echo "  RMDir /r \"\$INSTDIR\\$(win "$name")\""
        elif [[ -f $entry ]]; then
            echo "  Delete \"\$INSTDIR\\$(win "$name")\""
        fi
    done < <(find "$src" -mindepth 1 -maxdepth 1 -print0 | sort -z)
    if [[ -d $src/plugins ]]; then
        while IFS= read -r -d '' f; do echo "  Delete \"\$INSTDIR\\$(win "${f#"$src"/}")\""; done \
            < <(find "$src/plugins" -type f -print0 | sort -z)
        while IFS= read -r -d '' d; do echo "  RMDir \"\$INSTDIR\\$(win "${d#"$src"/}")\""; done \
            < <(find "$src/plugins" -depth -type d -print0)
    fi
    echo '!macroend'
} > "$out"
