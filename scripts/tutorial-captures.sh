#!/bin/sh
# Refait les captures d'un tutoriel (ou de tous) : docs/tutoriels/captures/NN-*.lua pilote DollyDbg sans fenêtre visible
# (ui.page, ui.code, ui.screenshot…), dans un serveur X virtuel pour les jeux, en français ou en anglais (TUTO_LANG).
#   scripts/tutorial-captures.sh [docs/tutoriels/captures/01-premiers-pas.lua …]
# Variables passées aux scripts : SRC (dépôt), BUILD (dossier de compilation), SHOTS (dossier des images, PNG),
# CHENILLE (binaire de Chenille Néon). Les PNG sont ensuite convertis en WebP dans docs/tutoriels/img.
# Réglages vierges à chaque script (--clean-settings : ni disposition, ni journal, ni serveur de l'assistant de l'utilisateur).
# TUTO_LANG=en : interface et notes en anglais, images dans docs/tutorials/img.
# TUTO_AI_URL et TUTO_AI_MODEL, s'ils sont définis, choisissent le serveur et le modèle de l'assistant.
set -eu
SRC=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD:-$SRC/build}
CHENILLE=${CHENILLE:-$SRC/examples/chenille-neon/target/release/chenille-neon}
TUTO_LANG=${TUTO_LANG:-fr}
IMG=$SRC/docs/tutoriels/img
[ "$TUTO_LANG" != en ] || IMG=$SRC/docs/tutorials/img
[ "$#" -gt 0 ] || set -- "$SRC"/docs/tutoriels/captures/*.lua
if [ ! -x "$CHENILLE" ]; then
    cargo build --release --manifest-path "$SRC/examples/chenille-neon/Cargo.toml"
fi
for script in "$@"; do
    name=$(basename "$script" .lua)
    SHOTS=$(mktemp -d)
    set -- # options de l'assistant (la liste des scripts est déjà lue par for)
    [ -n "${TUTO_AI_URL:-}" ] && set -- --ai-url "$TUTO_AI_URL"
    [ -n "${TUTO_AI_MODEL:-}" ] && set -- "$@" --ai-model "$TUTO_AI_MODEL"
    echo "== $name"
    env -u WAYLAND_DISPLAY SRC="$SRC" BUILD="$BUILD" SHOTS="$SHOTS" CHENILLE="$CHENILLE" TUTO_LANG="$TUTO_LANG" \
        xvfb-run -a -s "-screen 0 1600x1000x24" \
        "$BUILD/dollydbg" --headless --clean-settings --no-plugins --lang "$TUTO_LANG" "$@" --script "$script"
    for png in "$SHOTS"/*.png; do
        [ -e "$png" ] || continue
        magick "$png" -quality 88 "$IMG/$(basename "$png" .png).webp"
        echo "   $(basename "$png" .png).webp"
    done
    rm -rf "$SHOTS"
done
