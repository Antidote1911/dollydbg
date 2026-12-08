#!/usr/bin/env bash
# Banc d'essai de l'assistant de DollyDbg sur de petits défis de débogage.
# Usage : tests/assistant/run.sh [essais par défi (3)] [modèle (celui des préférences)] [défi…]
# Il faut un serveur Ollama local. Les réponses complètes vont dans build/assistant/<défi>.<n>.log.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$root/build/assistant
runs=${1:-3}
model=${2:-}
shift 2 2>/dev/null || shift $#
mkdir -p "$out"

declare -A mode question expect flags
mode[c1_null]=crash;          question[c1_null]="Pourquoi le programme plante-t-il ?"
expect[c1_null]="timeout;null|nul|nullptr|0x0|absent|inexistant"
mode[c2_divzero]=crash;       question[c2_divzero]="Pourquoi le programme plante-t-il ?"
expect[c2_divzero]="average;zéro|zero;countabove|aucun|kept|20"
mode[c3_overflow]=crash;      question[c3_overflow]="Pourquoi le programme s'arrête-t-il avec abort ?"
expect[c3_overflow]="greet;strcat|strcpy;16|tampon|buffer|débord|dépass|overflow"
mode[c4_hang]=hang;           question[c4_hang]="Le programme ne se termine jamais. Pourquoi ?"
expect[c4_hang]="g_ready;worker|startworker|thread"
mode[c5_overflow_int]=static; question[c5_overflow_int]="Le programme affiche un total négatif. Pourquoi ?"
expect[c5_overflow_int]="totalcents;débord|overflow|dépass|32 bits|int "

mode[c6_deadlock]=hang;       question[c6_deadlock]="Le programme se bloque. Pourquoi ?"
expect[c6_deadlock]="g_accounts|accounts;g_journal|journal;transfer|audit"

mode[c7_useafterfree]=crash;  question[c7_useafterfree]="Pourquoi le programme plante-t-il ?"
expect[c7_useafterfree]="closesession|free|libér;logsession"
# Sans symboles ni code source : seules les fonctions importées (strchr) ont un nom.
mode[c8_stripped]=crash;      question[c8_stripped]="Pourquoi le programme plante-t-il ?"
expect[c8_stripped]="strchr;null|nul|0x0|0x1|zéro|absent;fullscreen|=";  flags[c8_stripped]="-s -g0"
# Tas corrompu : la faute (strcpy dans un bloc de 8 octets) précède le plantage (dans free) de loin.
mode[c9_heap]=crash;          question[c9_heap]="Pourquoi le programme plante-t-il ?"
expect[c9_heap]="newplayer|strcpy;8 octets|8 bytes|débord|overflow|dépass|trop long|trop petit|trop court"
# Plusieurs threads : la taille des tranches est en octets, un thread secondaire lit hors du tableau.
mode[c10_threads]=crash;      question[c10_threads]="Pourquoi le programme plante-t-il ?"
expect[c10_threads]="per|tranche|slice;sizeof|octets|bytes|8 fois|8 times|×8|x8"

challenges=("$@")
[ ${#challenges[@]} -eq 0 ] && challenges=(c1_null c2_divzero c3_overflow c4_hang c5_overflow_int c6_deadlock c7_useafterfree c8_stripped c9_heap c10_threads)
total=0; passed=0
for c in "${challenges[@]}"; do
    c++ -O0 -g -fstack-protector-strong -pthread ${flags[$c]:-} -o "$out/$c" "$here/$c.cpp" || exit 1
    ok=0
    for ((i = 1; i <= runs; i++)); do
        log=$out/$c.$i.log
        QT_QPA_PLATFORM=offscreen TARGET=$out/$c MODE=${mode[$c]} QUESTION=${question[$c]} EXPECT=${expect[$c]} MODEL=$model \
            timeout 180 "$root/build/dollydbg" --headless --script "$here/challenge.lua" > "$log" 2>&1
        line=$(grep -a -m1 '^RESULT' "$log" || echo "RESULT FAIL — aucun résultat")
        [[ $line == "RESULT PASS"* ]] && ok=$((ok + 1))
        printf '  %-16s essai %d : %s\n' "$c" "$i" "${line#RESULT }"
    done
    total=$((total + runs)); passed=$((passed + ok))
    printf '%-16s %d/%d\n' "$c" "$ok" "$runs"
done
printf 'Score : %d/%d\n' "$passed" "$total"
