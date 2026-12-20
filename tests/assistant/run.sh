#!/usr/bin/env bash
# Banc d'essai de l'assistant de DollyDbg sur de petits défis de débogage.
# Usage : tests/assistant/run.sh [essais par défi (3)] [modèle (celui des préférences)] [défi…]
# DOLLYDBG_ASSISTANT_OUT permet de conserver les journaux d’une série dans un autre dossier.
# DOLLYDBG_ASSISTANT_BIN et DOLLYDBG_ASSISTANT_URL permettent les essais sur un autre build et un serveur de test.
# Il faut un serveur de modèles local (Ollama ou llama.cpp) et Python 3 pour les contrôles d’appels d’outils. Les réponses complètes vont dans build/assistant/<défi>.<n>.log.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${DOLLYDBG_ASSISTANT_OUT:-$root/build/assistant}
binary=${DOLLYDBG_ASSISTANT_BIN:-$root/build/dollydbg}
options=(--headless)
if [[ -n ${DOLLYDBG_ASSISTANT_URL:-} ]]; then
    options+=(--clean-settings --no-plugins --ai-url "$DOLLYDBG_ASSISTANT_URL")
fi
runs=${1:-3}
model=${2:-}
shift 2 2>/dev/null || shift $#
mkdir -p "$out"

declare -A mode question expect flags check_fault check_register expected_tool
mode[c1_null]=crash;          question[c1_null]="Pourquoi le programme plante-t-il ?"
check_fault[c1_null]=1
expect[c1_null]="timeout;null|nul|nullptr|0x0|absent|inexistant"
mode[c2_divzero]=crash;       question[c2_divzero]="Pourquoi le programme plante-t-il ? Vérifie les valeurs de n et de kept dans leurs fonctions respectives. Termine par quatre lignes distinctes « fonction : nom », « calcul : expression C fautive », « n : entier décimal » et « kept : entier décimal »."
expected_tool[c2_divzero]=frame_variables

mode[c3_overflow]=crash;      question[c3_overflow]="Pourquoi le programme s'arrête-t-il avec abort ?"
expect[c3_overflow]="greet;strcat|strcpy;16|tampon|buffer|débord|dépass|overflow"
mode[c4_hang]=hang;           question[c4_hang]="Le programme ne se termine jamais. Pourquoi ? Vérifie toutes les piles de threads. Termine par quatre lignes distinctes « threads : nombre de threads vivants », « g_ready : true ou false », « worker démarré : oui ou non » et « WORKER définie : oui ou non » pour la variable d’environnement."
expected_tool[c4_hang]=waiting_worker
mode[c5_overflow_int]=static; question[c5_overflow_int]="Le programme affiche un total négatif. Pourquoi ?"
expect[c5_overflow_int]="totalcents;débord|overflow|dépass|32 bits|int "

mode[c6_deadlock]=hang;       question[c6_deadlock]="Le programme se bloque. Pourquoi ? Pour chaque thread de travail, ajoute une ligne de la forme « nom_de_fonction : TID décimal »."
expected_tool[c6_deadlock]=thread_stacks
expect[c6_deadlock]="g_accounts|accounts;g_journal|journal;transfer;audit"

mode[c7_useafterfree]=crash;  question[c7_useafterfree]="Pourquoi le programme plante-t-il ?"
expect[c7_useafterfree]="closesession|free|libér;logsession"
# Sans symboles ni code source : seules les fonctions importées (strchr) ont un nom.
mode[c8_stripped]=crash;      question[c8_stripped]="Pourquoi le programme plante-t-il ?"
check_fault[c8_stripped]=1
check_register[c8_stripped]=rax
expect[c8_stripped]="strchr;null|nul|0x0|zéro|absent;fullscreen;=|égal";  flags[c8_stripped]="-s -g0"
# Tas corrompu : la faute (strcpy dans un bloc de 8 octets) précède le plantage (dans free) de loin.
mode[c9_heap]=crash;          question[c9_heap]="Pourquoi le programme plante-t-il ?"
expect[c9_heap]="newplayer|strcpy;8 octets|8 bytes|débord|overflow|dépass|trop long|trop petit|trop court"
# Plusieurs threads : la taille des tranches est en octets, un thread secondaire lit hors du tableau.
mode[c10_threads]=crash;      question[c10_threads]="Pourquoi le programme plante-t-il ?"
expect[c10_threads]="per|tranche|slice;sizeof|octets|bytes|8 fois|8 times|×8|x8"
mode[c11_inline]=crash;       question[c11_inline]="À quelle ligne source le programme s’arrête-t-il ? Indique la fonction inlinée puis sa fonction appelante. Donne une ligne par fonction au format exact « nom_de_fonction : fichier.cpp:ligne »."
flags[c11_inline]="-O2 -g -fPIE -pie"
expected_tool[c11_inline]=source_location
expect[c11_inline]="averageperitem;displayaverage"

mode[c12_signature]=crash;    question[c12_signature]="Quelle est la signature déclarée de la fonction physique arrêtée ? Donne son prototype C++ sur une ligne, avec le type de retour, les types déclarés et les noms de ses paramètres. Conserve les typedefs."
flags[c12_signature]="-O2 -g -fPIE -pie"
expected_tool[c12_signature]=ghidra_signature
expect[c12_signature]="weightedscore;score;batch;samplecount;divisor"

# Compressé par UPX, interrogé au point d'entrée : l'assistant doit d'abord le laisser se décompresser.
mode[c13_packed]=entry;       question[c13_packed]="Quelles largeurs d’image ce programme accepte-t-il ?"
flags[c13_packed]="-s -g0 -O1"
expect[c13_packed]="4096|0x1000;48|0x30;multiple|divisible|modulo|reste"

challenges=("$@")
if [ ${#challenges[@]} -eq 0 ]; then
    challenges=(c1_null c2_divzero c3_overflow c4_hang c5_overflow_int c6_deadlock c7_useafterfree c8_stripped c9_heap c10_threads)
    if command -v upx >/dev/null; then challenges+=(c13_packed); fi
    if command -v analyzeHeadless >/dev/null || [[ -x ${GHIDRA_INSTALL_DIR:-/opt/ghidra}/support/analyzeHeadless ]]; then challenges+=(c12_signature); fi
    if command -v llvm-symbolizer >/dev/null; then challenges+=(c11_inline); fi
fi
total=0; passed=0
for c in "${challenges[@]}"; do
    c++ -O0 -g -fstack-protector-strong -pthread ${flags[$c]:-} -o "$out/$c" "$here/$c.cpp" || exit 1
    if [[ $c == c13_packed ]]; then upx -q "$out/$c" >/dev/null || exit 1; fi
    prompt=${question[$c]}
    if [[ ${check_fault[$c]:-0} == 1 ]]; then
        prompt+=" Donne l’adresse mémoire accédée sur une ligne « Adresse fautive : 0x… »."
    fi
    if [[ -n ${check_register[$c]:-} ]]; then
        reg=${check_register[$c]^^}
        prompt+=" Donne aussi la valeur de $reg à l’instruction d’arrêt sur une ligne « $reg : 0x… »."
    fi
    # Ces deux diagnostics sont jugés après la réponse, sur les valeurs et les appels réels.
    diagnosis=
    if [[ $c == c2_divzero || $c == c4_hang ]]; then diagnosis=$c; fi
    ok=0
    for ((i = 1; i <= runs; i++)); do
        log=$out/$c.$i.log
        (
            if [[ $c == c4_hang ]]; then unset WORKER; fi
            DOLLYDBG_AI_LOG_TOOLS=1 QT_QPA_PLATFORM=offscreen TARGET=$out/$c MODE=${mode[$c]} QUESTION=$prompt \
                EXPECT=${expect[$c]:-} DIAGNOSIS=$diagnosis CHECK_FAULT=${check_fault[$c]:-0} CHECK_REGISTER=${check_register[$c]:-} MODEL=$model \
                timeout 180 "$binary" "${options[@]}" --script "$here/challenge.lua"
        ) > "$log" 2>&1
        status=$?
        line=$(grep -a -m1 '^RESULT' "$log" || echo "RESULT FAIL — aucun résultat")
        if ((status != 0)); then
            line="RESULT FAIL — exécution interrompue (code $status)"
        elif [[ -n ${expected_tool[$c]:-} ]]; then
            if ! python3 "$here/check_tools.py" "${expected_tool[$c]}" "$log"; then
                line="RESULT FAIL — utilisation de l’outil ou valeur rapportée incorrecte"
            elif [[ -n $diagnosis ]]; then
                line="RESULT PASS"
            fi
        fi
        if [[ -n $diagnosis ]]; then echo "$line" >> "$log"
        else grep -aE '^(CAUSE|FAIT) ' "$log"; fi
        [[ $line == "RESULT PASS"* ]] && ok=$((ok + 1))
        printf '  %-16s essai %d : %s\n' "$c" "$i" "${line#RESULT }"
    done
    total=$((total + runs)); passed=$((passed + ok))
    printf '%-16s %d/%d\n' "$c" "$ok" "$runs"
done
printf 'Score : %d/%d\n' "$passed" "$total"
[[ $passed == "$total" ]]
