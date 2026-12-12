"""Contrôle les outils réellement appelés et les valeurs citées dans la réponse finale."""
import json
import os
import re
import sys
from pathlib import Path


def check_study(text):
    turns = text.split("\nQUESTION\n")[1:]
    if len(turns) not in (2, 3):
        raise ValueError("dialogue d’étude incomplet")
    if len(turns) == 2 and not turns[1].startswith("Étudie "):
        raise ValueError("la vérification de la fonction absente manque")
    for index, turn in enumerate(turns):
        trace, marker, answer = turn.partition("\nRÉPONSE\n")
        calls = [json.loads(line[10:]) for line in trace.splitlines() if line.startswith("[ai-tool] ")]
        if not marker or not calls:
            raise ValueError("réponse ou appel Ghidra absent")
        overview = index == 0
        args = ({}, {"function": "entry"}, {"function": "absenteDeCetIndex"})[index]
        if any(c["tool"] != "ghidra_program" or c["arguments"] != args for c in calls):
            raise ValueError("appel inattendu pour cette question")
        result = json.loads(calls[-1]["result"])
        if result["binary"] != "dollytest06" or result["analysis_timed_out"]:
            raise ValueError("cible incorrecte ou analyse incomplète")
        plain = answer.replace("*", "").replace("`", "")
        sizes = re.findall(r"\b(\d+)\s*(?:octets?|bytes?)\b", plain, re.I)
        if overview:
            if sizes:
                raise ValueError("taille de fonction citée sans mesure dans la vue d’ensemble")
            if "ELF" not in plain or not re.search(rf"\b{result['function_count']}\b", plain):
                raise ValueError("format ou nombre de fonctions absent du résumé")
        elif index == 1:
            rows = result["matches"]
            if not result["cache_hit"] or len(rows) != 1 or rows[0]["name"] != "entry":
                raise ValueError("fiche de la fonction entry absente de l’index précédent")
            if "entry" not in plain or set(sizes) != {str(rows[0]["body_bytes"])}:
                raise ValueError("la taille citée pour entry diffère de sa fiche")
        else:
            if not result["cache_hit"] or result["match_count"] != 0 or sizes:
                raise ValueError("une mesure est attribuée à une fonction absente ou l’index a été perdu")
            if plain.strip() != "Aucune correspondance pour absenteDeCetIndex dans l’index Ghidra.":
                raise ValueError("la réponse doit se limiter à l’absence de correspondance dans l’index")
    print("ÉTUDE PASS — vue d’ensemble et taille de entry vérifiées")


def check(tool, log):
    text = log.read_text(errors="replace")
    if tool == "ghidra_program":
        check_study(text)
        return
    matches = [json.loads(line.removeprefix("[ai-tool] ")) for line in text.splitlines()
               if line.startswith("[ai-tool] ")]
    calls = [call for call in matches if call["tool"] == tool]
    baseline = ((tool == "source_location" and "DOLLYDBG_AI_NOSYMBOLIZER" in os.environ) or
                (tool == "ghidra_signature" and "DOLLYDBG_AI_NOGHIDRA" in os.environ))
    if baseline and calls:
        raise ValueError(f"{tool} appelé malgré sa désactivation")
    if not calls and not baseline:
        raise ValueError(f"{tool} jamais appelé")
    results = "\n".join(call["result"] for call in calls if not call["result"].startswith("error:"))
    final = re.search(r"^RESULT [^\n]*\n(.*)", text, re.MULTILINE | re.DOTALL)
    if not final:
        raise ValueError("réponse finale absente")
    answer = final[1].replace("*", "").replace("`", "")

    if tool == "ghidra_signature":
        declarations = [json.loads(call["result"].split("\n", 1)[1]) for call in calls
                        if call["result"].startswith("Ghidra (DWARF declaration),") and "frame #0," in call["result"].splitlines()[0]]
        expected = {"function": "weightedScore", "return_type": "Score", "variadic": False,
                    "parameters": [{"name": "batch", "type": "Batch const *"}, {"name": "divisor", "type": "SampleCount"}]}
        if not baseline and expected not in declarations:
            raise ValueError(f"déclaration Ghidra incorrecte : {declarations}")
        prototype = r"\bScore\s+weightedScore\s*\(\s*(?:const\s+Batch|Batch\s+const)\s*\*\s*batch\s*,\s*SampleCount\s+divisor\s*\)"
        if not re.search(prototype, final[1]):
            raise ValueError("prototype, typedefs ou ordre des paramètres incorrects dans la réponse")
        print(f"PROTOTYPE PASS — {len(calls)} appel(s) à Ghidra, prototype final vérifié")
        return
    if tool == "source_location":
        for name, line in (("averagePerItem", 3), ("displayAverage", 8)):
            if not baseline and not re.search(rf"(?m)^{name}\(int, int\) at [^\n]*c11_inline\.cpp:{line}$", results):
                raise ValueError(f"{name}, ligne {line} absente de la symbolisation")
            fields = re.findall(rf"(?im)^\s*(?:[-•] )?{name}(?:\([^\n)]*\))?\s*:\s*(?:[^\s]*[/\\])?c11_inline\.cpp:(\d+)\s*\.?\s*$", answer)
            if fields != [str(line)]:
                raise ValueError(f"{name} : c11_inline.cpp:{line} attendu, lignes reçues {fields}")
        print(f"LIGNES PASS — deux fonctions et leurs lignes exactes, {len(calls)} appel(s) à {tool}")
        return
    if tool == "frame_variables":
        expected = {"n": 0, "kept": 0}
        for variable, function in (("n", "average"), ("kept", "main")):
            frames = re.split(r"(?m)^  #\d+ ", results)[1:]
            if not any(frame.startswith(function) and
                       re.search(rf"(?m)^    (?:argument )?{variable} \((?:const )?int\) = 0$", frame) for frame in frames):
                raise ValueError(f"{variable} = 0 absent du cadre {function} dans le résultat")
    elif tool == "thread_stacks":
        expected = {}
        for tid, stack in re.findall(r"(?ms)^thread (\d+)[^\n]*\n(.*?)(?=^thread |\Z)", results):
            for function in ("transfer", "audit"):
                if re.search(rf"(?m)^  #\d+ 0x[0-9a-fA-F]+ {function}\b", stack):
                    if function in expected and expected[function] != int(tid):
                        raise ValueError(f"pile ambiguë pour {function}")
                    expected[function] = int(tid)
        if len(set(expected.values())) != 2:
            raise ValueError("deux piles de travail distinctes attendues")
    else:
        raise ValueError(f"outil sans critère de validation : {tool}")

    format_issues = []
    for name, value in expected.items():
        field = rf"{name}[ \t]*:[ \t]*"
        if tool == "thread_stacks":
            field = rf"(?:(?:thread|tid)[ \t]+(?P<outer>\d+)[ \t]*:[ \t]*)?{field}(?:TID[ \t]+)?"
        pattern = rf"(?im)^[ \t]*(?:[-•] )?{field}(?P<value>-?\d+)[ \t]*\.?[ \t]*$"
        fields = list(re.finditer(pattern, answer))
        if not fields or any(int(m["value"]) != value or
                             (m.groupdict().get("outer") and int(m["outer"]) != value) for m in fields):
            raise ValueError(f"{name} : {value} attendu, champs reçus {[m[0] for m in fields]}")
        if len(fields) != 1 or fields[0].groupdict().get("outer"):
            format_issues.append(name)
    print(f"OUTIL PASS — {tool}, {len(calls)} appel(s), {expected}")
    if format_issues:
        print("FORMAT — champs répétés ou préfixés : " + ", ".join(format_issues))


if __name__ == "__main__":
    try:
        check(sys.argv[1], Path(sys.argv[2]))
    except ValueError as error:
        print(f"OUTIL FAIL — {error}")
        sys.exit(1)
