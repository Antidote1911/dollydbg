#!/usr/bin/env python3
"""Vérifie que chaque chaîne tr() de l'interface a une traduction anglaise.

Usage : scripts/check_i18n.py   (depuis la racine du dépôt ; code de retour 1 s'il en manque)
"""
import glob, re, sys

LIT = r'"(?:[^"\\]|\\.)*"'
table = open("src/engine/i18n_en.inc", encoding="utf-8").read()
keys = set(m.group(1) for m in re.finditer(r"^\{(" + LIT + r"), ", table, re.M))
missing = []
plugin_sources = sorted(glob.glob("plugins/*/*.cpp") + glob.glob("examples/plugins/*/*.cpp"))
for path in sorted(sum((glob.glob(f"src/{d}/*.{e}") for d in ("app", "decompiler", "ui", "views", "tools", "hex") for e in ("cpp", "h")), []) + ["src/main.cpp"]) + plugin_sources:
    src = open(path, encoding="utf-8").read()
    for m in re.finditer(r"\btr\(\s*((?:" + LIT + r"\s*)+)", src):
        text = '"' + "".join(p[1:-1] for p in re.findall(LIT, m.group(1))) + '"'
        # Les raccourcis (Ctrl+T…) et les textes sans lettre n'ont pas à être traduits.
        if text in keys or re.fullmatch(r'"(Ctrl\+[A-Za-z+]+|[^A-Za-zÀ-ÿ]*)"', text):
            continue
        missing.append((path, text))
# Messages du moteur : T("…").
for path in sorted(glob.glob("src/engine/*.cpp") + glob.glob("src/hex/*.cpp")):
    src = open(path, encoding="utf-8").read()
    for m in re.finditer(r"\bT\(\s*((?:" + LIT + r"\s*)+)\)", src):
        text = '"' + "".join(p[1:-1] for p in re.findall(LIT, m.group(1))) + '"'
        if text not in keys:
            missing.append((path, text))
# Signaux et exceptions : descriptions du tableau knownSignals(), traduites à l'affichage.
engine = open("src/engine/debugger.cpp", encoding="utf-8").read()
for m in re.finditer(r"^\s*\{\w+, " + LIT + r", (" + LIT + r"), \{(?:true|false), ", engine, re.M):
    if m.group(1) not in keys and m.group(1) != '"Ctrl+C"':
        missing.append(("src/engine/debugger.cpp", m.group(1)))
# Commentaires des modèles fournis (templatetool.cpp), traduits au chargement par localizeTemplate().
tpl = open("src/hex/templatetool.cpp", encoding="utf-8").read().split("QString localizeTemplate(")[0]
for raw in re.findall(r'R"\((.*?)\)"', tpl, re.S):
    for line in raw.split("\n"):
        code, _, tail = line.partition("//")
        found = re.findall(r'comment\("([^"]*)"\)', code)[:1]
        if _:
            found.append(re.match(r"\s?(.*)$", tail).group(1))
        for t in found:
            if t.strip() and re.search(r"[A-Za-zÀ-ÿ]", t):
                key = '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'
                if key not in keys:
                    missing.append(("src/hex/templatetool.cpp (modèle)", key))
for path, text in missing:
    print(f"{path}: pas de traduction pour {text}")
print(f"{len(keys)} entrées, {len(missing)} chaîne(s) sans traduction")
sys.exit(1 if missing else 0)
