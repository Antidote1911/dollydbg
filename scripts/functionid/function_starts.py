#!/usr/bin/env python3
# Débuts de fonctions connus de Ghidra (Processors/x86/data/patterns/*.xml, licence Apache 2.0), réunis dans
# src/engine/functionstarts.inc. Ne garde que ce qui suit la limite entre deux fonctions : l'analyse de DollyDbg
# connaît déjà cette limite, par les instructions.
#   python3 scripts/functionid/function_starts.py /opt/ghidra/Ghidra/Processors/x86/data/patterns src/engine/functionstarts.inc
import re
import sys
import xml.etree.ElementTree as ET

FILES = {32: ["x86win_patterns.xml", "x86delphi_patterns.xml", "x86gcc_patterns.xml"], 64: ["x86-64win_patterns.xml", "x86-64gcc_patterns.xml"]}


def tokens(text):
    """Octets d'un motif : (valeur, masque). « 0x558b » : chiffres, « . » pour un chiffre libre ; « 0.....00 » : bits."""
    out = []
    for word in text.split():
        if word == "*":
            out = []  # ce qui précède la limite
            continue
        digits, bits = (word[2:], 4) if word.startswith("0x") else (word, 1)
        for part in re.findall("." * (8 // bits), digits):
            value = mask = 0
            for c in part:
                value = value << bits | (0 if c == "." else int(c, 1 << bits))
                mask = mask << bits | (0 if c == "." else (1 << bits) - 1)
            out.append((value, mask))
    while out and out[-1][1] == 0:
        out.pop()
    return out


def patterns(path):
    for node in ET.parse(path).getroot():
        posts = node.find("postpatterns") if node.tag == "patternpairs" else node
        start = posts.find("funcstart")
        if start is None:
            start = posts.find("possiblefuncstart")
        if start is None or start.get("label") == "__break":
            continue
        for data in posts.findall("data"):
            yield tokens(data.text), start.get("label") or ""


source, target = sys.argv[1:]
with open(target, "w", encoding="utf-8", newline="\n") as out:
    out.write("// Produit par scripts/functionid/function_starts.py à partir des motifs de Ghidra (licence Apache 2.0).\n"
              "// {bits, octets, masque, nom si le motif est toute la fonction}\n")
    for bits, files in FILES.items():
        seen = {}
        for name in files:
            for tok, label in patterns(f"{source}/{name}"):
                seen.setdefault((bytes(v for v, _ in tok), bytes(m for _, m in tok)), label)
        # Le plus long d'abord : un motif nommé passe avant son début.
        for (value, mask), label in sorted(seen.items(), key=lambda p: (-len(p[0][0]), p[0])):
            out.write(f'{{{bits}, "{value.hex()}", "{mask.hex()}", "{label}"}},\n')
