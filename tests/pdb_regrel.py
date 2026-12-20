"""Émettre S_REGREL32 à la place des deux S_LOCAL nommés du programme de test."""
import re
import sys
from pathlib import Path

source, output, machine = sys.argv[1:]
# À -O0, les deux emplacements frame_ptr_rel de ce programme utilisent EBP ou RSP.
register = {"x86": 22, "x64": 335}[machine]
seen = set()


def regrel(match):
    name, offset = match["name"], match["offset"]
    seen.add(name)
    # Conserver les étiquettes de longueur du compilateur et l'indice de type.
    return f"""\t.short 0x1111
\t.long {offset}
\t.long {match['type']}
\t.short {register}
\t.asciz "{name}"
\t.p2align 2, 0
{match['end']}:
"""


assembly = Path(source).read_text()
# La directive .cv_def_range donne le déplacement réel choisi pour cette cible.
assembly = re.sub(
    r"(?m)^[ \t]*\.short\s+4414\b.*\n"
    r"\s*\.long\s+(?P<type>\d+)\b.*\n"
    r"\s*\.short\s+[01]\b.*\n"
    r'\s*\.asciz\s+"(?P<name>arg|local)".*\n'
    r"\s*\.p2align.*\n(?P<end>[.\w]+):\n"
    r"\s*\.cv_def_range\s+[^\n,]+,\s*frame_ptr_rel,\s*(?P<offset>-?\d+).*\n",
    regrel, assembly)
if seen != {"arg", "local"}:
    sys.exit(f"Forme CodeView inattendue, S_REGREL32 produits pour {sorted(seen)}")
Path(output).write_text(assembly)
