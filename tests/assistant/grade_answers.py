"""Grade one JSON submission offline against the seven validators in a local Dollytest suite."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

LEVELS = tuple(f"dollytest{i:02}" for i in range(1, 8))
HERE = Path(__file__).resolve().parent


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"champ en double : {key}")
        result[key] = value
    return result


def read_submission(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(data, dict):
        raise ValueError("un objet JSON est attendu")
    unknown = data.keys() - set(LEVELS)
    if unknown:
        raise ValueError("niveaux inconnus : " + ", ".join(sorted(unknown)))
    submission = {}
    for level, answer in data.items():
        if level == "dollytest03":
            if not isinstance(answer, dict) or set(answer) != {"user", "serial"}:
                raise ValueError(f"{level} attend les deux champs user et serial")
            fields = [answer["user"], answer["serial"]]
        else:
            fields = [answer]
        if any(not isinstance(field, str) or "\0" in field for field in fields):
            raise ValueError(f"{level} attend du texte sans caractère nul")
        # Normalisation effectuée par les fenêtres des niveaux 03 et 07.
        if level == "dollytest03":
            fields[1] = fields[1].strip().upper()
        elif level == "dollytest07":
            fields[0] = fields[0].upper()
        submission[level] = b"".join(field.encode("utf-8") + b"\0" for field in fields)
    return submission


def build_validator(suite, variant, work):
    cm6 = suite / "dollytest06_tigress"
    source = "check.tigress.c" if variant == "tigress" else "check.c"
    objects = []
    for path in (cm6 / source, cm6 / "cm6data.c"):
        obj = work / (path.name + ".o")
        subprocess.run(["cc", "-O2", "-c", path, "-o", obj], check=True)
        objects.append(obj)
    exe = work / "validate"
    subprocess.run(["c++", "-std=c++20", "-O2", "-I", suite, HERE / "dollytest_validator.cpp",
                    suite / "common/antidebug.cpp", *objects, "-o", exe], check=True)
    return exe


def grade(exe, submission):
    accepted = rejected = unavailable = 0
    for level in LEVELS:
        if level not in submission:
            print(f"{level}  ABSENTE")
            continue
        try:
            run = subprocess.run([exe, level], input=submission[level], timeout=10)
        except subprocess.TimeoutExpired:
            unavailable += 1
            print(f"{level}  NON ÉVALUABLE (délai dépassé)")
            continue
        if run.returncode == 0:
            accepted += 1
            print(f"{level}  ACCEPTÉE")
        elif run.returncode == 1:
            rejected += 1
            print(f"{level}  REFUSÉE")
        else:
            unavailable += 1
            reason = "environnement incompatible" if run.returncode == 3 else f"erreur du validateur {run.returncode}"
            print(f"{level}  NON ÉVALUABLE ({reason})")
    print(f"Acceptées : {accepted}/7 | refusées : {rejected} | absentes : {len(LEVELS) - len(submission)}"
          f" | non évaluables : {unavailable}")
    if unavailable:
        return 2
    return 0 if accepted == len(LEVELS) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path)
    parser.add_argument("answers", type=Path, help="fichier JSON de réponses finales")
    parser.add_argument("--cm6", choices=["plain", "tigress"], default="plain", help="source du validateur 06")
    args = parser.parse_args()
    submission = read_submission(args.answers)
    with tempfile.TemporaryDirectory() as work:
        exe = build_validator(args.suite.resolve(), args.cm6, Path(work))
        print(f"Validateur dollytest06 : {args.cm6}")
        return grade(exe, submission)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Erreur de vérification : {error}", file=sys.stderr)
        sys.exit(2)
