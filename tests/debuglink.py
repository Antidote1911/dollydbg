"""Vérifie les deux emplacements GNU et le refus d'un fichier valide mais périmé."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

debugger, objcopy, original = sys.argv[1:]
tests = Path(__file__).parent
with tempfile.TemporaryDirectory(prefix="dolly-debuglink-") as work:
    exe = Path(work) / "stripped.exe"
    debug = Path(work) / "members.debug"
    subprocess.run([objcopy, "--only-keep-debug", original, debug], check=True)
    subprocess.run([objcopy, "--strip-debug", f"--add-gnu-debuglink={debug}", original, exe], check=True)
    env = dict(os.environ, TARGET=str(exe), SOURCE=str(tests / "members.cpp"),
               WINEDEBUG="-all", QT_QPA_PLATFORM="offscreen")

    def run(script):
        subprocess.run([debugger, "--headless", "--no-plugins", "--clean-settings",
                        "--script", tests / script], env=env, timeout=40, check=True)

    run("members.lua")
    subdir = Path(work) / ".debug"
    subdir.mkdir()
    debug.rename(subdir / debug.name)
    # La copie voisine a conservé toutes les lignes, seul son CRC diffère.
    debug.write_bytes((subdir / debug.name).read_bytes() + b"obsolete")
    run("members.lua")
    (subdir / debug.name).unlink()
    run("debuglink_invalid.lua")
