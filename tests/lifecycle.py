"""Répéter dans des processus distincts pour tester aussi la destruction de l'application."""
import os
from pathlib import Path
import subprocess
import sys

script = Path(__file__).with_suffix(".lua")
for iteration in range(32):
    mode = ("immediate", "wait", "timer", "wait")[iteration % 4]
    env = dict(os.environ, EXIT_MODE=mode, LC_ALL="C", QT_QPA_PLATFORM="offscreen")
    result = subprocess.run([sys.argv[1], "--headless", "--no-plugins", "--clean-settings", "--script", script],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=12)
    text = result.stdout
    if (result.returncode != 23 or text.count("PASS lifecycle " + mode) != 1
            or "The process now runs " in text or "Le processus exécute maintenant " in text
            or "corrupted double-linked list" in text):
        sys.exit(f"essai {iteration + 1} ({mode}), sortie {result.returncode}\n{text}")
print("PASS 32 fins de processus et sorties de DollyDbg")
