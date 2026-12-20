"""Deux programmes réels, réponses reproductibles servies en boucle locale, puis contre-exemples."""
import http.server
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from check_tools import check
from folder_session import Server, call


def reject(tool, path, text):
    path.write_text(text)
    try:
        check(tool, path)
    except ValueError:
        return
    raise AssertionError(f"diagnostic incorrect accepté par {tool}")


def main():
    directory = Path(__file__).resolve().parent
    Server.steps = [
        call("frame_variables"),
        {"content": "Premier diagnostic à vérifier.\nn : 3"},
        {"content": "Division par zéro dans average, car le filtre ne garde aucun score.\n"
                    "- **fonction** : average\ncalcul : `sum / n`\nn : 0\nkept : 0"},
        call("thread_stacks"),
        {"content": "Premier diagnostic à vérifier.\nthreads : 2"},
        {"content": "Le seul thread attend g_ready et le worker n’a jamais été lancé.\n"
                    "threads : 1\ng_ready : false\nworker démarré : non\nWORKER définie : non"},
    ]
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, WORKER="on", DOLLYDBG_ASSISTANT_BIN=sys.argv[1],
                   DOLLYDBG_ASSISTANT_URL=f"http://127.0.0.1:{server.server_port}",
                   DOLLYDBG_ASSISTANT_OUT=tmp, XDG_DATA_HOME=tmp + "/data")
        env.pop("DOLLYDBG_API_KEY", None)
        env.pop("DOLLYDBG_AI_NOVERIFY", None)
        run = subprocess.run(["bash", str(directory / "run.sh"), "1", "test", "c2_divzero", "c4_hang"],
                             env=env, timeout=55)
        server.shutdown()
        out = Path(tmp)
        if run.returncode or Server.steps:
            for log in out.glob("*.log"):
                print(log.read_text(errors="replace")[-1800:])
            raise AssertionError("échec de la série témoin")
        division = (out / "c2_divzero.1.log").read_text()
        hang = (out / "c4_hang.1.log").read_text()
        path = out / "incorrect.log"
        for text, tool, cases in (
            (division, "frame_variables", [
                ("sum / n", "n / sum"), ("kept : 0", "kept : 12"), ("n : 0", "n : 0\nn : 3"),
                ("#0 average", "#0 averageOther"), ("[ai-tool] ", "outil : "),
            ]),
            (hang, "waiting_worker", [
                ("threads : 1", "threads : 11"), ("worker démarré : non", "worker démarré : oui"),
                ("g_ready : false", "g_ready : true"), ("WORKER définie : non", "WORKER définie : oui"),
                ("G_READY 0", "G_READY 1"), ('"arguments":{}', '"arguments":{"thread_id":1}'),
            ]),
        ):
            for before, after in cases:
                if before not in text:
                    raise AssertionError(f"observation manquante : {before}")
                reject(tool, path, text.replace(before, after))
            # Une ligne copiée dans la réponse n'est pas un appel observé.
            trace, answer = text.split("\nRÉPONSE\n", 1)
            reject(tool, path, "début\nRÉPONSE\n" + trace + "\n" + answer)
        print("PASS — deux diagnostics et treize contre-exemples")


if __name__ == "__main__":
    main()
