"""Dossier de travail de l'assistant, de la question à l'écriture : faux serveur compatible OpenAI, DollyDbg sans fenêtre.

Usage : folder_session.py <dollydbg>
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

requests = []


def call(name, **args):
    return {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}


class Server(http.server.BaseHTTPRequestHandler):
    steps = []

    def log_message(self, *_):
        pass

    def reply(self, code, body, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200, json.dumps({"object": "list", "data": [{"id": "test"}]}).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.path.endswith("/v1/chat/completions"):
            return self.reply(404, b'{"error": {"message": "not found"}}')
        requests.append(body)
        step = Server.steps.pop(0) if Server.steps else {"content": "TROP DE REQUETES"}
        chunk = json.dumps({"choices": [{"index": 0, "delta": step, "finish_reason": None}]})
        self.reply(200, f"data: {chunk}\n\ndata: [DONE]\n\n".encode(), "text/event-stream")


SCRIPT = """
local asked = {}
local function ask(question, next)
    ai.ask(question, function(answer, err)
        print("ANSWER " .. tostring(answer or err))
        next()
    end, {panel = true, timeout = 20, onAction = function(d)
        print("ASKED " .. d:gsub("\\n", " "))
        return not d:find("refuse%.txt")
    end})
end
ask("ouvre le dossier", function() ask("encore", function()
    -- Sans panneau, écriture autorisée pour ce dossier (même voie que la case du panneau) : aucune demande.
    ai.folder(os.getenv("PROJECT"), {write = true})
    ai.ask("seul", function(answer, err)
        print("ANSWER " .. tostring(answer or err))
        quit(ai.folder(false) == nil and 0 or 1)
    end)
end) end)
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp).resolve()
        project = tmp / "projet"
        project.mkdir()
        (project / "a.py").write_text("x = 1\n")
        (tmp / "prive.txt").write_text("SECRET-HORS-DOSSIER\n")
        script = tmp / "s.lua"
        script.write_text(SCRIPT)
        Server.steps = [
            call("read_file", path="a.py"),  # avant l'ouverture : refusé
            call("open_folder", path=str(project)),
            call("read_file", path="a.py"),
            call("read_file", path="../prive.txt"),
            call("edit_file", path="a.py", old_text="x = 1", new_text="x = 2"),
            call("write_file", path="refuse.txt", content="non"),
            {"content": "FINI"},
            call("write_file", path="sous/run.sh", content="#!/bin/sh\necho ok\n", executable=True),
            {"content": "FINI 2"},
            call("write_file", path="auto.txt", content="auto"),
            {"content": "FINI 3"},
        ]
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_DATA_HOME=str(tmp / "data"), PROJECT=str(project))
        env.pop("DOLLYDBG_API_KEY", None)
        run = subprocess.run([sys.argv[1], "--headless", "--clean-settings", "--no-plugins", "--ai-url",
                              f"http://127.0.0.1:{server.server_port}", "--ai-model", "test", "--script", str(script)],
                             env=env, capture_output=True, text=True, timeout=50)
        out = run.stdout + run.stderr
        results = [m["content"] for m in requests[8]["messages"] if m["role"] == "tool"] if len(requests) > 8 else []
        tools = [{t["function"]["name"] for t in r.get("tools", [])} for r in requests]
        if not results:
            print(out[-3000:], f"FAIL — {len(requests)} requêtes reçues", sep="\n")
            return 1
        checks = {
            "fin normale": run.returncode == 0 and out.count("ANSWER FINI") == 3,
            "pas de relecture pour des fichiers": len(requests) == 11 and not Server.steps,
            "outils offerts après ouverture": "open_folder" in tools[0] and "write_file" not in tools[0] and "write_file" in tools[2],
            "refus avant ouverture": results[0].startswith("error: no folder is open"),
            "ouverture": results[1].startswith("opened: ") and "a.py" in results[1],
            "lecture": "x = 1" in results[2],
            "hors du dossier": results[3].startswith("error:") and "SECRET-HORS-DOSSIER" not in json.dumps(requests),
            "modification": (project / "a.py").read_text() == "x = 2\n",
            "refus de l'utilisateur": not (project / "refuse.txt").exists() and results[5].startswith("refused"),
            "création exécutable": os.access(project / "sous" / "run.sh", os.X_OK),
            "écriture sans demande": (project / "auto.txt").read_text() == "auto" if (project / "auto.txt").exists() else False,
            "quatre demandes d'accord": out.count("ASKED ") == 4,
        }
        failed = [name for name, ok in checks.items() if not ok]
        if failed:
            print(out[-3000:], results, sep="\n")
            print("FAIL —", ", ".join(failed))
            return 1
        print("PASS")
        return 0


if __name__ == "__main__":
    sys.exit(main())
