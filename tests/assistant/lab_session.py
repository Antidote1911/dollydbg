"""Expériences du Labo demandées par le modèle pendant une question : faux serveur compatible OpenAI, DollyDbg sans fenêtre.

Usage : lab_session.py <dollydbg> <labtarget>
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
local stage = 0
dbg.onStop(function()
  stage = stage + 1
  if stage == 1 then dbg.breakpoint("ready"); dbg.continue(); return end
  if stage ~= 2 then return end
  ai.ask("que fait mba_add ?", function(answer, err)
    print("ANSWER " .. tostring(answer or err))
    -- Programme terminé pendant une expérience sans fin : elle s'arrête avec la question, DollyDbg reste debout.
    every(300, function() if dbg.stopped() then dbg.kill() end end)
    ai.ask("encore", function(answer2, err2)
      print("ANSWER " .. tostring(answer2 or err2))
      quit(0)
    end, {timeout = 20})
  end, {timeout = 20})
end)
launch(os.getenv("TARGET"))
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "s.lua"
        script.write_text(SCRIPT)
        Server.steps = [
            call("lab_formula", address="mba_add", arguments=2),
            call("lab_call", address="mba_add", args="40, 2"),
            call("lab_call", address="nulle_part"),
            {"content": "FINI"},
            {"content": "FINI"},  # relecture demandée après une réponse appuyée sur des outils
        ]
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_DATA_HOME=str(Path(tmp) / "data"), TARGET=sys.argv[2])
        env.pop("DOLLYDBG_API_KEY", None)
        original = Server.do_POST

        def do_POST(self):  # deuxième question : une expérience longue, puis la réponse
            if not Server.steps and not getattr(Server, "second", False):
                Server.second = True
                Server.steps = [call("lab_call", address="loops", args="1"), {"content": "FINI 2"}, {"content": "FINI 2"}]
            original(self)

        Server.do_POST = do_POST
        run = subprocess.run([sys.argv[1], "--headless", "--clean-settings", "--no-plugins", "--ai-url",
                              f"http://127.0.0.1:{server.server_port}", "--ai-model", "test", "--script", str(script)],
                             env=env, capture_output=True, text=True, timeout=50)
        out = run.stdout + run.stderr
        results = [m["content"] for m in (requests[-1]["messages"] if requests else []) if m["role"] == "tool"]
        offered = {t["function"]["name"] for t in requests[0].get("tools", [])} if requests else set()
        checks = {
            "fin normale": run.returncode == 0 and out.count("ANSWER ") == 2 and "ANSWER FINI" in out,
            "outils offerts à l'arrêt": {"lab_call", "lab_what_if", "lab_formula", "lab_influence", "lab_find_function"} <= offered,
            "pas d'escalade offerte": "lab_climb" not in offered,
            "formule": any("mba_add(x, y) = x + y" in r for r in results),
            "appel": any("returned 0x2A" in r for r in results),
            "fonction inconnue": any(r.startswith("error: cannot resolve") for r in results),
            "programme fermé pendant l'expérience": len(requests) == 6 and "ANSWER FINI 2" not in out,
        }
        failed = [name for name, ok in checks.items() if not ok]
        if failed:
            print(out[-3000:], *results, f"{len(requests)} requêtes", sep="\n")
            print("FAIL —", ", ".join(failed))
            return 1
        print("PASS")
        return 0


sys.exit(main())
