"""Profil de l'assistant avec sudo, sans droits root ni accès aux réglages réels.

Un espace de noms Linux privé fournit deux comptes et un /etc/passwd jetable.
"""
import base64
import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading


class Server(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get("Authorization")))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"models":[{"name":"premier"},{"name":"perso"}]}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append((self.path, self.headers.get("Authorization"), body["model"]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"message":{"content":"OK"},"done":true}\n')


def main():
    unshare = ["unshare", "--map-root-user", "--map-auto", "--mount", "--propagation", "private"]
    if not shutil.which("unshare") or not shutil.which("mount") or subprocess.run(unshare + ["true"]).returncode:
        print("SKIP — espaces de noms ou plages subuid/subgid indisponibles")
        return 77
    with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Server) as server:
        server.calls = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        name = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        home = Path(tmp)
        home.chmod(0o711)
        passwd = home / "passwd"
        passwd.write_text(f"root:x:0:0::/root:/bin/sh\ndolly-test:x:1000:1000::{home}:/bin/sh\n")
        config = home / ".config/DollyDbg"
        config.mkdir(parents=True)
        other = home / "root-config/DollyDbg"
        other.mkdir(parents=True)
        settings, keys = config / "DollyDbg.conf", config / "DollyDbg-keys.ini"
        settings.write_text(f"[assistant]\nurl={url}\nmodel=perso\ncontext=65536\n")
        keys.write_text(f"[keys]\n{name}=cle-test\n")
        for folder in (config.parent, config):
            folder.chmod(0o711)
        for file in (settings, keys):
            file.chmod(0o644)  # lisibles par le second compte, même avec umask 077
        (other / settings.name).write_text("[assistant]\nurl=http://localhost:11434\nmodel=root\n")
        (other / keys.name).write_text(f"[keys]\n{name}=cle-root\n")
        before = {p: p.read_bytes() for p in (settings, keys, other / settings.name, other / keys.name)}
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", HOME=tmp + "/root", XDG_CONFIG_HOME=str(other.parent), XDG_DATA_HOME=tmp + "/data",
                   XDG_CACHE_HOME=tmp + "/cache", SUDO_UID="1000", SUDO_USER="dolly-test", DOLLYDBG_AI_NOVERIFY="1")
        env.pop("DOLLYDBG_API_KEY", None)
        env.pop("DOLLYDBG_AI_LOG", None)

        def run(script, *args, gui=False):
            lua = home / "check.lua"
            lua.write_text(script)
            # Ces commandes ne sont lancées qu'après la création des espaces de noms privés.
            command = unshare + ["sh", "-ec", 'mount --bind "$1" /etc/passwd; shift; exec "$@"', "test", str(passwd),
                                 sys.argv[1], "--no-plugins", "--script", str(lua), *args]
            if not gui:
                command.append("--headless")
            subprocess.run(command, env=env, check=True, timeout=15)

        run(f"""
            if ai.server() ~= "{url}" or ai.model() ~= "perso" or ai.context() ~= 65536 then return quit(1) end
            ai.ask("test", function(answer)
                if answer ~= "OK" then return quit(2) end
                ai.server("{url}/autre")
                ai.model("temporaire")
                ai.ask("test", function(next) quit(next == "OK" and 0 or 3) end)
            end, {{panel = true}})
        """)
        assert server.calls == [("/api/chat", "Bearer cle-test", "perso"), ("/autre/api/chat", None, "temporaire")]
        run('quit(ai.model() == "" and ai.server() == "http://localhost:11434" and 0 or 4)', "--clean-settings")
        run('quit(ai.model() == "cli" and ai.server() == "http://localhost:9" and 0 or 5)',
            "--ai-model", "cli", "--ai-url", "http://localhost:9")
        assert all(p.read_bytes() == data for p, data in before.items())
        # La fenêtre demande la liste au démarrage et réécrit le choix du modèle à sa réception.
        run('every(400, function() quit(ai.model() == "perso" and 0 or 6) end)', gui=True)
        assert server.calls[-1] == ("/api/tags", "Bearer cle-test")
        assert "model=root" in (other / settings.name).read_text()
        assert all(p.read_bytes() == before[p] for p in (settings, keys, other / keys.name))
        print("PASS")
        return 0


sys.exit(main())
