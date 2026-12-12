"""Generate a core in a temporary directory, then check DollyDbg against the worker's own TID."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

gdb, worker, dolly = (str(Path(arg).resolve()) for arg in sys.argv[1:4])
script = Path(__file__).with_suffix(".lua").resolve()
with tempfile.TemporaryDirectory() as work:
    env = dict(os.environ, DEBUGINFOD_URLS="", QT_QPA_PLATFORM="offscreen", LC_ALL="C")
    capture = subprocess.run([gdb, "-nx", "-batch", "-iex", "set auto-load off", "-ex", "run",
                              "-ex", "generate-core-file witness.core", worker], cwd=work, env=env,
                             capture_output=True, text=True, timeout=15, check=True)
    pid, tid = map(int, re.search(r"^WITNESS (\d+) (\d+)$", capture.stdout, re.M).groups())
    assert pid != tid
    env.update(CORE=str(Path(work, "witness.core")), WORKER=worker, DOLLYDBG_AI_LOG_TOOLS="1")
    if len(sys.argv) > 4:
        env["CORE_MODEL"] = sys.argv[4]
    else:
        env.pop("CORE_MODEL", None)
    run = subprocess.run([dolly, "--headless", "--no-plugins", "--script", str(script)], env=env,
                         text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    print(run.stdout, flush=True)
    run.check_returncode()
    expected = dict(pid=pid, selected_tid=tid, thread_count=2, signal_name="SIGABRT", signal_number=6)
    assert json.loads(re.search(r"^REPORT (.+)$", run.stdout, re.M)[1]) == expected
    if "CORE_MODEL" in env:
        calls = [json.loads(line[10:]) for line in run.stdout.splitlines() if line.startswith("[ai-tool] ")]
        assert any(c["tool"] == "gdb_core_summary" and json.loads(c["result"]) == expected for c in calls)
        answer = run.stdout.split("ANSWER\n", 1)[1].replace("*", "").replace("`", "")
        for key, value in (("Signal", "SIGABRT"), ("TID", tid), ("Threads", 2)):
            assert re.search(rf"(?im)^\s*(?:-\s*)?{key}\s*=\s*{value}\s*$", answer), answer
