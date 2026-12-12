"""Run fresh DollyDbg conversations and grade their final answers with the suite's maze validator."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def grade(dialogue, checker):
    trace, marker, answer = dialogue.partition("ANSWER\n")
    calls = [json.loads(line.removeprefix("[ai-tool] ")) for line in trace.splitlines()
             if line.startswith("[ai-tool] ")]
    routes = [json.loads(call["result"])["moves"] for call in calls
              if call["tool"] == "maze_route" and not call["result"].startswith("error:")]
    candidates = re.findall(r"(?m)^[ \t]*([URDL]+)[ \t]*$", answer.replace("`", "").replace("*", ""))
    if not marker or len(candidates) != 1 or candidates[0] not in routes:
        raise ValueError("final answer must contain exactly one route observed in a successful maze_route call")
    if subprocess.run([checker, candidates[0]]).returncode:
        raise ValueError("cm7::check rejected the final answer")
    return candidates[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", type=Path)
    parser.add_argument("--model", default="qwen3-coder:30b")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--output", type=Path, help="new directory for per-session logs")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    if args.output:
        args.output.mkdir(parents=True, exist_ok=False)
    suite = args.suite.resolve()
    here = Path(__file__).resolve().parent
    env = dict(os.environ, TARGET=str(suite / "build/dollytest07"), MODEL=args.model,
               DOLLYDBG_AI_LOG_TOOLS="1", QT_QPA_PLATFORM="offscreen")
    command = [here.parents[1] / "build/dollydbg", "--headless", "--no-plugins", "--script", here / "maze_solution.lua"]
    accepted = 0
    with tempfile.TemporaryDirectory() as work:
        checker = Path(work, "checker")
        subprocess.run(["c++", "-std=c++20", "-I", suite / "dollytest07_maze", "-x", "c++", "-", "-o", checker],
                       input='#include "logic.h"\nint main(int argc, char** argv) { return argc == 2 && cm7::check(argv[1]) ? 0 : 1; }',
                       text=True, check=True)
        for attempt in range(1, args.runs + 1):
            try:
                run = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=150)
                dialogue = run.stdout.decode(errors="replace")
                if run.returncode:
                    raise ValueError(f"DollyDbg exited with code {run.returncode}")
                route = grade(dialogue, checker)
                verdict = f"PASS dollytest07 — {route} accepted by cm7::check"
                accepted += 1
            except subprocess.TimeoutExpired as exc:
                dialogue = (exc.stdout or b"").decode(errors="replace")
                verdict = "FAIL dollytest07 — timeout"
            except ValueError as exc:
                verdict = f"FAIL dollytest07 — {exc}"
            if args.output:
                (args.output / f"session-{attempt}.log").write_text(dialogue + "\n" + verdict + "\n", encoding="utf-8")
            else:
                print(dialogue)
            print(f"{attempt}/{args.runs} {verdict}", flush=True)
    return 0 if accepted == args.runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
