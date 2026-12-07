"""Offline: without keys, main.py stops with a one-line error naming the missing variable (no traceback, no network).
python tests/test_config.py

The harness is copied to a temporary directory first, so no .env next to the repo (or in its parent) is loaded."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parent.parent

with tempfile.TemporaryDirectory() as d:
    work = pathlib.Path(d) / "parent" / "repo"
    work.mkdir(parents=True)
    for name in ("main.py", "agent.py"):
        shutil.copy(REPO / name, work / name)
    for name in ("arena", "ir"):
        shutil.copytree(REPO / name, work / name, ignore=shutil.ignore_patterns("__pycache__"))
    env = {k: v for k, v in os.environ.items()
           if k not in ("ARENA_API_KEY", "OPENROUTER_API_KEY", "ARENA_BASE_URL", "OPENROUTER_BASE_URL")}
    env["HOME"] = d
    # A base URL nothing listens on: if the harness tried the network anyway, the error would differ.
    env["ARENA_BASE_URL"] = "http://127.0.0.1:9"
    t0 = time.monotonic()
    r = subprocess.run([sys.executable, "main.py", "--kind", "dev", "--tasks", "t01"], cwd=work, env=env,
                       capture_output=True, text=True, timeout=60)
    took = time.monotonic() - t0

assert r.returncode != 0, (r.returncode, r.stdout, r.stderr)
assert "ARENA_API_KEY" in r.stderr, r.stderr
assert "OPENROUTER_API_KEY" in r.stderr, r.stderr
assert "Traceback" not in r.stderr, r.stderr
assert took < 10, took
print("config tests ok")
