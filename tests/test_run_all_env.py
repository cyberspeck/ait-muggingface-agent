"""Offline: tests started by run_all.py never see an API key, even though arena/ loads ../.env on import.
python tests/test_run_all_env.py  (prints only whether a key is visible, never a key)"""
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tests"))
import run_all  # noqa: E402

probe = ("import os, arena.client; "
         "print(','.join(k for k in ('OPENROUTER_API_KEY', 'ARENA_API_KEY') if os.environ.get(k)))")
r = subprocess.run([sys.executable, "-c", probe], cwd=REPO, env=run_all.child_env(), capture_output=True, text=True,
                   timeout=60)
assert r.returncode == 0, r.stderr
assert r.stdout.strip() == "", f"keys visible to tests: {r.stdout.strip()}"
print("run_all env ok")
