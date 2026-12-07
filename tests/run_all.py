"""Run every offline test: python tests/run_all.py

Each test file runs in its own process from the repo root, with API keys removed from its environment, so no test
can spend money. Prints one line per file and `ALL OK` (exit 0) or `FAILED: <files>` (exit 1)."""
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
KEYS = ("OPENROUTER_API_KEY", "ARENA_API_KEY", "TYPESAFE_API_KEY", "CORTECS_API_KEY")
FILES = sorted(REPO.glob("tests/test_*.py")) + sorted(REPO.glob("tools_dev/test_*.py")) + sorted(
    REPO.glob("scengen/test_*.py"))


def child_env() -> dict:
    """The environment for each test: every key set to empty. Removing them would not be enough: arena/ loads .env and
    ../.env on import, and load_dotenv never overrides a variable that is already set (even to "")."""
    return {**os.environ, **{k: "" for k in KEYS}}


def main() -> int:
    env = child_env()
    failed = []
    for f in FILES:
        r = subprocess.run([sys.executable, str(f)], cwd=REPO, env=env, capture_output=True, text=True, timeout=900)
        last = (r.stdout.strip() or r.stderr.strip()).splitlines()[-1:] or [""]
        print(f"{'ok  ' if r.returncode == 0 else 'FAIL'} {f.relative_to(REPO)}  {last[0][:120]}")
        if r.returncode != 0:
            failed.append(str(f.relative_to(REPO)))
    print("ALL OK" if not failed else "FAILED: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
