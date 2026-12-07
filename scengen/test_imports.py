#!/usr/bin/env python3
"""Without the dev dependencies (`uv sync --no-dev`), gen.py says how to install them instead of a traceback.
python scengen/test_imports.py"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Make reportlab unimportable in the child, as after `uv sync --no-dev`.
code = ("import sys, runpy; sys.modules['reportlab'] = None; sys.argv = ['gen.py', '--seeds', '1'];"
        f"runpy.run_path({os.path.join(HERE, 'gen.py')!r}, run_name='__main__')")
r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
assert r.returncode != 0, r
assert "uv sync" in r.stderr, r.stderr
assert "Traceback" not in r.stderr, r.stderr
import gen  # noqa: E402  (only after the subprocess: importing it here needs the dev dependencies)
assert gen.DEFAULT_OUT == os.path.join(os.path.dirname(HERE), "runs", "scenarios"), gen.DEFAULT_OUT
print("scengen import tests ok")
