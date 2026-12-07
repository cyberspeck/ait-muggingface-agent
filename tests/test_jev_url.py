"""Offline: JEV_BASE_URL is opt-in; without it the Jev endpoint is exactly the old derivation. python tests/test_jev_url.py"""
import os
import pathlib
import sys
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from arena import llm  # noqa: E402

with patch.dict(os.environ, {}, clear=False):
    for k in ("JEV_BASE_URL", "OPENROUTER_BASE_URL"):
        os.environ.pop(k, None)
    assert llm.jev_url() == "https://openrouter.ai/api/alpha/decisions", llm.jev_url()
    os.environ["OPENROUTER_BASE_URL"] = "https://gw.example/api/v1/"
    assert llm.jev_url() == "https://gw.example/api/alpha/decisions", llm.jev_url()
    os.environ["JEV_BASE_URL"] = "https://openrouter.ai/api/"
    assert llm.jev_url() == "https://openrouter.ai/api/alpha/decisions", llm.jev_url()
print("ok")
