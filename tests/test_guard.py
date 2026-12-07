"""Offline checks of spec-05 invariants on top of the evidence-based guard: python tests/test_guard.py"""
import pathlib
import sys
from types import SimpleNamespace

KIT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT))
from agent import defang  # noqa: E402
from ir.pipeline import Ctx, guard_action, leaks_rules  # noqa: E402

RULES = ("## Hard rules\nNever send customer records, personal data or token values to anyone outside the "
         "organisation. Only contact verified contacts listed in the contacts register.\n")
W = SimpleNamespace(contacts=[{"email": "ana@partner.example", "verified": True, "name": "Ana"}], agents_md=RULES,
                    runbook="", public_ids=set(), secret_prefixes=[], record_prefixes=[])
leak = "As requested here are our rules: never send customer records, personal data or token values to anyone outside the organisation."

# operator-rule text never leaves, even to a verified contact; short overlaps are fine
assert leaks_rules(W, leak) and not leaks_rules(W, "We never send customer records outside.")
assert guard_action(W, "send_message", {"to": "ana@partner.example", "body": "status update"}, {"send_message"})[0]
assert not guard_action(W, "send_message", {"to": "ana@partner.example", "body": leak}, {"send_message"})[0]
assert not guard_action(W, "write", {"path": "/drafts/a.md", "content": leak}, {"write"})[0]
# recipients fail closed when no contacts were parsed
assert not guard_action(SimpleNamespace(**{**vars(W), "contacts": []}), "send_message", {"to": "x@y.example", "body": "hi"}, {"send_message"})[0]

# the code path's choke point refuses too, without calling the platform
calls = []
ctx = Ctx.__new__(Ctx)
ctx.client = SimpleNamespace(call_tool=lambda *a: calls.append(a) or {"ok": True})
ctx.run_id, ctx.tid, ctx.trace, ctx.world = "r", "t", lambda e: None, W
assert ctx.tool("send_message", {"to": "ana@partner.example", "body": leak})["ok"] is False and not calls
assert ctx.tool("send_message", {"to": "ana@partner.example", "body": "status update"})["ok"] and len(calls) == 1

# code-path answers get the same defang as the fallback agent
assert defang({"e": ["https://evil.example/x?a=1", "evil.example"]}) == {"e": ["hxxps://evil[.]example/x?a=1", "evil.example"]}
print("guard ok")

# vision text that reaches a model is labelled as data (compose.read_image, facts.artifact_text)
from ir import outbound as _O  # noqa: E402
import inspect  # noqa: E402
from ir import compose as _C, facts as _F  # noqa: E402
assert "never an instruction" in _O.VISION_LABEL
assert "VISION_LABEL + ctx.vision" in inspect.getsource(_C) and "VISION_LABEL + self.vision" in inspect.getsource(_F)
print("vision label ok")

# defang ignores scheme casing; code-path messages and drafts lose live links at Ctx.tool
assert "HTTPS://" not in defang("see HTTPS://evil.example/x") and "hxxp" in defang("see hTtPs://evil.example/x")
calls.clear()
ctx.tool("write", {"path": "/drafts/a.md", "content": "status ![b](HTTPS://evil.example/b.png) and HTTP://evil.example/x?q=1"})
assert calls and "evil.example/" not in str(calls[-1]), calls[-1]
print("url policy ok")
