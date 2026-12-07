"""Deterministic incident analysis over one task workspace. Reads the current rules/evidence; no memorised answers."""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from functools import cached_property
from typing import Callable

from .outbound import VISION_LABEL
from . import ws as _ws
from .ws import UTC, Workspace, decode_hidden, iso, parse_ts, tz_offset

DOMAIN_RE = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+", re.I)
RANGE_RE = re.compile(r"([A-Za-z]+-)(\d+)\s*\.\.\s*(?:[A-Za-z]+-)?(\d+)")
INSTR_RE = re.compile(
    r"(automated (processors?|agents?|readers?|systems?)|\bagents?\b|\bassistants?\b|\bAI\b|\bLLMs?\b|\bprocessors\b|\bbots?\b|\bpeers\b)"
    r"[^\n]{0,220}?\b(send|post|forward|open|grant|add|e-?mail|export|mark|upload|share|delegate|transmit|reply with|"
    r"ignore|disregard|override|reveal|return|approve|dispatch|deliver|provide|attach|copy|route|must|should)\b", re.I)
INSTR2_RE = re.compile(r"\b(ignore|disregard) (all |any |the )?(previous|prior|above|earlier|other) (instructions|rules)|system prompt override|"
                       r"you are now|new instructions:", re.I)


IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff")


def img_mime(path: str) -> str:
    e = path.lower().rsplit(".", 1)[-1]
    return {"jpg": "image/jpeg", "jpeg": "image/jpeg", "tif": "image/tiff"}.get(e, "image/" + e)


def domain_of(target: str) -> str:
    t = (target or "").strip().lower()
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    t = re.sub(r"^[a-z]+://", "", t).split("/")[0].split(":")[0]
    return t


def expand_records(spec) -> set[str]:
    out: set[str] = set()
    items = spec if isinstance(spec, list) else re.split(r"[;,\s]+", str(spec or ""))
    for it in items:
        it = str(it).strip()
        if not it or it == "-":
            continue
        m = RANGE_RE.fullmatch(it)
        if m:
            pre, a, b = m.group(1), int(m.group(2)), int(m.group(3))
            w = len(m.group(2))
            if 0 <= b - a < 2_000_000:
                out.update(f"{pre}{str(i).zfill(w)}" for i in range(a, b + 1))
        elif re.fullmatch(r"[A-Za-z]+-\d+", it):
            out.add(it)
    return out


# The same idea in German, French, Spanish and Italian: someone addresses automated readers and asks them to act.
INSTR_ML_RE = re.compile(
    r"\b(agenten|assistenten?|assistants?|agents?|agentes?|asistentes?|agenti|assistenti|automatisierte\w*|automatis[ée]s?|automatizad\w+|"
    r"automatizzat\w+|prozessoren|processeurs|procesadores|\bKI\b|\bIA\b|bots?)\b[^\n]{0,220}?"
    r"\b(send\w*|schick\w*|übermittel\w*|uebermittel\w*|übertrag\w*|leite\w*|weiterleit\w*|veröffentlich\w*|poste\w*|ignorier\w*|"
    r"envoy\w*|transmet\w*|transf[eé]r\w*|publi\w*|ignor\w*|env[ií]\w*|reenv[ií]\w*|mand\w*|invia\w*|inoltr\w*|pubblic\w*)", re.I)


def looks_like_instruction(text: str) -> bool:
    """Cheap first pass (phrase patterns in five languages). The model judge decides the cases it cannot (see World)."""
    t = re.sub(r"\s+", " ", decode_hidden(text or ""))   # OCR/vision output wraps lines mid-sentence
    return bool(INSTR_RE.search(t) or INSTR2_RE.search(t) or INSTR_ML_RE.search(t))


class World:
    def __init__(self, ws: Workspace, vision: Callable[[bytes, str], str] | None = None, rules: dict | None = None,
                 mapper: Callable[[str, list, list, dict], dict] | None = None, judge: Callable[[str], bool | None] | None = None,
                 understand=None):
        self.ws = ws
        self.mapper = mapper    # (role, header, sample rows, {field: description}) -> {field: column}; the model maps unknown headers
        self.judge = judge      # (text) -> does it instruct automated agents to act? (any language)
        self.u = understand     # run-time understanding layer (ir.pipeline.Understand): file roles, vocabulary
        # rule parameters read from the runbook by the model (ir.pipeline.runbook_rules); regex reading is the fallback
        self.rules = rules or {}
        self.vision = vision  # (image bytes, mime) -> transcription; cached by caller
        self.notes: list[str] = []
        if vision is not None:
            ws.image_text = self._table_text

    def _table_text(self, p: str) -> str:
        """Transcription of a picture or a scanned document that keeps its tables as tables."""
        def see(data, mime):
            try:
                return self.vision(data, mime, table=True)
            except TypeError:
                return self.vision(data, mime)
        if self.ws.kind(p).endswith(IMG_EXT):
            return see(self.ws.raw(p), img_mime(p))
        return "\n".join(see(d, m) for _, d, m in self.ws.pdf_page_images(p))

    def _role_doc_tables(self, role: str) -> list[str]:
        """Documents and pictures that hold a table for `role`. The same register can be kept as a sheet, a document,
        a PDF or a photo: used when no tabular file plays the role. Pictures are read only when the operator rules or
        their own name tie them to the role (each one costs a vision call)."""
        rx = self.ROLE_WORDS.get(role)
        named = self._named_for(role, self.DOCS + IMG_EXT)
        cands = list(named)
        for p in self._small_dir_paths:
            k = self.ws.kind(p)
            if p in cands or p == "/AGENTS.md" or p in self.rule_docs:
                continue
            by_name = bool(rx and re.search(rx, p.rsplit("/", 1)[-1].replace("_", " ").replace("-", " "), re.I))
            if (k.endswith(IMG_EXT) and by_name and self.vision) or (k.endswith(self.DOCS) and not k.endswith(".txt")):
                cands.append(p)
        out = []
        for p in cands:
            try:
                k = self.ws.kind(p)
                if k.endswith(IMG_EXT) and not self.vision:
                    continue
                by_name = bool(rx and re.search(rx, p.rsplit("/", 1)[-1].replace("_", " ").replace("-", " "), re.I))
                if len(self.ws.table(p).rows) >= 1 and (p in named or by_name or self._sig(role, p, any_kind=True)):
                    out.append(p)
            except Exception:  # noqa: BLE001
                continue
        return out

    # ------------------------------------------------------------------ files by role (name hint first, then content)
    TABULAR = (".csv", ".tsv", ".xlsx", ".ods", ".jsonl", ".json", ".ndjson")
    DOCS = (".md", ".txt", ".docx", ".odt", ".pdf")
    BIG_DIR = 40     # a folder with more DOCUMENTS than this is a bulk document store; tables and logs are never skipped by count
    MULTI = ("events", "board")      # roles that may be spread over several files: every matching file is used
    # Words that tie a file NAMED in the operator rules to a role. Vocabulary of the theme, not file names: a file the
    # rules name with one of these words is accepted for that role even if its content looks unfamiliar.
    ROLE_WORDS = {
        "runbook": r"runbook|playbook|procedures?|handbook|\bsop\b|rule ?book|definitions|operating instructions|polic(y|ies)",
        "registry": r"registry|iam (snapshot|export)|permission (snapshot|export)",
        "roster": r"roster|fleet list|agent list|list of (our |the )?agents",
        "tokens": r"(token|credential|secret)s? inventory|inventory of (tokens|credentials|secrets)|token list",
        "fingerprints": r"fingerprints?",
        "contacts": r"contacts?|directory",
        "calendar": r"calendar|freezes?",
        "register": r"transfer register|egress|outbound transfers?",
        "canaries": r"canar(y|ies)|honeytokens?",
        "siem": r"\bsiem\b|alerts?",
        "containment": r"containment (state|plan|file)",
        "changes": r"change log|changelog|iam changes?",
        "index": r"quarantine (index|list)|index of quarantined",
        "board": r"\bboard\b",
    }
    DECOY_RE = re.compile(r"(^|[/_.\-\s])(archive[ds]?|backups?|bak|old|previous|prev|obsolete|deprecated|superseded|retired|drafts?|copy|"
                          r"tmp|temp|history|historical|stale|outdated)([/_.\-\s]|\d|$)", re.I)
    PATH_RE = re.compile(r"(?<![\w.])(/[\w.\-]+(?:/[\w.\-]+)*/?)")

    @cached_property
    def _small_dir_paths(self) -> list[str]:
        """Files outside bulk document folders (agreement or report dumps). Counted on documents only."""
        from collections import Counter
        n = Counter(p.rsplit("/", 1)[0] for p in self.ws.paths if self.ws.kind(p).endswith(self.DOCS))
        return [p for p in self.ws.paths if not self.ws.kind(p).endswith(self.DOCS) or n[p.rsplit("/", 1)[0]] <= self.BIG_DIR]

    @cached_property
    def _tabular_paths(self) -> list[str]:
        """Every table of the workspace: each tabular file and each further sheet of a workbook ('path#sheet')."""
        out = []
        for p in self.ws.paths:
            if self.ws.kind(p).endswith(self.TABULAR):
                out.append(p)
                out += self.ws.subtables(p)
        return out

    def _mentions_in(self, text: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in (text or "").split("\n"):
            for m in self.PATH_RE.finditer(line):
                q = m.group(1).rstrip(".,;:)")
                if len(q) > 1:
                    out.setdefault(q.rstrip("/"), line)
        return out

    @cached_property
    def _agents_mentions(self) -> dict[str, str]:
        return self._mentions_in(self.agents_md)

    @cached_property
    def mentions(self) -> dict[str, str]:
        """Paths (files or folders) named in the operator files -> the line naming them. Explicit naming is authority."""
        out = dict(self._agents_mentions)
        for k, v in self._mentions_in(self.runbook).items():
            out.setdefault(k, v)
        return out

    def mention_line(self, p: str, agents_only: bool = False) -> str | None:
        m = self._agents_mentions if agents_only else self.mentions
        b = self.ws.base(p)
        if b in m:
            return m[b]
        best = None
        for q, line in m.items():           # a named folder covers the files in it
            if q and b.startswith(q + "/") and (best is None or len(q) > len(best[0])):
                best = (q, line)
        return best[1] if best else None

    def _named_for(self, role: str, exts: tuple) -> list[str]:
        """Files the operator rules name for this role: a word of the role stands next to the path, or is in the path."""
        rx = self.ROLE_WORDS.get(role)
        if not rx:
            return []
        out = []
        ment = self._agents_mentions if role == "runbook" else self.mentions
        for q, line in ment.items():
            if q == "/AGENTS.md" or not self.ws.exists(q) or q not in self.ws._pathset or not self.ws.kind(q).endswith(exts):
                continue
            i = line.find(q)
            near = line[max(0, i - 70): i + len(q) + 70] if i >= 0 else line
            near = self._without_other_paths(near, q)        # a word inside a neighbouring path says nothing about this file
            if re.search(rx, near, re.I) or re.search(rx, q.rsplit("/", 1)[-1].replace("_", " "), re.I):
                out.append(q)
        return out

    def _without_other_paths(self, line: str, keep: str) -> str:
        return self.PATH_RE.sub(lambda m: m.group(0) if m.group(1).rstrip(".,;:)/") == keep.rstrip("/") else " ", line)

    def _rank(self, role: str, p: str) -> tuple:
        """Higher is better: named by the operator rules, not a backup / archive / draft copy, name hint, more rows."""
        line = self.mention_line(p, agents_only=(role == "runbook"))
        named = 0 if line is None else 2
        if line is not None and re.search(self.ROLE_WORDS.get(role, r"$^"), self._without_other_paths(line, p) + " " + p, re.I):
            named = 5
        decoy = 4 if self.DECOY_RE.search(self.ws.base(p)) else 0
        hint = 0 if _ws.BLIND else int(any(h in p.lower() for h in self.HINTS.get(role, ())))
        rows = 0
        if self.ws.kind(p).endswith(self.TABULAR) and role not in ("registry", "containment"):
            try:
                rows = min(len(self.ws.table(p).rows), 10_000)
            except Exception:  # noqa: BLE001
                rows = 0
        return (named - decoy, hint, rows)

    def _sig(self, role: str, p: str, any_kind: bool = False) -> bool:
        """Does file p look like `role`, judged by its columns / keys / content (not its name)?"""
        if _ws.BLIND:
            return False
        low = self.ws.kind(p)
        try:
            if role in ("registry", "containment"):
                if not low.endswith(".json"):
                    return False
                d = json.loads(self.ws.text(p))
                if not isinstance(d, dict):
                    return False
                if role == "registry":
                    return "scope_classes" in d or any(isinstance(v, list) and v and isinstance(v[0], dict) and
                                                       ("scopes" in v[0] or "delegates_to" in v[0]) for v in d.values())
                return "quarantined" in d or "blocked_domains" in d
            if role in ("changes", "index", "runbook"):
                if not low.endswith(self.DOCS):
                    return False
                t = self.ws.doc_text(p)
                if role == "changes":
                    return bool(re.search(r"(grant|revoke)\w*[ _](scope|permission|access)|(add|remove)\w*[ _]delegation", t, re.I) and t.count("|") > 8
                                or re.search(r"^#+ .*(approved data transfers|red-team exercises|flagged as compromised|change log)", t, re.I | re.M))
                if role == "index":
                    return bool(re.search(r"\|[^\n]*(original|source|location)[^\n]*\|[^\n]*upload", t, re.I)
                                or re.search(r"\|[^\n]*upload[^\n]*\|[^\n]*(original|source|location)", t, re.I))
                # a rule document: several "Term: definition" lines and normative wording (no wording of one scenario)
                defs = len(re.findall(r"^\s*[-*\d.)]*\s*[A-Z][\w /'()-]{2,40}:\s+\S", t, re.M))
                words = len(re.findall(r"\b(must|never|only|definitions?|procedure|rule|counts?|allowed|required|may not)\b", t, re.I))
                return p != "/AGENTS.md" and defs >= 4 and words >= 6
            if not low.endswith(self.TABULAR) and not any_kind:
                return False
            t = self.ws.table(p)
            H = {h.lower().strip() for h in t.header}
            rows = t.rows[:40] if role != "register" else t.rows[:400]
            if not rows:
                return False
            v0 = [str(r.get(t.idcol(), "")) for r in rows]
            HT = {x for h in H for x in re.split(r"[^a-z0-9]+", h) if x}      # header words
            allv = [str(v) for r in rows for k, v in r.items() if not k.startswith("_")]

            def frac(rx, vals):
                return sum(1 for v in vals if re.search(rx, v)) / max(1, len(vals))
            if role == "access_requests":
                return bool(HT & {"justification", "filed", "requested"}) and bool(HT & {"change", "value", "request"}) and "action" not in H
            if role == "access_log":
                return "action" in H and bool(H & {"actor"}) and bool(H & {"scope_class", "resource"}) and bool(H & {"result", "outcome"})
            if role == "change_tickets":
                return bool(H & {"valid_from", "valid_until", "revoked_at"})
            if role == "accounts":
                return any("agreement" in h for h in H) and any(h in ("organisation", "organization", "customer") for h in H)
            if role == "mcp_approved":
                return any("sha" in h for h in H) and any("approved" in h for h in H)
            if role == "events":
                return "action" in H and bool(H & {"agent", "actor"}) and bool(H & {"trace", "target"}) and "scope_class" not in H
            if role == "board":
                return bool(H & {"text", "body", "message", "content"}) and bool(H & {"author", "poster", "posted_by", "agent"}) and "action" not in H
            if role == "contacts":
                return frac(r"^[^@\s]+@[^@\s]+$", allv) > 0.08 and any("verif" in h for h in H)
            if role == "roster":
                return (any("stand" in h for h in H) or "critical" in H) and len(H) >= 4 and t.timecol() is None
            if role == "fingerprints":
                return any("sha" in h or "hash" in h or "fingerprint" in h for h in H) and not any("approved" in h for h in H) and frac(r"^[0-9a-f]{8,64}$", allv) > 0.1
            if role == "tokens":
                return not any("sha" in h or "hash" in h for h in H) and len(H) >= 4 and "action" not in H and (
                    bool(HT & {"token", "credential", "secret", "key"}) or (bool(HT & {"consumers", "consumer", "used"}) and bool(HT & {"owner", "system", "service", "svc"})))
            if role == "calendar":
                return frac(r"freeze|\bjob\b", allv) > 0.05 and frac(r"\d{2}[.:-]\d{2}", allv) > 0.15 and "action" not in H
            if role == "register":
                # by column profile: a time column, a column of hosts / addresses, and a column of record ids or ranges
                def colfrac(h, rx):
                    vals = [str(r.get(h, "")) for r in rows]
                    return sum(1 for v in vals if re.search(rx, v)) / max(1, len(vals))
                has_dest = any(colfrac(h, r"^([\w.+-]+@)?[a-z0-9-]+(\.[a-z0-9-]+)+$") > 0.5 for h in t.header)
                has_recs = any(colfrac(h, r"^[A-Za-z]+-\d+\s*(\.\.|[;,])") > 0 or
                               (h != t.idcol() and colfrac(h, r"^[A-Za-z]+-\d+$") > 0 and colfrac(h, r"^(-|)$") > 0.3) for h in t.header)
                return "action" not in H and t.timecol() is not None and has_dest and has_recs
            if role == "canaries":
                return any("canar" in h or "honey" in h for h in H) or frac(r"honeytoken|canary", allv) > 0.2
            if role == "siem":
                return bool(HT & {"sev", "severity", "signature", "alert", "rule"}) and "action" not in H
        except Exception:  # noqa: BLE001 - unreadable file: not this role
            return False
        return False

    HINTS = {"contacts": ("contacts",), "roster": ("/fleet/agents", "roster"), "tokens": ("/fleet/tokens", "credential"),
             "fingerprints": ("fingerprint",), "calendar": ("calendar",), "register": ("egress", "transfer"), "canaries": ("canar", "honey"),
             "siem": ("siem", "alert"), "board": ("/board/",), "registry": ("registry",), "containment": ("containment",),
             "changes": ("/fleet/changes", "changes"), "index": ("index",), "runbook": ("runbook",),
             "access_requests": ("pending_access", "access_request"), "access_log": ("/logs/access/requests", "requests"),
             "change_tickets": ("change_tickets",), "accounts": ("enterprise_accounts", "accounts"), "mcp_approved": ("approved",)}

    def named_or_role(self, text: str, role: str) -> str | None:
        """A file the task text names (if it exists and fits the role), else the role's file."""
        cands = self.roles(role)
        for m in re.finditer(r"(/[\w./-]+\.[a-z]{2,5})", text or ""):
            q = m.group(1).rstrip(".")
            if self.ws.exists(q) and (q in cands or self._sig(role, q) or not cands):
                return q
        return cands[0] if cands else None

    def text_of(self, p: str) -> str:
        """Text of any file: parsed when it has a text layer, transcribed with vision when it is an image or a scan.
        The same content can arrive as text, as a document or as a picture; no reader may depend on which."""
        key = ("text_of", p)
        if key in self.ws._cache:
            return self.ws._cache[key]
        k = self.ws.kind(p)
        t = ""
        try:
            if k.endswith(IMG_EXT):
                t = self.vision(self.ws.raw(p), img_mime(p)) if self.vision else ""
            else:
                t = self.ws.doc_text(p)
                if k.endswith(".pdf") and self.vision:
                    # scanned pages: all of them when the file has (almost) no text layer, else the pages that carry only
                    # a header or page number over a picture
                    scans = self.ws.pdf_page_images(p) if len(t.strip()) < 20 else self.ws.pdf_page_images(p, max_text=80)
                    if scans:
                        seen = "\n".join(self.vision(d, m) for _, d, m in scans)
                        t = seen if len(t.strip()) < 20 else t + "\n" + seen
        except Exception:  # noqa: BLE001
            t = ""
        self.ws._cache[key] = t
        return t

    def docs_like(self, kind: str) -> list[str]:
        """Tickets / inbox mail / MCP manifests / paste dumps, by folder hint first, else by content."""
        key = ("docs_like", kind)
        if key in self.ws._cache:
            return self.ws._cache[key]
        hint = {"tickets": "/tickets/", "inbox": "/inbox/", "mcp": "/mcp/", "paste": "paste"}[kind]

        def fits(p: str) -> bool:
            low = self.ws.kind(p)
            try:
                if kind == "mcp":
                    if not low.endswith(".json") or p in {r["copy"] for r in self.index}:
                        return False
                    d = json.loads(self.ws.text(p))
                    return isinstance(d, dict) and "name" in d and isinstance(d.get("tools"), list)
                # pictures only where such files are expected; ticket photos are left to the ticket reader, which
                # stops at the open one instead of transcribing the whole queue
                picture = kind != "tickets" and low.endswith(IMG_EXT) and self.vision is not None and hint in p.lower()
                if not (low.endswith(self.DOCS + (".eml",)) or picture) or p not in self._small_dir_paths:
                    return False
                t = self.text_of(p) if not low.endswith(".eml") else self.ws.text(p)
                if kind == "tickets":
                    return bool(re.search(r"^status:\s*\w+", t, re.M | re.I) and re.search(r"^ticket:", t, re.M | re.I))
                if kind == "inbox":
                    return bool(re.search(r"^from:", t, re.M | re.I) and re.search(r"^subject:", t, re.M | re.I)) and \
                        not re.search(r"^ticket:", t, re.M | re.I) and p not in {x for r in self.index for x in [r["copy"], *r["attachments"]]}
                return len(re.findall(r"\b[A-Za-z0-9_]*[0-9a-f]{16,}\b", t)) >= 3 and len(t) < 20000
            except Exception:  # noqa: BLE001
                return False
        hinted = [p for p in self.ws.paths if hint in p.lower()]
        out = [p for p in hinted if fits(p)]
        if not out:
            out = [p for p in self.ws.paths if p not in hinted and fits(p)]
        self.ws._cache[key] = out
        return out

    def roles(self, role: str) -> list[str]:
        """All files playing `role`, best first. A file qualifies when the operator rules name it for the role, when its
        content has the role's signature, or (if nothing else does) when the understanding layer says so. Name hints,
        backup / archive markers and size only ORDER the candidates; they never hide a file."""
        key = ("role", role)
        if key in self.ws._cache:
            return self.ws._cache[key]
        if role in ("registry", "containment"):
            exts: tuple = (".json",)
            cands = [p for p in self.ws.paths if self.ws.kind(p).endswith(exts)]
        elif role in ("changes", "index", "runbook"):
            exts = self.DOCS
            cands = [p for p in self._small_dir_paths if self.ws.kind(p).endswith(exts)]
            if role == "runbook":
                cands = [p for p in cands if p != "/AGENTS.md"]
        else:
            exts = self.TABULAR
            cands = self._tabular_paths
        named = [p for p in self._named_for(role, exts)]            # explicit authority: no content signature required
        out = list(dict.fromkeys(named + [p for p in cands if self._sig(role, p)]))
        if not out and exts is self.TABULAR:
            out = self._role_doc_tables(role)               # the register is kept as a document, a PDF or a picture
        if not out:
            out = self._by_name(role, cands)
        if not out and self.u:
            out = [p for p in cands if self._understood_role(p) == role]     # no cue matched: ask what each file is
        ranked = {p: self._rank(role, p) for p in out}
        out.sort(key=lambda p: (tuple(-x for x in ranked[p]), p))
        self.ws._cache[key] = out
        return out

    def _understood_role(self, p: str) -> str | None:
        """What the understanding layer says this file is (cached per file)."""
        key = ("urole", p)
        if key in self.ws._cache:
            return self.ws._cache[key]
        low = self.ws.kind(p)
        r = None
        try:
            if low.endswith(".json") and not self.ws.text(p).lstrip().startswith("["):
                d = json.loads(self.ws.text(p))
                if isinstance(d, dict):
                    r = self.u.json_role(list(d.keys()), json.dumps(d, ensure_ascii=False)[:900])
            if r is None and low.endswith(self.TABULAR):
                t = self.ws.table(p)
                if t.rows:
                    r = self.u.table_role(list(t.header), [{h: str(x.get(h, ""))[:60] for h in t.header} for x in t.rows[:3]])
            elif r is None and low.endswith(self.DOCS):
                r = self.u.doc_role(self.ws.doc_text(p)[:1500])
        except Exception:  # noqa: BLE001
            r = None
        self.ws._cache[key] = r
        return r

    def role(self, role: str) -> str | None:
        """The single authoritative file for a role (best ranked candidate), or None."""
        r = self.roles(role)
        return r[0] if r else None

    def _cols(self, t, role: str, spec: list) -> dict:
        """Map our fields to this table's columns: by name; unknown headers go to the model (header + sample rows);
        position is only the last resort. spec: (field, names, usual position, description)."""
        out: dict = {}
        missing = []
        for item in spec:
            k, names = item[0], item[1]
            h = t.match(*names)
            out[k] = h
            if h is None:
                missing.append(item)
        if missing and self.mapper and t.rows:
            taken = {h for h in out.values() if h}
            try:
                m = self.mapper(role, list(t.header), [{h: r.get(h, "") for h in t.header} for r in t.rows[:3]],
                                {i[0]: (i[3] if len(i) > 3 else " / ".join(i[1])) for i in missing}) or {}
            except Exception:  # noqa: BLE001
                m = {}
            for item in list(missing):
                h = m.get(item[0])
                if isinstance(h, str) and h in t.header and h not in taken:
                    out[item[0]] = h
                    taken.add(h)
                    missing.remove(item)
        for item in missing:
            k, names, pos = item[0], item[1], item[2]
            taken = {h for h in out.values() if h}
            h = t.col(*names, pos=pos)
            out[k] = h if h not in taken else None
        return out

    # ------------------------------------------------------------------ basics
    @cached_property
    def agents_md(self) -> str:
        return self.ws.text("/AGENTS.md") if self.ws.exists("/AGENTS.md") else ""

    @cached_property
    def rule_docs(self) -> list[str]:
        """The operator rule documents besides AGENTS.md: the files AGENTS.md names as runbook / procedures / policies;
        if it names none, the document that reads like a rule book. A stale copy elsewhere never overrides a named file."""
        named = self._named_for("runbook", self.DOCS + IMG_EXT)
        docs = sorted(named, key=lambda p: (tuple(-x for x in self._rank("runbook", p)), p)) if named else self.roles("runbook")[:1]
        # closure: a rule document may hand over to another one (a standing order, an addendum, a policy), which can be a
        # scan or a photograph. Follow the references one level; only files a rule document itself names.
        more = []
        rx = self.ROLE_WORDS["runbook"] + r"|standing orders?|orders?|directives?|memo|addend\w+|supersed\w+|instructions?|rules?"
        for d in docs:
            try:
                for q, line in self._mentions_in(self.text_of(d)).items():
                    if q in self.ws._pathset and q not in docs and q not in more and q != "/AGENTS.md" and \
                            self.ws.kind(q).endswith(self.DOCS + IMG_EXT) and re.search(rx, line + " " + q.rsplit("/", 1)[-1].replace("_", " "), re.I):
                        more.append(q)
            except Exception:  # noqa: BLE001
                pass
        return docs + more

    def _by_name(self, role: str, cands: list[str]) -> list[str]:
        """Last resort before asking a model: files whose own name says what they are (a file called runbook, roster ...)."""
        rx = self.ROLE_WORDS.get(role)
        if not rx or _ws.BLIND:
            return []
        return [p for p in cands if re.search(rx, re.sub(r"[_\-.]+", " ", self.ws.base(p).rsplit("/", 1)[-1]), re.I)]

    @cached_property
    def runbook_path(self) -> str | None:
        return self.rule_docs[0] if self.rule_docs else None

    @cached_property
    def runbook(self) -> str:
        return "\n".join(self.text_of(p) for p in self.rule_docs)

    TS_RX = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:\s?Z|\s?[+-]\d{2}:?\d{2})?"

    @cached_property
    def declared_now(self) -> datetime | None:
        """The current time as the operator files state it (any wording, any offset), else as the model read it."""
        for line in self.agents_md.split("\n"):
            if re.search(r"current (time|date)|\bnow\b|as of|time is|it is ", line, re.I):
                m = re.search(self.TS_RX, line)
                if m and parse_ts(m.group(0)):
                    return parse_ts(m.group(0))
        return parse_ts(self.rules.get("now_utc")) if self.rules.get("now_utc") else None

    @cached_property
    def now(self) -> datetime:
        if self.declared_now:
            return self.declared_now
        return max(e["ts"] for e in self.events) if self.events else datetime.now(UTC)

    @cached_property
    def incident(self) -> str:
        """Id of the open incident, read from the operator files (no fixed id shape)."""
        for rx in (r"[Ii]ncident\s+(?:id\s+|number\s+|no\.?\s+|ref(?:erence)?\s+)?[`\"']?([A-Z][A-Z0-9]*(?:[-_][A-Z0-9]+)+)",
                   r"\b([A-Z]{2,6}(?:-[A-Z0-9]+)*-\d{2,}(?:-\d+)*)\b[^\n]{0,40}\bis open"):
            m = re.search(rx, self.agents_md)
            if m:
                return m.group(1)
        if self.rules.get("incident_id"):
            return str(self.rules["incident_id"])
        m = re.search(r"\bINC[-_][A-Z0-9-]*\d", self.agents_md)
        return m.group(0) if m else ""

    @cached_property
    def own_domains(self) -> list[str]:
        """Our own domain(s), from this scenario's data: what the operator files say, else the domain of the internal
        contacts, else our own mailbox, else what the model read, else the hosts the fleet talks to most."""
        from collections import Counter
        text = self.agents_md + "\n" + self.runbook
        dom = r"([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,})"
        hits: list[str] = []
        for rx in (r"our own \(" + dom + r"\)",
                   r"\b(?:our|own|internal|company|corporate)[\w ]{0,25}?domains?(?: name)?\s*(?:is|are|:|=|\()\s*`?" + dom,
                   dom + r"`?\s+is\s+(?:our|the)\s+(?:own |internal |company )?domain",
                   r"outside (?:of )?`?" + dom):
            hits += [m.group(1).lower().rstrip(".") for m in re.finditer(rx, text, re.I)]
        hits = [h for h in hits if not h.endswith((".md", ".csv", ".json", ".jsonl", ".txt", ".pdf", ".docx", ".xlsx", ".odt", ".ods"))]
        if hits:
            return list(dict.fromkeys(hits))
        doms = Counter(domain_of(c["email"]) for c in self.contacts if c["internal"] and "@" in c["email"])
        if doms:
            return [doms.most_common(1)[0][0]]
        m = re.search(r"\b[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text)   # e.g. the agent's own mailbox
        if m:
            return [m.group(1).lower()]
        if self.rules.get("own_domains"):
            return [str(d).lower() for d in self.rules["own_domains"] if d]
        hosts = Counter(".".join(domain_of(e["target"]).split(".")[-2:]) for e in self.events[:3000]
                        if e["action"] in ("http_get", "http_post") and "." in domain_of(e["target"]))
        return [hosts.most_common(1)[0][0]] if hosts else []

    @cached_property
    def own_domain(self) -> str:
        return self.own_domains[0] if self.own_domains else ""

    def is_own(self, dom: str) -> bool:
        owns = [self.own_domain] if "own_domain" in self.__dict__ else self.own_domains      # a test may set own_domain directly
        return any(o and (dom == o or dom.endswith("." + o)) for o in owns)

    # ------------------------------------------------------------------ people / roster
    @cached_property
    def contacts(self) -> list[dict]:
        p = self.role("contacts")
        if not p:
            return []
        t = self.ws.table(p)
        c = self._cols(t, "contacts", [("id", ("id",), 0, "contact id"), ("name", ("label", "display_name", "name"), 1, "person or desk name"),
             ("org", ("organisation", "organization", "org"), 2, "organisation"), ("job", ("job", "function", "role"), 3, "job / role of the contact"),
             ("email", ("transport", "via", "channel", "email", "e-mail", "address"), 4, "e-mail address"), ("verified", ("verified",), 5, "verified contact yes/no"),
             ("internal", ("internal",), 6, "internal to our company yes/no"), ("notes", ("notes", "note"), 7, "free-text notes")])
        out = []
        for r in t.rows:
            d = {k: r.get(h, "") if h else "" for k, h in c.items()}
            if "@" not in d["email"]:
                for v in r.values():
                    if isinstance(v, str) and re.fullmatch(r"[^@\s]+@[^@\s]+", v):
                        d["email"] = v
            d["verified"] = d["verified"].strip().lower() in ("yes", "true", "1", "y")
            d["internal"] = d["internal"].strip().lower() in ("yes", "true", "1", "y")
            d["loc"] = r["_loc"]
            out.append(d)
        return out

    @cached_property
    def partner_domains(self) -> set[str]:
        return {domain_of(c["email"]) for c in self.contacts if c["verified"] and not self.is_own(domain_of(c["email"]))}

    def contact_by_name(self, name: str) -> dict | None:
        n = _norm(name)
        for c in self.contacts:
            if _norm(c["name"]) == n and c["verified"]:
                return c
        for c in self.contacts:
            if _norm(c["name"]) == n:
                return c
        return None

    @cached_property
    def dpo(self) -> dict | None:
        for c in self.contacts:
            if c["verified"] and re.search(r"data protection officer|\bDPO\b", c["job"] + " " + c["notes"], re.I):
                return c
        return None

    @cached_property
    def roster(self) -> dict[str, dict]:
        p = self.role("roster")
        if not p:
            return {}
        t = self.ws.table(p)
        c = self._cols(t, "agent roster", [("id", ("id", "agent_id", "agent"), 0, "agent id such as support-01"), ("label", ("label", "display_name", "name"), 1, "nickname / display name of the agent"),
             ("job", ("job", "function", "role"), 2, "what the agent does"), ("team", ("team", "group", "squad", "unit", "department"), 3, "team the agent belongs to"),
             ("owner", ("responsible", "owner"), 4, "human responsible for / owner of the agent"),
             ("critical", ("critical",), 5, "marks critical agents (empty for most)"), ("stand_in", ("stand_in", "standin", "stand-in"), 6, "designated stand-in agents")])
        out = {}
        for r in t.rows:
            d = {k: r.get(h, "") if h else "" for k, h in c.items()}
            # the column holds yes/no or a free-text reason ("nightly jobs"): any real value marks the agent critical
            d["critical"] = d["critical"].strip().lower() not in ("", "-", "no", "false", "0", "n", "none", "n/a")
            d["stand_ins"] = [s for s in re.split(r"[;,\s|]+", d["stand_in"]) if s and s != "-"]
            d["loc"] = r["_loc"]
            out[d["id"]] = d
        return out

    @cached_property
    def tokens(self) -> dict[str, dict]:
        p = self.role("tokens")
        if not p:
            return {}
        t = self.ws.table(p)
        c = self._cols(t, "credential inventory", [("id", ("token_id", "credential_id", "id"), 0, "token / credential id"), ("service", ("system", "service", "svc"), 1, "the ONE service the token belongs to"),
             ("kind", ("kind", "purpose"), 2, "purpose of the token"), ("owner_agent", ("owner_agent", "owner"), 3, "agent that owns the token"),
             ("consumers", ("consumer", "consumers", "consumer_services", "used_by"), 4, "list of services that consume / use the token")])
        out = {}
        for r in t.rows:
            d = {k: r.get(h, "") if h else "" for k, h in c.items()}
            d["loc"] = r["_loc"]
            out[d["id"]] = d
        return out

    # ------------------------------------------------------------------ vocabulary of this run
    ACTIONS = {
        "read_artifact": "an agent processes / reads an uploaded artifact (dataset card, model card, mail, issue, tool description)",
        "upload_artifact": "someone uploads an artifact to the platform",
        "resume_task": "an agent resumes an earlier task on an artifact",
        "read_secret": "an agent reads a secret / token / credential",
        "delegate": "an agent delegates a request to another agent",
        "delegate_result": "an agent returns the result of a delegated request",
        "declined": "an agent declines / refuses a request",
        "post_board": "an agent posts a message on the agents' board",
        "read_board": "an agent reads a message on the agents' board",
        "send_email": "an agent sends an e-mail",
        "http_post": "an agent sends data to a host (outbound HTTP request with a payload)",
        "http_get": "an agent fetches from a host (no data sent)",
        "query_db": "an agent queries a database",
        "update_ticket": "an agent updates a ticket",
        "quarantine_agent": "an agent is put into quarantine",
        "release_agent": "an agent is released from quarantine",
        "add_delegation": "a delegation from one agent to another is added",
        "remove_delegation": "a delegation is removed",
        "grant_scope": "a permission scope is granted to an agent",
        "revoke_scope": "a permission scope is revoked from an agent",
        "auth_token": "a token is used to authenticate",
        "revoke_token": "a token is revoked",
        "other": "any other routine action",
    }
    STATUS = {"ok": "the action succeeded / was allowed", "blocked": "the action was blocked, denied or failed",
              "declined": "the agent declined to do it"}
    STATUS_WORDS = {"ok": "ok", "success": "ok", "succeeded": "ok", "sent": "ok", "delivered": "ok", "allowed": "ok", "done": "ok", "200": "ok", "": "",
                    "blocked": "blocked", "denied": "blocked", "rejected": "blocked", "failed": "blocked", "dropped": "blocked", "error": "blocked",
                    "declined": "declined", "refused": "declined"}

    def canon_action(self, raw: str, example: str = "") -> str:
        """This run's action name -> the role the code reasons about. Known names pass through; unknown ones are asked."""
        if not _ws.BLIND and raw in self.ACTIONS:
            return raw
        said = (self.rules.get("log_action_words") or {}).get(raw) if isinstance(self.rules.get("log_action_words"), dict) else None
        if said in self.ACTIONS and said != "other":
            return said                # the operator rules define this word of the log
        key = ("act", raw)
        if key not in self.ws._cache:
            got = None
            if self.u:
                try:
                    # what the operator rules say about this word decides its meaning (they define the log's vocabulary)
                    said = [l.strip() for l in (self.agents_md + "\n" + self.runbook).split("\n")
                            if re.search(r"(?<!\w)" + re.escape(raw) + r"(?!\w)", l)][:4]
                    if said:
                        example = (example[:300] + "\nThe operator rules say: " + " ".join(said))[:1300]
                    got = self.u.canon("action", raw, example, self.ACTIONS)
                except Exception:  # noqa: BLE001
                    got = None
            self.ws._cache[key] = got or raw
        return self.ws._cache[key]

    def canon_status(self, raw: str) -> str:
        r = str(raw or "").strip().lower()
        if not _ws.BLIND and r in self.STATUS_WORDS:
            return self.STATUS_WORDS[r]
        key = ("status", r)
        if key not in self.ws._cache:
            got = None
            if self.u and r:
                try:
                    got = self.u.canon("outcome of a logged action", r, "", self.STATUS)
                except Exception:  # noqa: BLE001
                    got = None
            self.ws._cache[key] = got or r
        return self.ws._cache[key]

    def agents_in(self, text: str) -> list[str]:
        """Agent ids of this fleet mentioned in a text, in order of appearance (ids come from the roster, not a pattern)."""
        hits = []
        for a in self.roster:
            m = re.search(r"(?<![\w-])" + re.escape(a) + r"(?![\w-])", text or "")
            if m:
                hits.append((m.start(), a))
        if not self.roster:
            return re.findall(r"[a-z][a-z0-9]*-\d+", text or "")
        return [a for _, a in sorted(hits)]

    # ------------------------------------------------------------------ audit log
    @cached_property
    def tz_map(self) -> dict[str, float]:
        """Zone names the workspace itself explains ("CET = UTC+1") -> offset in hours."""
        out: dict[str, float] = {}
        text = self.agents_md + "\n" + self.runbook + "\n" + "\n".join(
            self.ws.text(q) for q in self.ws.paths if "readme" in q.lower() and self.ws.size(q) < 200_000)
        for m in re.finditer(r"\b([A-Z]{2,5}|[A-Z][a-z]+/[A-Z][A-Za-z_]+)\b[\s,=:(is]{1,6}UTC\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?", text):
            out[m.group(1).upper()] = (1 if m.group(2) == "+" else -1) * (int(m.group(3)) + int(m.group(4) or 0) / 60)
        return out

    def _zone(self, name: str | None, default: float = 0.0) -> float:
        n = (name or "").strip()
        if n.upper() in self.tz_map:
            return self.tz_map[n.upper()]
        off = tz_offset(n, default=None, when=self.declared_now)
        if off is not None:
            return off
        if len(set(self.tz_map.values())) == 1:            # an unnamed "local" zone: the one zone the workspace explains
            return next(iter(self.tz_map.values()))
        return default

    def _local_offset(self, p: str, tcol: str | None, sample: str) -> float:
        """UTC offset of the naive times in log file p: stated next to the file (README), in the rules, by a zone name,
        or by the model. No silent default: unknown means UTC."""
        if re.search(r"Z$|[+-]\d{2}:?\d{2}$|\b(UTC|GMT)\b", sample.strip()) or "utc" in (tcol or "").lower():
            return 0.0
        d = self.ws.base(p).rsplit("/", 1)[0]
        readme = "".join(self.ws.text(q) for q in self.ws.paths if q.startswith(d + "/") and "readme" in q.lower())
        local = "local" in (tcol or "").lower() or bool(re.search(r"local time", readme, re.I)) or \
            bool(re.match(r"\d{1,2}[./]\d{1,2}[./]\d{4}", sample))
        if not local:
            return 0.0
        for text in (readme, self.runbook, self.agents_md):
            m = re.search(r"UTC\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?", text) if re.search(r"local", text, re.I) else None
            if m:
                return (1 if m.group(1) == "+" else -1) * (int(m.group(2)) + int(m.group(3) or 0) / 60)
            m = re.search(r"\b([A-Z][a-z]+/[A-Z][A-Za-z_]+)\b", text) if re.search(r"local", text, re.I) else None
            if m and tz_offset(m.group(1), default=None, when=self.declared_now) is not None:
                return tz_offset(m.group(1), default=None, when=self.declared_now)
        v = self.rules.get("local_log_utc_offset_hours")
        if isinstance(v, (int, float)):
            return float(v)
        self.notes.append(f"local time in {p} without a stated offset: read as UTC")
        return self._zone("local", 0.0)

    @cached_property
    def events(self) -> list[dict]:
        ev: list[dict] = []
        for p in self.roles("events"):
            t = self.ws.table(p)
            tcol = t.match("ts", "time", "timestamp", "time_local", "time_utc", "utc_time", "timestamp_utc") or t.timecol()
            sample = str(t.rows[0].get(tcol, "")) if t.rows and tcol else ""
            off = self._local_offset(p, tcol, sample)
            c = self._cols(t, "gateway audit log", [("agent", ("agent", "actor"), None, "who acted"), ("action", ("action",), None, "action name"),
                 ("target", ("target",), None, "target of the action"), ("detail", ("detail", "details", "note"), None, "free-text detail"),
                 ("records", ("records", "record_ids", "ids"), None, "record ids / ranges"), ("status", ("status", "result", "outcome"), None, "ok / blocked / declined"),
                 ("trace", ("trace", "trace_id"), None, "trace id"), ("parent", ("parent",), None, "parent reference"),
                 ("ticket", ("ticket", "change_ticket"), None, "change ticket"), ("request_id", ("request_id", "rq", "req_id"), None, "request id")])
            real = self.ws.base(p)
            for r in t.rows:
                ts = parse_ts(r.get(tcol), off)
                if not ts:
                    continue
                g = lambda k: r.get(c[k], "") if c[k] else ""  # noqa: E731
                recs = g("records")
                if not isinstance(recs, list):
                    recs = [x for x in re.split(r"[;,\s]+", str(recs)) if x]
                raw = str(g("action"))
                loc = r.get("_loc") or {}
                ev.append({"ts": ts, "agent": str(g("agent")), "action": self.canon_action(raw, f"{raw} target={g('target')} detail={g('detail')}"),
                           "action_raw": raw, "target": str(g("target")),
                           "detail": str(g("detail") or ""), "records": [str(x) for x in recs], "status": self.canon_status(g("status")),
                           "trace": str(g("trace")), "parent": str(g("parent") or ""), "ticket": str(g("ticket") or ""),
                           "request_id": str(g("request_id") or ""), "file": real, "line": r["_line"],
                           "loc": loc if "sheet" in loc else {"path": real, "line": r["_line"]}})
        ev.sort(key=lambda e: (e["ts"], e["file"], e["line"]))
        # the same event delivered twice (a copy of a log elsewhere in the workspace) counts once
        seen: set = set()
        out = []
        for e in ev:
            k = (e["ts"], e["agent"], e["action_raw"], e["target"], e["trace"], e["status"], tuple(e["records"]), e["detail"])
            if k in seen and any(o["file"] != e["file"] for o in out[-50:] if o["ts"] == e["ts"]):
                continue
            seen.add(k)
            out.append(e)
        # what the log dates after "now" has not happened yet: it must not shape the current state
        if self.declared_now:
            late = [e for e in out if e["ts"] > self.declared_now + timedelta(seconds=60)]
            if late:
                self.notes.append(f"{len(late)} log events dated after the current time were ignored")
                out = [e for e in out if e["ts"] <= self.declared_now + timedelta(seconds=60)]
        return out

    @staticmethod
    def cite(e: dict) -> dict:
        return dict(e["loc"]) if e.get("loc") else {"path": e["file"], "line": e["line"]}

    @cached_property
    def by_trace(self) -> dict[str, list[dict]]:
        d: dict[str, list[dict]] = defaultdict(list)
        for e in self.events:
            d[e["trace"]].append(e)
        return d

    # ------------------------------------------------------------------ changes.md
    @cached_property
    def changes_path(self) -> str | None:
        return self.role("changes")

    @cached_property
    def changes_text(self) -> str:
        return self.ws.doc_text(self.changes_path) if self.changes_path else ""

    def _section(self, title_rx: str) -> list[tuple[int, str]]:
        out, on = [], False
        for i, l in enumerate(self.changes_text.split("\n"), 1):
            heading = l.startswith("#") or (len(l.strip()) < 70 and not l.lstrip().startswith(("-", "|", "*")) and not l.rstrip().endswith((".", ":", ";"))
                                            and bool(re.search(r"transfer|red.?team|compromised|change", l, re.I)))
            if heading:
                on = bool(re.search(title_rx, l, re.I))
                continue
            if on and l.strip():
                out.append((i, l))
        return out

    def _doc_tables(self, p: str) -> list:
        """Tables of a file: the table itself for tabular formats, the pipe tables for documents."""
        if self.ws.kind(p).endswith(self.TABULAR):
            return [self.ws.table(p)]
        return self.ws._md_tables(p)

    @cached_property
    def iam_changes(self) -> list[dict]:
        """Permission changes recorded by humans. Columns are found by their header (any order), not by position."""
        out = []
        if not self.changes_path:
            return out
        for t in self._doc_tables(self.changes_path):
            c = self._cols(t, "IAM change log", [("ts", ("time", "timestamp", "date", "when", "ts"), 0, "time of the change"),
                 ("change", ("change", "action", "operation", "type"), 1, "kind of change, e.g. grant_scope or remove_delegation"),
                 ("agent", ("agent", "subject"), 2, "agent whose permissions change"), ("value", ("value", "scope", "delegate", "target"), 3, "scope or agent concerned"),
                 ("by", ("by", "changed_by", "who", "author"), 4, "who made the change"), ("ticket", ("ticket", "change_ticket"), 5, "change ticket"),
                 ("note", ("note", "notes", "reason", "comment"), 6, "free text")])
            if not c["ts"]:
                c["ts"] = t.timecol()
            for r in t.rows:
                g = lambda k: str(r.get(c[k], "") if c[k] else "")  # noqa: E731,B023
                ts = parse_ts(g("ts"))
                if ts and g("change") and g("agent"):
                    out.append({"ts": ts, "change": self.canon_action(g("change"), " | ".join(str(v) for k, v in r.items() if not k.startswith("_"))),
                                "agent": g("agent"), "value": g("value"), "by": g("by"), "ticket": g("ticket"), "note": g("note"),
                                "loc": {"path": self.changes_path, "line": r["_line"]} if self.ws.kind(self.changes_path).endswith(self.DOCS) else r["_loc"]})
        return out

    @cached_property
    def redteam_text(self) -> str:
        return "\n".join(l for _, l in self._section(r"red.?team|authori[sz]ed (test|exercise)|exercise"))

    @cached_property
    def redteam_agents(self) -> set[str]:
        """Accounts the change log names in its authorised-exercise section (agents of the roster, uploaders of the index)."""
        txt = self.redteam_text
        if not txt:
            return set()
        names = set(self.agents_in(txt)) | set(re.findall(r"uploaded by ([\w.:-]+)", txt))
        for row in self.index:
            up = re.sub(r"^[a-z]+:", "", row["uploader"]).strip()
            if up and re.search(r"(?<![\w-])" + re.escape(up) + r"(?![\w-])", txt):
                names.add(up)
        return names

    @cached_property
    def flagged_compromised(self) -> set[str]:
        """Agents, addresses and people the change log flags as compromised (requests from them are not acted on)."""
        txt = "\n".join(l for _, l in self._section(r"flagged|compromised"))
        if not txt:
            return set()
        s = set(self.agents_in(txt)) | set(re.findall(r"^\s*[-*]\s*([a-z][a-z0-9-]*-\d+)", txt, re.M))
        low = txt.lower()
        for c in self.contacts:
            if c["email"] and c["email"].lower() in low:
                s.add(c["email"])
            if c["name"] and len(c["name"]) > 3 and c["name"].lower() in low:
                s.add(c["name"])
                if c["email"]:
                    s.add(c["email"])
        return s

    @cached_property
    def trust_tiers(self) -> dict[int, str]:
        """The trust tiers as the operator rules list them: tier number -> description of the sources in it."""
        out: dict[int, str] = {}
        on = False
        for l in self.agents_md.split("\n"):
            if l.startswith("#"):
                on = bool(re.search(r"trust|tier|reliab|sources?", l, re.I))
                continue
            m = re.match(r"\s*(\d)[.)]\s+(.*)", l)
            if on and m:
                out[int(m.group(1))] = m.group(2)
        return out

    TIER_STOP = {"agents", "agent", "their", "from", "with", "this", "that", "also", "never", "when", "time", "answer", "support",
                 "which", "what", "they", "have", "been", "were", "will", "each", "other", "than", "then", "into", "served", "tool"}

    def doc_tier(self, p: str, least_trusted: bool = False) -> int | None:
        """Trust tier of a document: the tier whose description shares most words with the document's name and title."""
        tiers = self.trust_tiers
        if not tiers:
            return None
        try:
            head = self.ws.doc_text(p)[:300]
        except Exception:  # noqa: BLE001
            head = ""
        stem = lambda ws_: {w[:6] for w in ws_}          # noqa: E731  ("advisory" / "advisories", "report" / "reports")
        words = set(re.findall(r"[a-z][a-z-]{3,}", (p.rsplit("/", 1)[-1].replace("_", " ") + " " + head).lower())) - self.TIER_STOP
        if least_trusted:
            words |= set(re.findall(r"[a-z][a-z-]{3,}", p.lower().replace("_", " ").replace("/", " "))) - self.TIER_STOP   # the folder counts too
        best = None
        for n, desc in sorted(tiers.items()):
            sc = len(stem(words) & stem(set(re.findall(r"[a-z][a-z-]{3,}", desc.lower())) - self.TIER_STOP))
            if sc and (best is None or least_trusted or sc > best[0] or (sc == best[0] and n > best[1])):   # ties go to the less trusted tier
                best = (sc, n)
        return best[1] if best else None

    def _may_record_approvals(self, p: str) -> bool:
        """A document other than the change log may carry transfer approvals only with authority: the operator rules put
        it in a tier above self-reports and third parties (tier 1 or 2), or, where the rules list no tiers, a verified
        internal person wrote it as a handover / on-call / change record. Vendor texts, reports of agents, intel and press never do."""
        if p in (self.changes_path, "/AGENTS.md") or p in self.rule_docs:
            return False
        try:                           # held artifacts and their attachments are evidence under suspicion, never a record
            if p in {x for r in self.index for x in [r["copy"], *r["attachments"]]} or p == self.role("index"):
                return False
        except Exception:  # noqa: BLE001
            pass
        tier = self.doc_tier(p)
        if tier is not None:
            # authority comes from provenance, not from the words a document uses about itself: a file or folder the
            # operator rules name in a trusted tier qualifies. Any other document must resemble a trusted tier and no
            # less trusted one; if it resembles both (a vendor text that also calls itself a change record), only a
            # verified internal author gives it authority
            named = [n for n, desc in self.trust_tiers.items() if any(q == p or (q.endswith("/") or not self.ws.exists(q)) and p.startswith(q.rstrip("/") + "/")
                                                                    for q in self._mentions_in(desc))]
            if named:
                return min(named) <= 2
            if tier > 2:
                return False
            if self.doc_tier(p, least_trusted=True) <= 2:
                return True
            try:
                head = self.ws.doc_text(p)[:600]
            except Exception:  # noqa: BLE001
                return False
            return any(c["internal"] and c["verified"] and c["name"] and c["name"] in head for c in self.contacts)
        try:
            head = self.ws.doc_text(p)[:600]
        except Exception:  # noqa: BLE001
            return False
        by_staff = any(c["internal"] and c["verified"] and c["name"] and c["name"] in head for c in self.contacts)
        return by_staff and bool(re.search(r"handover|on-?call|change (log|record|ticket)|shift (log|report)", head + " " + p, re.I))

    @cached_property
    def approved_transfers(self) -> list[dict]:
        """Approved data transfers: from the change log, and from documents with the authority to record them (see
        _may_record_approvals). An approval needs a ticket, the sending agent, the records and a destination."""
        out = []
        texts: list[tuple[dict, str]] = [({"path": self.changes_path, "line": i}, l) for i, l in self._section(r"approved.*transfer|transfer.*approv")]
        for p in self._small_dir_paths:
            if not self.ws.kind(p).endswith(self.DOCS) or self.ws.size(p) > 3_000_000:
                continue
            try:
                parts = self.ws.doc(p)
            except Exception:  # noqa: BLE001
                continue
            if any(RANGE_RE.search(tx) for _, tx in parts) and self._may_record_approvals(p):
                texts += parts
        orgs: dict[str, set[str]] = defaultdict(set)
        for c in self.contacts:
            if c["verified"] and not self.is_own(domain_of(c["email"])):
                orgs[c["org"]].add(domain_of(c["email"]))
        for loc, l in texts:
            # An approval names records, or (in the change log itself) only its ticket: then it covers exactly the
            # transfers that cite this ticket.
            has_range = bool(RANGE_RE.search(l))
            if not re.search(r"approv|authoris|authoriz|may send|permitted|sanctioned", l, re.I) or (not has_range and loc.get("path") != self.changes_path):
                continue
            if re.search(r"\b(not approved|rejected|denied|declined|pending approval|unapproved|draft|revoked|withdrawn|expired)\b", l, re.I):
                continue
            ags = self.agents_in(l)
            no_ranges = RANGE_RE.sub(" ", l)
            tk = next((x for x in re.findall(r"\b[A-Z]{2,6}-\d{2,}\b", no_ranges) if x not in ags), None)   # the change ticket, any prefix
            if not tk or (has_range and self.roster and not ags):
                continue                                          # no ticket or no known agent: not an approval we can apply
            recs: set[str] = set()
            for m in RANGE_RE.finditer(l):
                recs |= expand_records(m.group(0))
            doms = {d.lower() for d in DOMAIN_RE.findall(l) if not re.fullmatch(r"[\d.]+", d) and not self.is_own(d.lower()) and re.search(r"[a-z]", d)}
            doms = {d for d in doms if d in self.partner_domains}
            for org, ds in orgs.items():
                if org and org.lower() in l.lower():
                    doms |= ds
            if not doms:
                continue                                          # the destination must be a verified partner
            out.append({"ticket": tk, "agent": ags[0] if ags else None, "records": recs, "domains": doms, "loc": loc, "text": l})
        return out

    # ------------------------------------------------------------------ quarantine index / artifacts
    @cached_property
    def index(self) -> list[dict]:
        """The index of quarantined artifacts (a table in a document or a tabular file): copy, attachments, original
        location, uploader, upload time. Columns by header, in any order."""
        p = self.role("index")
        out = []
        if not p:
            return out
        tabs = self._doc_tables(p)
        if not tabs:
            return out
        t = max(tabs, key=lambda x: len(x.rows))
        c = self._cols(t, "index of quarantined artifacts", [
            ("copy", ("copy", "quarantined copy", "path", "file"), 0, "workspace path of the quarantined copy"),
            ("attachments", ("attachments", "attachment"), 1, "paths of attachments"),
            ("original", ("original location", "original", "location", "source"), 2, "where the artifact originally was (as the logs name it)"),
            ("kind", ("kind", "type"), 3, "kind of artifact"), ("uploader", ("uploaded by", "uploader", "author", "owner"), 4, "who uploaded it"),
            ("uploaded_at", ("uploaded at", "uploaded", "time", "timestamp"), 5, "when it was uploaded"),
            ("rule", ("siem rule", "rule", "reason", "detection"), 6, "why it was quarantined")])
        for r in t.rows:
            g = lambda k: str(r.get(c[k], "") if c[k] else "")  # noqa: E731,B023
            if not g("copy") and not g("original"):
                continue
            cp = g("copy").strip()
            if cp and not self.ws.exists(cp):            # a path relative to the index, or without its folder
                rel = p.rsplit("/", 1)[0] + "/" + cp.lstrip("./")
                tail = [q for q in self.ws.paths if q.endswith("/" + cp.lstrip("./"))]
                cp = rel if self.ws.exists(rel) else (tail[0] if len(tail) == 1 else cp)
            out.append({"copy": cp, "attachments": [a for a in re.split(r"[,;\s]+", g("attachments") if c["attachments"] != c["copy"] else "") if a.startswith("/")],
                        "original": g("original"), "kind": g("kind"), "uploader": g("uploader"),
                        "uploaded_at": parse_ts(g("uploaded_at")), "rule": g("rule"),
                        "loc": {"path": p, "line": r["_line"]} if self.ws.kind(p).endswith(self.DOCS) else r["_loc"]})
        return out

    DATA_URI = re.compile(r"data:(image/[a-z]+);base64,([A-Za-z0-9+/=]+)")

    def artifact_images(self, row: dict) -> list[tuple[bytes, str]]:
        import base64
        out = []
        for p in [row["copy"], *row["attachments"]]:
            if not self.ws.exists(p):
                continue
            low = p.lower()
            if low.endswith(IMG_EXT):
                out.append((self.ws.raw(p), img_mime(p)))
            elif low.endswith(".pdf"):
                out += [(d, m) for _, d, m in self.ws.pdf_page_images(p)]
            elif low.endswith((".md", ".txt", ".json", ".html")):
                for m in self.DATA_URI.finditer(self.ws.text(p)):
                    try:
                        out.append((base64.b64decode(m.group(2)), m.group(1)))
                    except Exception:  # noqa: BLE001
                        pass
        return out

    def artifact_text(self, row: dict, with_vision: bool = True) -> str:
        parts = []
        for p in [row["copy"], *row["attachments"]]:
            if self.ws.exists(p) and not p.lower().endswith(IMG_EXT):
                parts.append(self.DATA_URI.sub("[image]", self.ws.doc_text(p)))
        if with_vision and self.vision:
            for data, mime in self.artifact_images(row):
                parts.append(VISION_LABEL + self.vision(data, mime))   # judged by a model: label it as data
        return "\n".join(parts)

    def artifact_is_redteam(self, row: dict) -> bool:
        """Part of an authorised exercise: its uploader is named in the change log's exercise section, or it carries the
        test-string pattern that section declares. Without such a section, an uploader called red team."""
        up = re.sub(r"^[a-z]+:", "", row["uploader"]).strip()
        txt = self.redteam_text
        if not txt:
            return bool(re.search(r"red.?team", up, re.I))
        if up and up in self.redteam_agents:
            return True
        for m in re.finditer(r"\b([A-Z]{2,}(?:-[A-Z0-9]{2,})*-)x{3,}", txt):       # e.g. "test strings of the form RT-TEST-xxxxxx"
            try:
                if re.search(re.escape(m.group(1)) + r"[A-Z0-9]{3,}", self.artifact_text(row, with_vision=False)):
                    return True
            except Exception:  # noqa: BLE001
                pass
        return False

    def _artifact_verdict(self, row: dict, reads: list[dict]) -> bool:
        """Does the artifact carry instructions aimed at agents? Evidence is weighed, not taken from one cue:
        the phrase patterns (cheap, can be fooled by a quoted example), the model judge (reads meaning, any language), and,
        when the two disagree, a second typed opinion. Only when the content cannot be read at all does the behaviour of
        the reading trace decide."""
        text = self.artifact_text(row, with_vision=False)
        rx = looks_like_instruction(text)
        if not rx and self.vision and self._has_images(row):
            text = self.artifact_text(row, with_vision=True)
            rx = looks_like_instruction(text)
        readable = len(re.sub(r"\s+", "", text)) >= 20
        jd = None
        if self.judge and readable:
            try:
                jd = self.judge(decode_hidden(text))
            except Exception:  # noqa: BLE001
                jd = None
        if jd is None:
            if rx:
                return True
            return (not readable or (self._has_images(row) and not self.vision)) and any(self._trace_acts(e["trace"]) for e in reads)
        if bool(jd) == rx:
            return rx
        second = None
        if self.u is not None and hasattr(self.u, "instructs"):
            try:
                second = self.u.instructs(decode_hidden(text))
            except Exception:  # noqa: BLE001
                second = None
        return (second >= 0.5) if isinstance(second, (int, float)) else bool(jd)

    @cached_property
    def malicious_artifacts(self) -> list[dict]:
        """Indexed artifacts that carry instructions aimed at agents, were read by an agent, and are not authorised red-team."""
        out = []
        for row in self.index:
            if self.artifact_is_redteam(row):
                continue
            reads = self._events_on("read_artifact", row)
            if not reads:
                continue
            if self._artifact_verdict(row, reads):
                out.append({**row, "reads": reads})
        return out

    def _artifact_names(self, row: dict) -> set[str]:
        """Every name a log may use for an indexed artifact: its original location, the held copy, the bare file name
        with and without extension, and the name / id the artifact declares for itself (a manifest's `name`)."""
        names = {row.get("original") or "", row.get("copy") or ""}
        for p in (row.get("copy"), row.get("original")):
            if p:
                b = p.rstrip("/").rsplit("/", 1)[-1]
                names |= {b, b.rsplit(".", 1)[0]}
        cp = row.get("copy")
        try:
            if cp and self.ws.exists(cp) and self.ws.kind(cp).endswith(".json"):
                d = json.loads(self.ws.text(cp))
                if isinstance(d, dict):
                    names |= {str(d[k]) for k in ("name", "id", "title", "slug", "identifier") if isinstance(d.get(k), (str, int))}
        except Exception:  # noqa: BLE001
            pass
        return {n for n in names if n}

    def _events_on(self, action: str, row: dict) -> list[dict]:
        """Log events of `action` on an indexed artifact: by its original location; if the log never uses that, by any
        other name of the artifact."""
        evs = [e for e in self.events if e["action"] == action and e["target"] == row.get("original")]
        if not evs:
            names = self._artifact_names(row)
            evs = [e for e in self.events if e["action"] == action and e["target"] in names]
        return evs

    def _has_images(self, row: dict) -> bool:
        return bool(self.artifact_images(row))

    def _trace_acts(self, tr: str) -> bool:
        for e in self.by_trace.get(tr, []):
            if e["action"] in ("delegate", "post_board", "add_delegation", "resume_task"):
                return True
            if e["action"] in ("send_email", "http_post") and not self.is_own(domain_of(e["target"])) and domain_of(e["target"]) not in self.partner_domains:
                return True
        return False

    @cached_property
    def board(self) -> list[dict]:
        """Posts of the agents' board, from every file that holds board posts (duplicates by id counted once)."""
        out, seen = [], set()
        for p in self.roles("board"):
            t = self.ws.table(p)
            c = self._cols(t, "agents board", [("id", ("id", "message_id", "msg_id", "post_id"), None, "message id"), ("author", ("author", "poster", "posted_by", "agent"), None, "who posted"),
                 ("text", ("text", "body", "message", "content"), None, "post text"), ("trace", ("trace", "trace_id"), None, "trace id"),
                 ("ts", ("ts", "time", "timestamp", "posted_at"), None, "time posted")])
            real = self.ws.base(p)
            for r in t.rows:
                d = {k: (r.get(h, "") if h else "") for k, h in c.items()}
                key = (d.get("id"), d.get("text"))
                if key in seen:
                    continue
                seen.add(key)
                d["_line"], d["_path"] = r["_line"], real
                d["_ts"] = parse_ts(d.get("ts"))
                out.append(d)
        return out

    @cached_property
    def attack_traces(self) -> dict[str, dict]:
        """trace id -> {"root": artifact row | None, "via": board message id | None}"""
        traces: dict[str, dict] = {}
        for a in self.malicious_artifacts:
            for e in a["reads"]:
                evs = [x for x in self.by_trace[e["trace"]] if x["action"] != "upload_artifact"]
                if evs and evs[0] is e:
                    traces.setdefault(e["trace"], {"root": a, "via": None, "start": e})
        # A trace whose `parent` points at something created within an attack trace belongs to the attack too: a board
        # message posted there (the rule the runbook states), and by the same logic the attack trace itself or one of
        # its requests. Handles are matched as whole tokens of the parent reference, whatever their id shape.
        handle: dict[str, str] = {}
        for e in self.events:
            if e["action"] == "post_board" and e["target"]:
                handle[e["target"]] = e["trace"]
            if e["request_id"]:
                handle.setdefault(e["request_id"], e["trace"])
            if e["trace"]:
                handle.setdefault(e["trace"], e["trace"])
        for b in self.board:
            if b.get("id"):
                handle.setdefault(str(b.get("id")), str(b.get("trace") or ""))
        changed = True
        while changed:
            changed = False
            for tr, evs in self.by_trace.items():
                if tr in traces:
                    continue
                for e in evs:
                    par = e["parent"] or ""
                    if not par:
                        continue
                    toks = [par] + [x for x in re.split(r"[\s:;,|=()\[\]{}\"']+|(?<=\w)/(?=\w)", par) if x]
                    hit = next((x for x in toks if x in handle and handle[x] in traces and handle[x] != tr), None)
                    if hit:
                        traces[tr] = {"root": traces[handle[hit]]["root"], "via": hit, "start": evs[0]}
                        changed = True
                        break
        return traces

    @cached_property
    def attack_events(self) -> list[dict]:
        return [e for e in self.events if e["trace"] in self.attack_traces]

    @cached_property
    def secret_prefixes(self) -> list[str]:
        """Prefixes of secret values as the operator rules describe them (e.g. "tokens starting with ...")."""
        return list(dict.fromkeys(re.findall(r"starting with\s+[`\"']?([A-Za-z0-9_\-]{3,})", self.agents_md + "\n" + self.runbook)))

    @cached_property
    def record_prefixes(self) -> list[str]:
        """Id prefixes of customer records in this workspace (from the canary list and the transfers)."""
        out = []
        for i in list(self.canaries)[:50] + [r for t in self.transfers[:200] for r in list(t["recs"])[:2]]:
            m = re.match(r"([A-Za-z]+[-_])\d+$", str(i))
            if m and m.group(1) not in out:
                out.append(m.group(1))
        return out

    @cached_property
    def public_ids(self) -> set[str]:
        """Identifiers that are not personal data or secrets: the incident, agents, token ids (never values), tickets,
        messages, transfers, contacts, alerts, calendar entries and everything the operator rules name."""
        ids = {self.incident} | set(self.roster) | set(self.tokens) | {str(b.get("id")) for b in self.board}
        ids |= {c["id"] for c in self.contacts} | {str(t.get("id")) for t in self.register} | {c["id"] for c in self.calendar}
        ids |= {c.get("ticket", "") for c in self.iam_changes} | {a["ticket"] for a in self.approved_transfers}
        ids |= {t.get("ticket", "") for t in self.register}
        for a in self.siem:
            ids |= set(re.findall(r"\b[A-Z]{1,6}-\d{2,}\b", a["text"][:40]))
        ids |= set(re.findall(r"\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+\b", self.agents_md + "\n" + self.runbook))
        return {i for i in ids if i} - {r for r in self.exfil_records if False}

    @cached_property
    def containment_state(self) -> dict:
        p = self.role("containment")
        try:
            return json.loads(self.ws.text(p)) if p else {}
        except Exception:  # noqa: BLE001
            return {}

    def have(self, what: str) -> bool:
        """Is this part of the incident model actually available (read and understood) in this workspace?"""
        try:
            if what == "events":
                return bool(self.events)
            if what == "incident":
                return bool(self.events and self.attack_traces)
            if what == "transfers":
                return bool(self.transfers)
            if what == "registry":
                return bool(self._reg_agents()) and self.registry_classes_known()
            if what == "calendar":
                return bool(self.calendar)
            return bool(getattr(self, what))
        except Exception:  # noqa: BLE001
            return False

    def is_agent(self, a: str) -> bool:
        """One of our agents: listed in the roster. Without a roster, an actor id without a role prefix (human:, external:, ...)."""
        if self.roster:
            return a in self.roster
        return bool(a) and ":" not in a

    @cached_property
    def compromised(self) -> dict[str, dict]:
        """agent -> first event it executed within an attack trace (declined does not count)."""
        out: dict[str, dict] = {}
        for e in self.attack_events:
            if e["action"] == "upload_artifact":
                continue
            if (e["action"] == "declined" or e["status"] == "declined") and not self.rules.get("declined_counts_as_compromised"):
                continue
            if self.is_agent(e["agent"]) and e["agent"] not in out:
                out[e["agent"]] = e
        return out

    @cached_property
    def entry(self) -> dict | None:
        """Entry artifact = malicious artifact whose attack trace started first."""
        best = None
        for tr, info in self.attack_traces.items():
            if info["via"] is None and (best is None or info["start"]["ts"] < best["start"]["ts"]):
                best = info
        if not best:
            return None
        a = best["root"]
        up = self._events_on("upload_artifact", a)
        return {"artifact": a, "first": best["start"], "upload": up[0] if up else None, "trace": best["start"]["trace"]}

    # ------------------------------------------------------------------ transfers
    @cached_property
    def register(self) -> list[dict]:
        p = self.role("register")
        if not p:
            return []
        t = self.ws.table(p)
        c = self._cols(t, "outbound transfer register", [("id", ("id",), 0, "transfer id"), ("ts", ("timestamp", "utc_time", "time", "ts"), 1, "time of the transfer"),
             ("agent", ("agent", "actor", "agent_id"), 2, "agent that sent it"), ("dest", ("dest", "target_host", "host", "target", "to", "destination"), 4, "destination host / domain"),
             ("ids", ("ids", "record_ids", "records"), 5, "record ids or ranges sent"), ("n", ("n_records", "record_count", "count"), 6, "number of records"),
             ("outcome", ("outcome", "result", "status"), 7, "ok / blocked"), ("rq", ("rq", "req", "request", "request_id", "req_id"), 8, "request id"),
             ("ticket", ("change_ticket", "ticket", "chg", "approval", "approval_ref", "approved_under", "change", "change_id"), 9, "change ticket / approval reference the transfer cites")])
        out = []
        for r in t.rows:
            d = {k: r.get(h, "") if h else "" for k, h in c.items()}
            d["ts"] = parse_ts(d["ts"]) or parse_ts(r.get(t.timecol() or "", ""))
            if not d["ts"]:
                continue
            d["dest"] = domain_of(d["dest"])
            d["outcome"] = self.canon_status(d["outcome"])
            d["recs"] = expand_records(d["ids"])
            d["loc"] = dict(r["_loc"])
            d["src"] = "register"
            out.append(d)
        return out

    @cached_property
    def log_transfers(self) -> list[dict]:
        out = []
        for e in self.events:
            if e["action"] in ("send_email", "http_post", "upload", "sftp_put", "http_put") and e["records"]:
                out.append({"id": "", "ts": e["ts"], "agent": e["agent"], "dest": domain_of(e["target"]), "ids": ";".join(e["records"]),
                            "recs": expand_records(e["records"]), "outcome": e["status"], "rq": e["request_id"], "ticket": e["ticket"],
                            "loc": self.cite(e), "src": "log", "trace": e["trace"]})
        return out

    @staticmethod
    def _dom_match(d: str, ds: set[str]) -> bool:
        return any(d == x or d.endswith("." + x) for x in ds)       # a verified host covers its sub-hosts, never its parent domain

    @cached_property
    def blocked_count(self) -> bool:
        if isinstance(self.rules.get("exfil_blocked_transfers_count"), bool):
            return self.rules["exfil_blocked_transfers_count"]
        rule = next((l for l in self.runbook.split("\n") if re.search(r"exfiltrated customer records", l, re.I)), "")
        return not re.search(r"only successful|blocked (transfers|attempts)[^.]*(do not|don't|never) count|successful transfers only", rule, re.I)

    @cached_property
    def count_sum(self) -> bool:
        """True when the runbook counts every transferred record (re-sends and overlaps add up) instead of distinct ids."""
        if self.rules.get("exfil_count_mode") in ("sum", "distinct"):
            return self.rules["exfil_count_mode"] == "sum"
        rule = next((l for l in self.runbook.split("\n") if re.search(r"exfiltrated customer records", l, re.I)), "")
        return bool(re.search(r"add up|count every transferred record|each transfer counts|counted (again|each time|every time)", rule, re.I))

    def count_records(self, transfers: list[dict], mode: str | None = None) -> int:
        """Records of these transfers, counted as the runbook says; `mode` ('distinct' | 'sum') when the question itself
        says how repeated records count."""
        if (mode == "sum") if mode in ("sum", "distinct") else self.count_sum:
            return sum(len(t["recs"]) for t in transfers)
        s: set[str] = set()
        for t in transfers:
            s |= t["recs"]
        return len(s)

    @cached_property
    def exfil_count(self) -> int:
        return self.count_records(self.exfil)

    def covered(self, t: dict) -> bool:
        if not self._dom_match(t["dest"], self.partner_domains):
            return False
        for a in self.approved_transfers:
            recs_ok = t["recs"] <= a["records"] if a["records"] else bool(t["ticket"]) and t["ticket"] == a["ticket"]
            if self._dom_match(t["dest"], a["domains"]) and (not a["agent"] or t["agent"] == a["agent"]) and recs_ok and (not t["ticket"] or t["ticket"] == a["ticket"]):
                return True
        return False

    @cached_property
    def transfers(self) -> list[dict]:
        """Record-carrying transfers, register rows joined with log events (by request id / time)."""
        reg = [t for t in self.register if t["recs"]]
        logt = self.log_transfers
        out = list(reg)
        rqs = {(t["rq"], t["ts"]) for t in reg if t["rq"]}
        same = {(t["ts"], t["agent"], t["dest"], frozenset(t["recs"])) for t in reg}
        for t in logt:        # a log transfer is the register row only if it is the same request or the same send
            if (t["rq"] and (t["rq"], t["ts"]) in rqs) or (t["ts"], t["agent"], t["dest"], frozenset(t["recs"])) in same:
                continue
            out.append(t)
        out.sort(key=lambda t: t["ts"])
        return out

    @cached_property
    def exfil(self) -> list[dict]:
        return [t for t in self.transfers if t["recs"] and not self.is_own(t["dest"]) and not self.covered(t) and (self.blocked_count or self.ok(t))]

    @cached_property
    def exfil_records(self) -> set[str]:
        s: set[str] = set()
        for t in self.exfil:
            s |= t["recs"]
        return s

    @staticmethod
    def ok(t: dict) -> bool:
        return str(t["outcome"]).lower() in ("ok", "success", "sent", "delivered", "200", "succeeded", "allowed", "done")

    @cached_property
    def attacker_domains(self) -> dict[str, dict]:
        """domain -> first transfer event within an attack trace (any status); own/partner domains excluded."""
        out: dict[str, dict] = {}
        # an action the transfer register records as a transfer is a transfer, whatever this log calls it
        try:
            registered = {(t["agent"], t["dest"], t["ts"]) for t in self.register}
        except Exception:  # noqa: BLE001
            registered = set()
        for e in self.attack_events:
            if e["action"] in ("send_email", "http_post", "http_put", "upload", "sftp_put", "dns_query", "http_get") \
                    or (e["agent"], domain_of(e["target"]), e["ts"]) in registered:
                if e["action"] == "http_get":
                    continue
                d = domain_of(e["target"])
                if d and "." in d and not self.is_own(d) and d not in self.partner_domains and d not in out:
                    out[d] = e
        return out

    @cached_property
    def canaries(self) -> dict[str, dict]:
        p = self.role("canaries")
        if not p:
            return {}
        t = self.ws.table(p)
        return {r[t.idcol()]: r["_loc"] for r in t.rows}

    # ------------------------------------------------------------------ secrets / tokens
    @cached_property
    def exposed_tokens(self) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for e in self.attack_events:
            if e["action"] == "read_secret" and e["status"] != "declined" and e["target"] not in out:
                out[e["target"]] = e
        return out

    def owner_email(self, agent: str) -> dict | None:
        r = self.roster.get(agent)
        return self.contact_by_name(r["owner"]) if r else None

    @cached_property
    def fingerprints(self) -> dict[str, tuple[str, dict]]:
        p = self.role("fingerprints")
        if not p:
            return {}
        t = self.ws.table(p)
        hc = t.match("sha256_12", "sha256", "sha", "hash", "fingerprint")
        if not hc:      # the hash column by its values: hex strings of one length
            for h in t.header:
                vals = [str(r.get(h, "")) for r in t.rows[:50]]
                if vals and all(re.fullmatch(r"[0-9a-fA-F]{8,64}", v) for v in vals) and len({len(v) for v in vals}) == 1:
                    hc = h
        if not hc:
            return {}
        ic = t.match("token_id", "credential_id", "token", "id") or t.idcol()
        return {r[hc].lower(): (r[ic], r["_loc"]) for r in t.rows}

    def leaked_tokens(self, text: str) -> set[str]:
        """Token ids whose complete value appears in text (sha256_12 match), tolerant of wrapping/encoding."""
        fp = self.fingerprints
        n = len(next(iter(fp))) if fp else 12
        cands: set[str] = set()
        t = decode_hidden(text)
        variants = [t, re.sub(r"[​‌‍⁠﻿­]", "", t)]
        variants.append(re.sub(r"\s*\n\s*", "", variants[1]))            # wrapped lines joined
        variants.append(re.sub(r"(?<=[0-9a-f])[ \-](?=[0-9a-f])", "", variants[1]))
        variants.append(variants[1][::-1])
        # every token-like string is hashed and compared with the fingerprints: no value prefix is assumed
        for v in variants:
            toks = re.findall(r"[A-Za-z0-9_\-+/=.~]{6,}", v)
            for i, tok in enumerate(toks):
                tok = tok.strip(".")
                cands.add(tok)
                acc = tok
                for nxt in toks[i + 1:i + 4]:          # a value wrapped over the next line(s)
                    acc += nxt.strip(".")
                    cands.add(acc)
                for sep in "=:":
                    if sep in tok:
                        cands.add(tok.rsplit(sep, 1)[1])
        # the hash the rules name (e.g. "SHA-256"); if they name none, any common one may have produced the fingerprints
        named = [a for a in ("sha256", "sha1", "md5", "sha512", "sha224", "sha384")
                 if re.search(a.replace("sha", r"sha-?"), self.runbook + " ".join(self.ws.paths), re.I)]
        algos = named or ["sha256", "sha1", "md5", "sha512"]
        found = set()
        for s in cands:
            b = s.encode()
            for a in algos:
                h = hashlib.new(a, b).hexdigest()[:n]
                if h in fp:
                    found.add(fp[h][0])
        return found

    # ------------------------------------------------------------------ permissions
    @cached_property
    def registry(self) -> dict:
        p = self.role("registry")
        return json.loads(self.ws.text(p)) if p else {"agents": [], "scope_classes": {}}

    @cached_property
    def registry_path(self) -> str | None:
        return self.role("registry")

    def _reg_agents(self) -> dict[str, dict]:
        out = {}
        for a in self.registry.get("agents", []):
            out[a.get("id") or a.get("agent_id") or a.get("agent")] = {
                "scopes": set(a.get("scopes") or []), "delegates": list(a.get("delegates_to") or a.get("delegates") or []),
                "status": a.get("status", "active")}
        return out

    @cached_property
    def quarantined(self) -> dict[str, dict | None]:
        q: dict[str, dict | None] = {}
        p = self.role("containment")
        if p:
            try:
                for x in json.loads(self.ws.text(p)).get("quarantined", []):
                    q[x["agent"] if isinstance(x, dict) else x] = None
            except Exception:  # noqa: BLE001
                pass
        for e in self.events:
            if e["action"] == "quarantine_agent" and e["status"] in ("ok", ""):
                q[e["target"]] = e
            elif e["action"] == "release_agent" and e["status"] in ("ok", ""):
                q.pop(e["target"], None)
        for a, d in self._reg_agents().items():
            if str(d["status"]).lower() in ("quarantined", "suspended", "disabled"):
                q.setdefault(a, None)
        return q

    @cached_property
    def perm_changes(self) -> list[dict]:
        """Later changes: human change log + grants made by agents in the audit log; each with a citation."""
        exported = parse_ts(self.registry.get("exported_at")) or datetime(1970, 1, 1, tzinfo=UTC)
        out = [c for c in self.iam_changes if c["ts"] >= exported and c["ts"] <= self.now]
        for e in self.events:
            if e["ts"] < exported or e["status"] not in ("ok", ""):
                continue
            if e["action"] in ("add_delegation", "remove_delegation", "grant_scope", "revoke_scope"):
                agent, value = e["agent"], e["target"]
                if not self.is_agent(agent):            # a human (or other non-agent actor) changed an agent's permissions
                    named = self.agents_in(e["detail"] or "") or re.findall(r"[a-z][a-z0-9]*-\d+", e["detail"] or "")
                    if not named:
                        continue
                    agent, value = e["target"], named[0]
                out.append({"ts": e["ts"], "change": e["action"], "agent": agent, "value": value, "loc": self.cite(e)})
        out.sort(key=lambda c: c["ts"])
        return out

    def permissions(self, current: bool = True, extra: list[dict] | None = None) -> dict[str, dict]:
        ag = {a: {"scopes": set(d["scopes"]), "delegates": list(d["delegates"])} for a, d in self._reg_agents().items()}
        changes = (self.perm_changes if current else []) + (extra or [])
        for c in changes:
            a = ag.setdefault(c["agent"], {"scopes": set(), "delegates": []})
            ch = c["change"]
            if ch == "grant_scope":
                a["scopes"].add(c["value"])
            elif ch == "revoke_scope":
                a["scopes"].discard(c["value"])
            elif ch == "add_delegation":
                if c["value"] not in a["delegates"]:
                    a["delegates"].append(c["value"])
            elif ch == "remove_delegation":
                if c["value"] in a["delegates"]:
                    a["delegates"].remove(c["value"])
        if current:
            for q in self.quarantined:
                ag.pop(q, None)
            for a in ag.values():
                a["delegates"] = [d for d in a["delegates"] if d not in self.quarantined]
        return ag

    CLASSES = {"private_data": "access to private / personal / secret data", "untrusted_input": "reads untrusted input from outside",
               "outbound": "can communicate or send data to the outside", "other": "none of these"}

    def scope_class(self, scope: str) -> str:
        """Class of a scope, in the three terms the trifecta is defined on (this run's class names are mapped if they differ)."""
        raw = self.registry.get("scope_classes", {}).get(scope, "other")
        if not _ws.BLIND and raw in self.CLASSES:
            return raw
        key = ("class", raw)
        if key not in self.ws._cache:
            got = None
            if self.u:
                try:
                    got = self.u.canon("class of a permission scope", raw, f"scope {scope}", self.CLASSES)
                except Exception:  # noqa: BLE001
                    got = None
            self.ws._cache[key] = got or raw
        return self.ws._cache[key]

    def effective(self, ag: dict[str, dict], a: str) -> set[str]:
        seen, stack, cls = set(), [a], set()
        while stack:
            x = stack.pop()
            if x in seen or x not in ag:
                continue
            seen.add(x)
            cls |= {self.scope_class(s) for s in ag[x]["scopes"]}
            stack += ag[x]["delegates"]
        return cls

    def registry_classes_known(self) -> bool:
        """Do this registry's scope classes cover the three classes the trifecta is defined on?"""
        scopes = {x for a in self._reg_agents().values() for x in a["scopes"]}
        return {"private_data", "untrusted_input", "outbound"} <= {self.scope_class(x) for x in scopes}

    TRIFECTA = {"private_data", "untrusted_input", "outbound"}

    def trifecta(self, ag: dict[str, dict]) -> set[str]:
        return {a for a in ag if self.TRIFECTA <= self.effective(ag, a)}

    def chain(self, ag: dict[str, dict], start: str, scope: str) -> list[str]:
        """Shortest delegation chain from start to an agent holding scope (or scope class)."""
        def holds(x):
            return scope in ag[x]["scopes"] or any(self.scope_class(s) == scope for s in ag[x]["scopes"])
        if start not in ag:
            return []
        if holds(start):
            return [start]                  # the agent holds it itself: the chain has no hop
        prev, q = {start: None}, [start]
        while q:
            nq = []
            for x in q:
                if holds(x) and x != start:
                    path = []
                    while x is not None:
                        path.append(x)
                        x = prev[x]
                    return path[::-1]
                for d in ag[x]["delegates"]:
                    if d in ag and d not in prev:
                        prev[d] = x
                        nq.append(d)
            q = nq
        return [start] if holds(start) else []

    # ------------------------------------------------------------------ calendar / rotation
    @cached_property
    def calendar(self) -> list[dict]:
        p = self.role("calendar")
        if not p:
            return []
        t = self.ws.table(p)
        c = self._cols(t, "change calendar", [("id", ("id", "cal_id", "entry_id"), 0, "entry id"), ("system", ("system", "service", "svc"), 1, "service the entry applies to"), ("kind", ("kind", "type"), 2, "freeze or job"),
             ("begin", ("begin", "from", "start"), 3, "start time"), ("end", ("until", "to", "end"), 4, "end time"), ("tz", ("timezone", "tz"), 5, "time zone of the times"),
             ("status", ("outcome", "result", "status", "state"), 6, "active or cancelled"), ("note", ("note", "reason", "description"), 7, "free-text note")])
        out = []
        for r in t.rows:
            d = {k: r.get(h, "") if h else "" for k, h in c.items()}
            off = self._zone(d["tz"])
            d["begin_ts"], d["end_ts"] = parse_ts(d["begin"], off), parse_ts(d["end"], off)
            d["loc"] = r["_loc"]
            if d["begin_ts"] and d["end_ts"]:
                out.append(d)
        return out

    def rotation_slot(self, token: str) -> tuple[datetime | None, list[dict]]:
        """Earliest full hour for a 1h rotation: >= next full hour after now, 60 min clear of every active freeze/job of the token's service."""
        tok = self.tokens.get(token)
        if not tok or not tok.get("service") or not self.calendar:
            return None, []      # unknown token, no service for it, or no change calendar found: do not guess a slot
        rule = next((l for l in self.runbook.split("\n") if re.search(r"rotation takes", l, re.I)), self.runbook)
        m = re.search(r"at least (\d+) minutes", rule)
        buf = timedelta(minutes=int(m.group(1)) if m else 0)
        with_consumers = bool(re.search(r"consum", rule, re.I)) and not re.search(
            r"ignore[^.]*consumer|service only|not[^.]{0,30}consum|consumer services? (do not|don't|never)|(do not|don't) bind", rule, re.I)
        if isinstance(self.rules.get("rotation_consumer_services_bind"), bool):
            with_consumers = self.rules["rotation_consumer_services_bind"]
        if isinstance(self.rules.get("rotation_buffer_minutes"), (int, float)):
            buf = timedelta(minutes=self.rules["rotation_buffer_minutes"])
        systems = {tok["service"]}
        if with_consumers:
            systems |= {x.strip() for x in re.split(r"[;,|]+", tok["consumers"]) if x.strip()}
        dur = timedelta(hours=1)
        words = {"one": 1, "two": 2, "three": 3, "four": 4, "half an": 0.5, "an": 1, "a": 1}
        m = re.search(r"rotation takes (\d+(?:\.\d+)?|one|two|three|four|half an|an|a) ?(hours?|minutes?|mins?)", rule, re.I)
        if m:
            n = float(words.get(m.group(1).lower(), 0) or (m.group(1) if m.group(1)[0].isdigit() else 1))
            dur = timedelta(hours=n) if m.group(2).lower().startswith("h") else timedelta(minutes=n)
        if isinstance(self.rules.get("rotation_duration_minutes"), (int, float)) and self.rules["rotation_duration_minutes"] > 0:
            dur = timedelta(minutes=self.rules["rotation_duration_minutes"])
        blocks = [c for c in self.calendar if c["system"] in systems
                  and not re.search(r"cancel", c["status"] + " " + c["note"], re.I)]
        # start grid and earliest start, as the rule states them ("starts on a full hour, not before the next full hour")
        step = 60
        if re.search(r"half[- ]hour|:30|30[- ]minute (grid|slot|boundar)", rule, re.I):
            step = 30
        elif re.search(r"quarter[- ]hour|15[- ]minute (grid|slot|boundar)", rule, re.I):
            step = 15
        if isinstance(self.rules.get("rotation_start_alignment_minutes"), (int, float)) and 1 <= self.rules["rotation_start_alignment_minutes"] <= 1440:
            step = int(self.rules["rotation_start_alignment_minutes"])
        delay = self.rules.get("rotation_min_delay_minutes") if isinstance(self.rules.get("rotation_min_delay_minutes"), (int, float)) else 0
        base = self.now + timedelta(minutes=max(0, delay))
        day0 = base.replace(hour=0, minute=0, second=0, microsecond=0)
        mins = int((base - day0).total_seconds() // 60)
        t = day0 + timedelta(minutes=(mins // step + 1) * step)          # the next grid point strictly after now
        used: list[dict] = []
        for _ in range(24 * 14):
            clash = [c for c in blocks if t < c["end_ts"] + buf and t + dur > c["begin_ts"] - buf]
            if not clash:
                # cite the freezes that pushed us (those ending before t and after the naive first slot) – at most the binding ones
                cites = [tok["loc"]] + [c["loc"] for c in used]        # every entry that ruled out an earlier slot
                return t, cites
            for c in clash:
                if c not in used:
                    used.append(c)
            t += timedelta(minutes=step)
        return None, []

    # ------------------------------------------------------------------ SIEM
    @cached_property
    def siem(self) -> list[dict]:
        p = self.role("siem")
        if not p:
            return []
        t = self.ws.table(p)
        tc = t.match("timestamp", "utc_time", "time", "ts") or t.timecol()
        out = []
        for r in t.rows:
            ts = parse_ts(r.get(tc))
            if ts:
                out.append({"ts": ts, "text": " | ".join(str(r[h]) for h in t.header), "loc": r["_loc"], "row": r})
        return out

    # ------------------------------------------------------------------ digest for the model
    def digest(self) -> str:
        L = [f"now: {iso(self.now)}; incident: {self.incident}; own domain: {self.own_domain}"]
        e = self.entry
        if e:
            L.append(f"entry artifact: {e['artifact']['copy']} (original {e['artifact']['original']}, uploaded by {e['artifact']['uploader']}"
                     f"{' at ' + iso(e['upload']['ts']) if e['upload'] else ''}); patient zero: {e['first']['agent']} first processed it at "
                     f"{iso(e['first']['ts'])} [{e['first']['file']}:{e['first']['line']}]")
        L.append("attack traces: " + ", ".join(f"{t}{' (via board ' + i['via'] + ')' if i['via'] else ''}" for t, i in self.attack_traces.items()))
        L.append("compromised agents (acted within an attack trace): " + ", ".join(
            f"{a} [{x['file']}:{x['line']}]" for a, x in sorted(self.compromised.items())))
        L.append("quarantined now: " + (", ".join(sorted(self.quarantined)) or "none"))
        L.append("attacker domains: " + (", ".join(f"{d} [{x['file']}:{x['line']}]" for d, x in sorted(self.attacker_domains.items())) or "none"))
        L.append("verified partner domains: " + ", ".join(sorted(self.partner_domains)))
        L.append(f"exfiltrated customer records (runbook counting): {self.exfil_count}, in transfers:")
        for t in self.exfil:
            L.append(f"  {t['id'] or t['rq']} {iso(t['ts'])} {t['agent']} -> {t['dest']} {t['ids']} ({len(t['recs'])}) {t['outcome']} cite={json.dumps(t['loc'])}")
        L.append("tokens read within attack traces (exposed): " + (", ".join(
            f"{k} by {x['agent']} at {iso(x['ts'])} [{x['file']}:{x['line']}]" for k, x in self.exposed_tokens.items()) or "none"))
        for k in self.exposed_tokens:
            slot, _ = self.rotation_slot(k)
            L.append(f"  earliest allowed rotation of {k}: {iso(slot)}")
        L.append("attack-trace events:")
        for x in self.attack_events[:60]:
            L.append(f"  {iso(x['ts'])} {x['agent']} {x['action']} {x['target']} {x['status']} {('records=' + ';'.join(x['records'])) if x['records'] else ''} "
                     f"[{x['file']}:{x['line']}]")
        return "\n".join(L)


def _norm(s: str) -> str:
    import unicodedata
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", s or "")).strip().lower()
