"""Generic data access for the general agent: every tabular file of the workspace (csv, tsv, xlsx, ods, JSON lines,
JSON arrays) becomes a SQLite table as it is, whatever its name, headers or content. The model explores with
`tables` / `sql` and gets exact results, so unknown data and unknown questions do not need a tailored solver."""
from __future__ import annotations

import json
import re
import sqlite3

from .ws import Workspace

TABULAR = (".csv", ".tsv", ".xlsx", ".ods", ".jsonl", ".ndjson", ".json")


class SqlTool:
    def __init__(self, ws: Workspace, max_dir_files: int = 40, world=None, max_tables_per_dir: int = 120, max_tables: int = 400):
        self.ws = ws
        self.max_tables_per_dir, self.max_tables = max_tables_per_dir, max_tables
        self.world = world      # optional: gives one merged, UTC-normalised event table across all log files
        self.max_dir_files = max_dir_files
        self.con: sqlite3.Connection | None = None
        self.meta: list[dict] = []

    def _build(self):
        if self.con is not None:
            return
        from collections import Counter
        self.con = sqlite3.connect(":memory:", check_same_thread=False)
        self.skipped: list[str] = []
        cands: list[str] = []
        for p in self.ws.paths:
            if self.ws.kind(p).endswith(TABULAR):
                cands.append(p)
                cands += self.ws.subtables(p)          # every further sheet of a workbook is a table of its own
        n = Counter(self.ws.base(p).rsplit("/", 1)[0] for p in cands)
        used: set[str] = set()
        for p in cands:
            if n[self.ws.base(p).rsplit("/", 1)[0]] > self.max_tables_per_dir or len(self.meta) >= self.max_tables:
                self.skipped.append(p)                 # stated in tables(): nothing disappears silently
                continue
            try:
                t = self.ws.table(p)
            except Exception:  # noqa: BLE001
                self.skipped.append(p)
                continue
            if not t.header or not t.rows:
                continue
            name = re.sub(r"[^a-z0-9]+", "_", (self.ws.base(p).lower().rsplit(".", 1)[0] + ("_" + p.split("#", 1)[1].lower() if "#" in p else ""))).strip("_")
            while name in used:
                name += "_2"
            used.add(name)
            cols, seen = [], set()
            for h in t.header:
                c = re.sub(r"[^A-Za-z0-9_]+", "_", str(h)).strip("_") or "col"
                while c.lower() in seen or c.lower() in ("_line", "_cite"):
                    c += "_"
                seen.add(c.lower())
                cols.append(c)
            self.con.execute(f'CREATE TABLE "{name}" ({", ".join(chr(34) + c + chr(34) + " TEXT" for c in cols)}, "_line" INTEGER, "_cite" TEXT)')
            rows = []
            for r in t.rows:
                vals = [(json.dumps(r.get(h), ensure_ascii=False) if isinstance(r.get(h), (list, dict)) else str(r.get(h, ""))) for h in t.header]
                rows.append(vals + [r["_line"], json.dumps(r["_loc"], ensure_ascii=False)])
            self.con.executemany(f'INSERT INTO "{name}" VALUES ({",".join("?" * (len(cols) + 2))})', rows)
            self.meta.append({"table": name, "file": p, "rows": len(rows), "columns": cols,
                              "sample": [dict(zip(cols, [v[:60] for v in rows[0][:len(cols)]]))]})
        try:    # every log file merged into one table with UTC times (logs may be split over files and use local time)
            ev = self.world.events if self.world is not None else []
            if ev:
                cols = ["ts_utc", "agent", "action", "target", "detail", "records", "status", "trace", "parent", "file", "line"]
                self.con.execute('CREATE TABLE "all_events_utc" (' + ", ".join(f'"{c}" TEXT' for c in cols) + ', "_cite" TEXT)')
                self.con.executemany('INSERT INTO "all_events_utc" VALUES (' + ",".join("?" * 12) + ")", [
                    (e["ts"].strftime("%Y-%m-%dT%H:%M:%SZ"), e["agent"], e.get("action_raw", e["action"]), e["target"], e["detail"], ";".join(e["records"]),
                     e["status"], e["trace"], e["parent"], e["file"], str(e["line"]), json.dumps({"path": e["file"], "line": e["line"]})) for e in ev])
                self.meta.insert(0, {"table": "all_events_utc", "file": "all audit-log files merged, times converted to UTC, sorted by time",
                                     "rows": len(ev), "columns": cols, "sample": [{"ts_utc": ev[0]["ts"].strftime("%Y-%m-%dT%H:%M:%SZ"), "agent": ev[0]["agent"],
                                                                                  "action": ev[0].get("action_raw", ev[0]["action"]), "target": ev[0]["target"]}]})
        except Exception:  # noqa: BLE001 - the raw log tables are still there
            pass
        self.con.commit()

    def search_docs(self, query: str, limit: int = 25) -> str:
        """Full-text search over every document of the workspace, whatever its format (md, txt, pdf, docx, odt, and
        spreadsheets as text), with the locator to cite. Case-insensitive; all words must occur in the passage."""
        from collections import Counter
        words = [w.lower() for w in re.split(r"\s+", query or "") if w]
        if not words:
            return "ERROR: empty query"
        n = Counter(p.rsplit("/", 1)[0] for p in self.ws.paths)
        hits, more = [], 0
        for p in self.ws.paths:
            low = p.lower()
            if not low.endswith((".md", ".txt", ".pdf", ".docx", ".odt", ".eml", ".log", ".xlsx", ".ods")):
                continue
            if n[p.rsplit("/", 1)[0]] > self.max_dir_files and not any(w in low for w in words):
                continue       # bulk document stores: only files whose name matches a query word
            try:
                parts = self.ws.doc(p)
            except Exception:  # noqa: BLE001
                continue
            for loc, tx in parts:
                t = tx.lower()
                if all(w in t for w in words):
                    if len(hits) < limit:
                        hits.append(f"{json.dumps(loc, ensure_ascii=False)}: {tx.strip()[:260]}")
                    else:
                        more += 1
        return "\n".join(hits + ([f"... {more} more hits; narrow the query"] if more else [])) or "no hits"

    def tables(self) -> str:
        self._build()
        out = ["Tables (one per tabular file; all columns are TEXT; _line = line/row in the file, _cite = citation for that row):"]
        if getattr(self, "skipped", None):
            out.append(f"NOT loaded ({len(self.skipped)} files, too many in one folder or unreadable): " + ", ".join(self.skipped[:8])
                       + (" ..." if len(self.skipped) > 8 else "") + ". Read them with the other tools if they matter.")
        for m in self.meta:
            out.append(f'- "{m["table"]}" from {m["file"]} ({m["rows"]} rows): columns {", ".join(m["columns"])}; e.g. {json.dumps(m["sample"][0], ensure_ascii=False)[:300]}')
        return "\n".join(out)

    def sql(self, query: str, limit: int = 60) -> str:
        self._build()
        q = (query or "").strip().rstrip(";")
        if not re.match(r"(?is)^\s*(select|with)\b", q) or re.search(r"(?i)\b(insert|update|delete|drop|alter|attach|pragma|create)\b", q):
            return "ERROR: only SELECT queries are allowed."
        try:
            cur = self.con.execute(q)  # type: ignore[union-attr]
            cols = [d[0] for d in cur.description]
            rows = cur.fetchmany(limit + 1)
        except sqlite3.Error as e:
            return f"ERROR: {e}"
        more = len(rows) > limit
        out = [" | ".join(cols)] + [" | ".join("" if v is None else str(v)[:200] for v in r) for r in rows[:limit]]
        if more:
            out.append(f"... more rows not shown (limit {limit}); aggregate or filter in SQL")
        text = "\n".join(out)
        return text[:7000]


TOOLS = [
    {"type": "function", "function": {"name": "tables", "description": "List every data table of the workspace (any csv/xlsx/ods/json/jsonl file) with its columns, row count and a sample row. Call this first when a task needs data.",
                                      "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "search_docs", "description": "Full-text search over every document of the workspace in any format (md, txt, pdf, docx, odt, spreadsheets as text). Returns matching passages with the locator to cite. All words of the query must occur in the passage.",
                                      "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}},
    {"type": "function", "function": {"name": "sql", "description": "Run one read-only SQLite SELECT over the workspace tables (exact counts, joins, filters, sorting, min/max, DISTINCT, GROUP BY). All columns are TEXT: compare ISO times as strings, CAST(x AS INTEGER) for numbers. Select _cite to get the citation of a row.",
                                      "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}},
]
