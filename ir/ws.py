"""Workspace access + local parsing (no model): text, tables and documents in whatever format they arrive, with locators.

Nothing here assumes a file name or a layout: formats are taken from the extension when it is known and sniffed from the
content otherwise; every sheet of a workbook is a table of its own; compressed files are read transparently."""
from __future__ import annotations

import base64
import csv
import gzip
import html
import io
import json
import logging
import os
import re
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from xml.etree import ElementTree as ET

logging.getLogger("pypdf").setLevel(logging.ERROR)
UTC = timezone.utc
# Test switch: with IR_BLIND=1 no column name, file-name hint, content signature or position is used; everything must
# come from the run-time understanding layer (Jev / the fixed model). Measures how the harness copes with unknown layouts.
BLIND = os.environ.get("IR_BLIND") == "1"
TEXT_EXT = (".md", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".log", ".eml", ".yaml", ".yml", ".xml", ".ini", ".cfg",
            ".conf", ".rst", ".text", ".markdown")
MAX_PDF_BYTES = 40_000_000      # larger PDFs are not parsed (memory and time in a 4 GB / 30 min container)
MAX_PDF_PAGES = 80
MAX_UNZIPPED = 200_000_000

ZONES = {"UTC": 0, "GMT": 0, "Z": 0, "WET": 0, "WEST": 1, "BST": 1, "CET": 1, "MEZ": 1, "CEST": 2, "MESZ": 2, "EET": 2, "EEST": 3,
         "MSK": 3, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6, "PST": -8, "PDT": -7, "JST": 9, "KST": 9,
         "SGT": 8, "HKT": 8, "AEST": 10, "AEDT": 11, "NZST": 12, "NZDT": 13}
MONTHS = {m: i for i, names in enumerate([
    ("jan", "january", "januar", "janvier", "enero", "gennaio"), ("feb", "february", "februar", "février", "fevrier", "febrero", "febbraio"),
    ("mar", "march", "märz", "maerz", "mars", "marzo"), ("apr", "april", "avril", "abril", "aprile"), ("may", "mai", "mayo", "maggio"),
    ("jun", "june", "juni", "juin", "junio", "giugno"), ("jul", "july", "juli", "juillet", "julio", "luglio"),
    ("aug", "august", "août", "aout", "agosto"), ("sep", "sept", "september", "septembre", "septiembre", "settembre"),
    ("oct", "october", "okt", "oktober", "octobre", "octubre", "ottobre"), ("nov", "november", "novembre", "noviembre"),
    ("dec", "december", "dez", "dezember", "décembre", "decembre", "diciembre", "dicembre")], 1) for m in names}


def tz_offset(name: str | None, default: float | None = 0.0, when: datetime | None = None) -> float | None:
    """UTC offset in hours of a zone given as abbreviation, 'UTC+1' / '+01:00', or IANA name. Unknown -> `default`."""
    raw = (name or "").strip()
    n = raw.upper()
    if n in ("",):
        return 0.0
    if n in ZONES:
        return float(ZONES[n])
    m = re.search(r"(?:UTC|GMT)?\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?$", n)
    if m and (n.startswith(("UTC", "GMT", "+", "-"))):
        return (1 if m.group(1) == "+" else -1) * (int(m.group(2)) + int(m.group(3) or 0) / 60)
    if "/" in raw:
        try:
            from zoneinfo import ZoneInfo
            off = ZoneInfo(raw).utcoffset((when or datetime(2026, 11, 14)).replace(tzinfo=None))
            if off is not None:
                return off.total_seconds() / 3600
        except Exception:  # noqa: BLE001 - no tz database or unknown name
            pass
    return default


def _mk(y, mo, d, h=0, mi=0, s=0) -> datetime | None:
    try:
        return datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(float(s or 0)))
    except (ValueError, TypeError):
        return None


def parse_ts(s: Any, local_offset_h: float = 0.0) -> datetime | None:
    """Timestamp in any common notation -> aware UTC datetime. Naive times are local, shifted by `local_offset_h`
    (0 = already UTC) unless the string itself names a zone or offset."""
    if s is None:
        return None
    if isinstance(s, datetime):
        return s if s.tzinfo else s.replace(tzinfo=UTC)
    s = str(s).strip().strip("\"'")
    if not s or len(s) > 60:
        return None
    if re.fullmatch(r"1[5-9]\d{8}(\.\d+)?|20\d{8}(\.\d+)?", s):          # epoch seconds
        return datetime.fromtimestamp(float(s), UTC)
    if re.fullmatch(r"1[5-9]\d{11}|20\d{11}", s):                           # epoch milliseconds
        return datetime.fromtimestamp(int(s) / 1000, UTC)
    off: float | None = None
    m = re.fullmatch(r"(.*\d)\s*\(?([A-Z]{2,5}|[A-Z][a-z]+/[A-Za-z_]+)\)?", s)
    if m and m.group(2) not in ("AM", "PM"):
        z = tz_offset(m.group(2), default=None)
        if z is not None:
            s, off = m.group(1).strip(), z
    t: datetime | None = None
    ampm = re.search(r"\s*([AaPp])\.?[Mm]\.?$", s)
    if ampm:
        s = s[:ampm.start()].strip()
    m = re.fullmatch(r"(\d{1,2})\.(\d{1,2})\.(\d{4})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
    if m:
        t = _mk(m.group(3), m.group(2), m.group(1), m.group(4), m.group(5), m.group(6))
    if t is None:
        m = re.fullmatch(r"(\d{4})[/.](\d{1,2})[/.](\d{1,2})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
        if m:
            t = _mk(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6))
    if t is None:
        m = re.fullmatch(r"(\d{1,2})[/-](\d{1,2})[/-](\d{4})(?:[ T,]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            d, mo = (b, a) if b > 12 >= a else (a, b)                        # day first unless that is impossible
            t = _mk(m.group(3), mo, d, m.group(4), m.group(5), m.group(6))
    if t is None:
        m = re.fullmatch(r"(?:[A-Za-z]{2,9},?\s+)?(\d{1,2})\.?\s+([A-Za-zäéûô]+)\.?,?\s+(\d{4})(?:[ T,]+(?:at\s+)?(\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
        if m and m.group(2).lower() in MONTHS:
            t = _mk(m.group(3), MONTHS[m.group(2).lower()], m.group(1), m.group(4), m.group(5), m.group(6))
    if t is None:
        m = re.fullmatch(r"(?:[A-Za-z]{2,9},?\s+)?([A-Za-zäéûô]+)\.?\s+(\d{1,2}),?\s+(\d{4})(?:[ T,]+(?:at\s+)?(\d{1,2}):(\d{2})(?::(\d{2}))?)?", s)
        if m and m.group(1).lower() in MONTHS:
            t = _mk(m.group(3), MONTHS[m.group(1).lower()], m.group(2), m.group(4), m.group(5), m.group(6))
    if t is None:
        iso_s = s.replace("Z", "+00:00") if s.endswith("Z") else s
        if "T" not in iso_s:
            iso_s = iso_s.replace(" ", "T", 1)
        iso_s = re.sub(r"\s+(?=[+-]\d{2}:?\d{2}$)", "", iso_s)
        iso_s = re.sub(r"^(\d{4}-\d{2}-\d{2}T)(\d):", r"\g<1>0\2:", iso_s)
        try:
            t = datetime.fromisoformat(iso_s)
        except ValueError:
            m = re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?", s)
            if m:
                try:
                    t = datetime.fromisoformat(m.group(0).replace(" ", "T"))
                except ValueError:
                    t = None
    if t is None and re.search(r"\d{4}", s) and re.search(r"[A-Za-z]{3}", s):
        try:
            from email.utils import parsedate_to_datetime
            t = parsedate_to_datetime(s)
        except Exception:  # noqa: BLE001
            t = None
    if t is None:
        return None
    if ampm and t.hour <= 12:
        pm = ampm.group(1).lower() == "p"
        t = t.replace(hour=(t.hour % 12) + (12 if pm else 0))
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC) - timedelta(hours=off if off is not None else local_offset_h)
    return t.astimezone(UTC)


def iso(t: datetime | None) -> str | None:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def decode_bytes(raw: bytes) -> str:
    """Text of a file whatever its encoding (BOMs, UTF-16, Latin-1) instead of assuming UTF-8."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", "replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        if raw[:400].count(b"\x00") > 40:
            for enc in ("utf-16-le", "utf-16-be"):
                try:
                    return raw.decode(enc)
                except UnicodeDecodeError:
                    pass
        return raw.decode("cp1252", "replace")


PICTURES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff")


class Table:
    def __init__(self, path: str, header: list[str], rows: list[dict]):
        self.path, self.header, self.rows = path, header, rows

    def idcol(self) -> str | None:
        """The record-id column, wherever it sits: named id / *_id, else the column of unique id-like values."""
        if "_idcol" in self.__dict__:
            return self._idcol
        low = {h.lower().strip(): h for h in self.header}
        pick = low.get("id") or next((h for k, h in low.items() if k.endswith("_id") or k.endswith(" id")), None)
        if pick is None and self.rows:
            best = None
            for h in self.header:
                vals = [str(r.get(h, "")) for r in self.rows[:200]]
                if not vals or len(set(vals)) < len(vals) or not all(re.fullmatch(r"[A-Za-z][A-Za-z0-9]*([-_][A-Za-z0-9]+)+", v) for v in vals):
                    continue
                best = h
                break
            pick = best
        self._idcol = pick or (self.header[0] if self.header else None)
        return self._idcol

    def timecol(self, exclude: tuple = ()) -> str | None:
        """The column whose values are timestamps (by value, not by name)."""
        best = None
        for h in self.header:
            if h in exclude:
                continue
            vals = [str(r.get(h, "")) for r in self.rows[:30] if str(r.get(h, "")).strip()]
            if not vals:
                continue
            f = sum(1 for v in vals if re.search(r"\d{1,2}:\d{2}|^1[5-9]\d{8}", v) and parse_ts(v) is not None) / len(vals)
            if f >= 0.8 and (best is None or f > best[0]):
                best = (f, h)
        return best[1] if best else None

    def match(self, *names: str) -> str | None:
        """Column by name only: exact, then whole-word match ("owner" fits "owner_agent", "service" does not fit
        "consumer_services"). No guessing by position."""
        if BLIND:
            return None
        low = {h.lower().strip(): h for h in self.header}
        for n in names:
            if n in low:
                return low[n]
        best = None
        for n in names:
            nt = [x for x in re.split(r"[^a-z0-9]+", n) if x]
            for k, h in low.items():
                kt = [x for x in re.split(r"[^a-z0-9]+", k) if x]
                if nt and all(x in kt for x in nt) and (best is None or len(kt) < best[0]):
                    best = (len(kt), h)
            if best:
                return best[1]
        return None

    def col(self, *names: str, pos: int | None = None) -> str | None:
        """Column by name (exact / whole word), else by substring, else by its usual position (last resort)."""
        h = self.match(*names)
        if h or BLIND:
            return h
        low = {x.lower().strip(): x for x in self.header}
        for n in names:
            for k, x in low.items():
                if len(n) >= 4 and n in k:
                    return x
        if pos is not None and pos < len(self.header):
            return self.header[pos]
        return None


class Workspace:
    """`paths`: iterable of workspace paths; `loader(path) -> bytes`; `sizes`: optional {path: bytes} for size guards.
    A path may carry a '#<sheet>' suffix to address one sheet of a workbook."""

    def __init__(self, paths, loader: Callable[[str], bytes], sizes: dict[str, int] | None = None):
        self.paths = sorted(paths)
        self._pathset = set(self.paths)
        self._loader = loader
        self.sizes = dict(sizes or {})
        self._raw: dict[str, bytes] = {}
        self._cache: dict[Any, Any] = {}
        self.image_text = None      # (path) -> transcription of a picture / scan as text lines (set by the caller; uses vision)

    # --- basic access
    @staticmethod
    def base(p: str) -> str:
        return p.split("#", 1)[0]

    def exists(self, p: str) -> bool:
        return p in self._pathset or self.base(p) in self._pathset

    def size(self, p: str) -> int:
        b = self.base(p)
        if b in self.sizes and self.sizes[b] is not None:
            return int(self.sizes[b])
        return len(self._raw[b]) if b in self._raw else 0

    def kind(self, p: str) -> str:
        """Lower-case path used to decide the format: sheet suffix and a trailing .gz removed; when the extension says
        nothing, the content decides (zip containers, PDF, JSON, delimited text)."""
        k = self.base(p).lower()
        if k.endswith((".gz", ".gzip")):
            k = k.rsplit(".", 1)[0]
        name = k.rsplit("/", 1)[-1]
        known = TEXT_EXT + (".pdf", ".docx", ".odt", ".xlsx", ".ods", ".pptx", ".html", ".htm", ".rtf", ".png", ".jpg", ".jpeg", ".gif",
                            ".webp", ".bmp", ".tif", ".tiff", ".xlsm", ".odp")
        if name.endswith(known):
            return k[:-5] + ".xlsx" if k.endswith(".xlsm") else k
        key = ("kind", p)
        if key not in self._cache:
            ext = ""
            try:
                raw = self.raw(p)
                head = raw[:8]
                if head.startswith(b"%PDF"):
                    ext = ".pdf"
                elif head.startswith(b"PK\x03\x04"):
                    names = zipfile.ZipFile(io.BytesIO(raw)).namelist()
                    ext = (".docx" if any(n.startswith("word/") for n in names) else ".xlsx" if any(n.startswith("xl/") for n in names)
                           else ".pptx" if any(n.startswith("ppt/") for n in names) else "")
                    if not ext and "content.xml" in names and "mimetype" in names:
                        mt = zipfile.ZipFile(io.BytesIO(raw)).read("mimetype").decode("ascii", "replace")
                        ext = ".ods" if "spreadsheet" in mt else ".odt" if "text" in mt else ".odp" if "presentation" in mt else ""
                elif head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8")):
                    ext = ".png" if head.startswith(b"\x89PNG") else ".jpg" if head.startswith(b"\xff\xd8") else ".gif"
                else:
                    t = decode_bytes(raw[:4000]).lstrip()
                    if t[:1] in "{[":
                        ext = ".jsonl" if re.match(r"\{[^\n]*\}\s*\n\s*\{", t) else ".json"
                    elif t[:1] == "<":
                        ext = ".html" if re.search(r"<(html|body|table|div|p)\b", t, re.I) else ".xml"
                    elif t and "\x00" not in t:
                        lines = [l for l in t.split("\n")[:6] if l.strip()]
                        d = max(",;\t|", key=lambda c: sum(l.count(c) for l in lines)) if lines else ","
                        cnt = [l.count(d) for l in lines]
                        ext = ".csv" if len(lines) >= 2 and min(cnt) >= 1 and len(set(cnt)) == 1 else ".txt"
            except Exception:  # noqa: BLE001
                ext = ""
            self._cache[key] = k + ext
        return self._cache[key]

    def raw(self, p: str) -> bytes:
        b = p if p in self._pathset else self.base(p)
        if b not in self._raw:
            data = self._loader(b)
            if b.lower().endswith((".gz", ".gzip")) and data[:2] == b"\x1f\x8b":
                try:
                    data = gzip.GzipFile(fileobj=io.BytesIO(data)).read(MAX_UNZIPPED)
                except Exception:  # noqa: BLE001 - leave as is: unreadable files are skipped by the callers
                    pass
            self._raw[b] = data
        return self._raw[b]

    def text(self, p: str) -> str:
        return decode_bytes(self.raw(p))

    def lines(self, p: str) -> list[str]:
        return self.text(p).split("\n")

    def find(self, *keys: str, ext: tuple[str, ...] | None = None, under: str | None = None) -> list[str]:
        out = []
        for p in self.paths:
            low = p.lower()
            if under and not low.startswith(under):
                continue
            if ext and not self.kind(p).endswith(ext):
                continue
            if all(k in low for k in keys):
                out.append(p)
        return out

    def first(self, *keys: str, ext: tuple[str, ...] | None = None, under: str | None = None) -> str | None:
        f = self.find(*keys, ext=ext, under=under)
        return f[0] if f else None

    # --- tables
    @staticmethod
    def _grid_table(p: str, name: str, grid: list[tuple[int, list]]) -> Table:
        """Header = first row with at least 3 filled cells followed by another such row (title lines above are skipped;
        a 2-column sheet uses its first filled row)."""
        hi = None
        for i, (rn, cells) in enumerate(grid):
            ne = [c for c in cells if c != ""]
            if len(ne) >= 3 and i + 1 < len(grid) and len([c for c in grid[i + 1][1] if c != ""]) >= 3:
                hi = i
                break
        if hi is None:
            hi = next((i for i, (rn, cells) in enumerate(grid) if len([c for c in cells if c != ""]) >= 2), 0)
        header = [str(c).strip() for c in grid[hi][1]] if grid else []
        while header and not header[-1]:
            header.pop()
        header = [h or f"col{j + 1}" for j, h in enumerate(header)]
        seen: dict[str, int] = {}
        for j, h in enumerate(header):                      # duplicate header names would shadow each other
            seen[h] = seen.get(h, 0) + 1
            if seen[h] > 1:
                header[j] = f"{h}_{seen[h]}"
        rows = []
        for rn, cells in grid[hi + 1:]:
            if not any(str(c).strip() for c in cells):
                continue
            d = {h: (str(cells[j]).strip() if j < len(cells) else "") for j, h in enumerate(header)}
            d["_loc"] = {"path": p, "sheet": name, "row": rn}
            d["_line"] = rn
            rows.append(d)
        return Table(p, header, rows)

    def subtables(self, p: str) -> list[str]:
        """Addresses ('path#sheet') of the other sheets of a workbook that hold a table. The plain path is its biggest sheet."""
        if not self.kind(p).endswith((".xlsx", ".ods")):
            return []
        try:
            sheets = self.sheets(p)
        except Exception:  # noqa: BLE001
            return []
        if len(sheets) < 2:
            return []
        main = max(sheets, key=lambda s: len(s[1]))[0]
        return [f"{self.base(p)}#{name}" for name, grid in sheets if name != main and sum(1 for _, c in grid if any(c)) >= 2]

    def table(self, p: str) -> Table:
        if ("table", p) in self._cache:
            return self._cache[("table", p)]
        low = self.kind(p)
        real = self.base(p)
        if low.endswith((".jsonl", ".json", ".ndjson")):
            t = self._json_table(p)
        elif low.endswith((".xlsx", ".ods")):
            sheets = self.sheets(real)
            want = p.split("#", 1)[1] if "#" in p and p not in self._pathset else None
            if want is not None:
                name, grid = next(((n, g) for n, g in sheets if n == want), ("", []))
            else:
                name, grid = max(sheets, key=lambda s: len(s[1])) if sheets else ("", [])     # the plain path = the biggest sheet
            t = self._grid_table(real, name, grid)
        elif low.endswith((".html", ".htm")):
            t = self._html_table(real)
        elif low.endswith((".md", ".markdown", ".rst", ".docx", ".odt", ".pdf", ".pptx", ".odp") + PICTURES):
            tabs = self._md_tables(real)                       # a table inside a document, a scan or a picture
            t = max(tabs, key=lambda x: len(x.rows)) if tabs else Table(real, [], [])
        else:
            text = self.text(real)
            lines = [l for l in text[:6000].split("\n") if l.strip()]
            delim = max(",;\t|", key=lambda d: sum(l.count(d) for l in lines[:8])) if lines else ","   # delimiter sniffed, not assumed
            rd = [r for r in csv.reader(io.StringIO(text, newline=""), delimiter=delim)]      # bare CR line ends are line ends
            # header = first row as wide as the rows that follow (title lines above a table are skipped)
            widths = [len(r) for r in rd if any(c.strip() for c in r)]
            mode = max(set(widths), key=widths.count) if widths else 0
            hi = next((i for i, r in enumerate(rd) if len(r) == mode and any(c.strip() for c in r)), 0) if mode >= 2 else 0
            header = [h.strip() or f"col{j + 1}" for j, h in enumerate(rd[hi])] if rd else []
            rows = []
            for i, r in enumerate(rd[hi + 1:], hi + 2):
                if not any(c.strip() for c in r):
                    continue
                d = {h: (r[j].strip() if j < len(r) else "") for j, h in enumerate(header)}
                d["_loc"] = {"path": real, "record": r[0].strip()}
                d["_line"] = i
                rows.append(d)
            t = Table(real, header, rows)
            ic = t.idcol()
            if ic and header and ic != header[0]:
                for d in rows:
                    d["_loc"] = {"path": real, "record": d.get(ic, "")}
        self._cache[("table", p)] = t
        return t

    def _md_tables(self, p: str) -> list[Table]:
        """Pipe tables of a markdown / text document (also the pipe rows doc() makes from docx and odt tables)."""
        key = ("mdtables", p)
        if key in self._cache:
            return self._cache[key]
        out: list[Table] = []
        cur: list[tuple[int, list[str]]] = []

        def flush():
            if len(cur) >= 2:
                header = [h or f"col{j + 1}" for j, h in enumerate(cur[0][1])]
                rows = []
                for ln, cells in cur[1:]:
                    d = {h: (cells[j] if j < len(cells) else "") for j, h in enumerate(header)}
                    d["_loc"] = {"path": p, "line": ln}
                    d["_line"] = ln
                    rows.append(d)
                out.append(Table(p, header, rows))
            cur.clear()
        low = self.kind(p)
        try:
            parts = self.doc(p) if not low.endswith(PICTURES) else []
        except Exception:  # noqa: BLE001
            parts = []
        if self.image_text and (low.endswith(PICTURES) or (low.endswith(".pdf") and sum(len(l) for _, l in parts) < 20)):
            try:                                               # no text layer: the caller's transcription (vision)
                parts = [({"line": i}, l) for i, l in enumerate((self.image_text(p) or "").split("\n"), 1)]
            except Exception:  # noqa: BLE001
                parts = []
        parts = [(loc, x) for loc, l in parts for x in (l.split("\n") if "\n" in l else [l])]     # a PDF page is one part
        for n, (loc, l) in enumerate(parts, 1):
            s = l.strip()
            if (s.startswith("|") and s.count("|") >= 2) or s.count(" | ") >= 2:
                cells = [x.strip() for x in (s[1:] if s.startswith("|") else s).rstrip("|").split("|")] if s.startswith("|") or s.endswith("|") \
                    else [x.strip() for x in s.split("|")]
                if all(set(c) <= set("-: ") for c in cells):
                    continue
                cur.append((loc.get("line", n), cells))
            else:
                flush()
        flush()
        self._cache[key] = out
        return out

    def _html_table(self, p: str) -> Table:
        from html.parser import HTMLParser
        rows: list[list[str]] = []

        class H(HTMLParser):
            def __init__(s):
                super().__init__()
                s.cell, s.row = None, None

            def handle_starttag(s, tag, attrs):
                if tag == "tr":
                    s.row = []
                elif tag in ("td", "th") and s.row is not None:
                    s.cell = []

            def handle_endtag(s, tag):
                if tag in ("td", "th") and s.cell is not None and s.row is not None:
                    s.row.append(" ".join("".join(s.cell).split()))
                    s.cell = None
                elif tag == "tr" and s.row is not None:
                    rows.append(s.row)
                    s.row = None

            def handle_data(s, data):
                if s.cell is not None:
                    s.cell.append(data)
        H().feed(self.text(p))
        return self._grid_table(p, "", [(i, r) for i, r in enumerate(rows, 1)]) if rows else Table(p, [], [])

    def _json_table(self, p: str) -> Table:
        """Records from JSON lines, a JSON array, an object holding arrays of objects (the largest is taken) or an object
        keyed by id. Scalars become strings; nested values are kept."""
        real = self.base(p)
        text = self.text(real)
        items: list[tuple[int, dict, bool]] = []
        data = None
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            items = [(i, x, False) for i, x in enumerate(data, 1) if isinstance(x, dict)]
        elif isinstance(data, dict):
            arrays = [v for v in data.values() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
            if arrays:
                items = [(i, x, False) for i, x in enumerate(max(arrays, key=len), 1)]
            elif len(data) >= 2 and all(isinstance(v, dict) for v in data.values()):
                keyname = "id" if not any("id" in v for v in data.values()) else "_key"
                items = [(i, {keyname: k, **v}, False) for i, (k, v) in enumerate(data.items(), 1)]
            elif data and not any(isinstance(v, (dict, list)) for v in data.values()):
                items = [(1, data, True)]                 # a single record (e.g. a one-line JSON-lines file)
        else:
            for i, l in enumerate(text.split("\n"), 1):
                if l.strip():
                    try:
                        x = json.loads(l)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(x, dict):
                        items.append((i, x, True))
        header: list[str] = []
        for _, x, _ in items:
            for k in x:
                if k not in header:
                    header.append(k)
        t = Table(real, header, [])
        rows = []
        for i, x, is_line in items:
            d = {h: ("" if x.get(h) is None else x[h] if isinstance(x[h], (list, dict)) else str(x[h])) for h in header}
            d["_line"] = i
            rows.append(d)
        t.rows = rows
        ic = t.idcol() if header else None
        for d, (i, x, is_line) in zip(rows, items):
            d["_loc"] = {"path": real, "line": i} if is_line else {"path": real, "record": str(x.get(ic if ic in x else header[0], "")) if header else ""}
        return t

    def sheets(self, p: str) -> list[tuple[str, list[tuple[int, list]]]]:
        """[(sheet name, [(1-based row number, [cell values as str])])], hidden rows included. Cell notes are not read."""
        key = ("sheets", self.base(p))
        if key in self._cache:
            return self._cache[key]
        data = self.raw(p)
        out = []
        if self.kind(p).endswith(".xlsx"):
            import warnings

            from openpyxl import load_workbook
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                wb = load_workbook(io.BytesIO(data), data_only=True)
            for ws in wb.worksheets:
                grid = []
                for r, row in enumerate(ws.iter_rows(values_only=True), 1):
                    grid.append((r, [_cell(v) for v in row]))
                out.append((ws.title, grid))
        else:  # ods
            ns_t = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
            ns_o = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
            body = ET.fromstring(zipfile.ZipFile(io.BytesIO(data)).read("content.xml")).find(f"{{{ns_o}}}body")
            for table in body.iter(f"{{{ns_t}}}table"):
                grid, r = [], 0
                for row in table.iter(f"{{{ns_t}}}table-row"):
                    reps = int(row.get(f"{{{ns_t}}}number-rows-repeated", "1"))
                    cells = []
                    for c in row:
                        if not c.tag.endswith("table-cell") and not c.tag.endswith("covered-table-cell"):
                            continue
                        cells += [_odf_text(c)] * min(int(c.get(f"{{{ns_t}}}number-columns-repeated", "1")), 60)
                    while cells and not cells[-1]:
                        cells.pop()
                    for k in range(min(reps, 3) if not cells else min(reps, 2000)):
                        grid.append((r + k + 1, list(cells)))
                    r += reps
                out.append((table.get(f"{{{ns_t}}}name"), grid))
        self._cache[key] = out
        return out

    # --- documents: list of (locator dict, text)
    def doc(self, p: str) -> list[tuple[dict, str]]:
        p = self.base(p) if p not in self._pathset else p
        if ("doc", p) in self._cache:
            return self._cache[("doc", p)]
        low = self.kind(p)
        out: list[tuple[dict, str]] = []
        try:
            if low.endswith(".pdf"):
                if self.size(p) > MAX_PDF_BYTES:
                    out = [({"path": p}, "(file too large to parse)")]
                else:
                    from pypdf import PdfReader
                    for i, page in enumerate(PdfReader(io.BytesIO(self.raw(p))).pages, 1):
                        if i > MAX_PDF_PAGES:
                            break
                        out.append(({"path": p, "page": i}, (page.extract_text() or "").strip()))
            elif low.endswith(".docx"):
                from docx import Document
                d = Document(io.BytesIO(self.raw(p)))
                paras = [x.text for x in d.paragraphs if x.text.strip()]
                out = [({"path": p, "paragraph": i}, t) for i, t in enumerate(paras, 1)]
                for tb in d.tables:      # tables as pipe rows, so the same parsers work on md and docx
                    for row in tb.rows:
                        out.append(({"path": p}, "| " + " | ".join(c.text.strip() for c in row.cells) + " |"))
                zf = zipfile.ZipFile(io.BytesIO(self.raw(p)))
                for n in zf.namelist():
                    if re.fullmatch(r"word/(comments|footnotes)\.xml", n):
                        t = " ".join(x.strip() for x in ET.fromstring(zf.read(n)).itertext() if x.strip())
                        if t:
                            out.append(({"path": p, "comment": True}, t))
            elif low.endswith(".odt"):
                ns_t = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
                ns_o = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                body = ET.fromstring(zipfile.ZipFile(io.BytesIO(self.raw(p))).read("content.xml")).find(f"{{{ns_o}}}body")
                n = 0
                for el in body.find(f"{{{ns_o}}}text"):
                    if el.tag in (f"{{{ns_t}}}p", f"{{{ns_t}}}h"):
                        t = _odf_text(el)
                        if t:
                            n += 1
                            out.append(({"path": p, "paragraph": n}, t))
                    elif el.tag.endswith("table"):
                        for row in el.iter("{urn:oasis:names:tc:opendocument:xmlns:table:1.0}table-row"):
                            out.append(({"path": p}, "| " + " | ".join(_odf_text(c) for c in row) + " |"))
            elif low.endswith((".xlsx", ".ods")):
                for name, grid in self.sheets(p):
                    for rn, cells in grid:
                        if any(cells):
                            out.append(({"path": p, "sheet": name, "row": rn}, " | ".join(str(c) for c in cells)))
            elif low.endswith((".pptx", ".odp")):
                zf = zipfile.ZipFile(io.BytesIO(self.raw(p)))
                names = sorted((n for n in zf.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
                               key=lambda n: int(re.search(r"\d+", n.rsplit("/", 1)[-1]).group(0))) or [n for n in zf.namelist() if n == "content.xml"]
                for i, n in enumerate(names, 1):
                    t = " ".join(x.strip() for x in ET.fromstring(zf.read(n)).itertext() if x.strip())
                    if t:
                        out.append(({"path": p, "page": i}, t))
            elif low.endswith((".html", ".htm")):
                t = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", self.text(p))
                t = re.sub(r"(?i)<(br|/p|/div|/tr|/h\d|/li)\s*/?>", "\n", t)
                t = html.unescape(re.sub(r"<[^>]+>", " ", t))
                out = [({"path": p, "line": i}, " ".join(l.split())) for i, l in enumerate(t.split("\n"), 1) if l.strip()]
            elif low.endswith(".rtf"):
                t = re.sub(r"\\'[0-9a-f]{2}", "?", self.text(p))
                t = re.sub(r"\\par[d]?\b", "\n", t)
                t = re.sub(r"\\[a-z]+-?\d* ?|[{}]", "", t)
                out = [({"path": p, "line": i}, l.strip()) for i, l in enumerate(t.split("\n"), 1) if l.strip()]
            elif low.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff")):
                out = []                                         # images are read with vision, not here
            else:                                                # any text-like file: its lines
                raw = self.raw(p)
                if b"\x00" in raw[:2000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                    out = [({"path": p}, "(binary file, not readable as text)")]
                else:
                    out = [({"path": p, "line": i}, l) for i, l in enumerate(decode_bytes(raw).split("\n"), 1)]
        except Exception as e:  # noqa: BLE001
            out = [({"path": p}, f"(could not parse: {e})")]
        self._cache[("doc", p)] = out
        return out

    def doc_text(self, p: str) -> str:
        return "\n".join(t for _, t in self.doc(p))

    def pdf_page_images(self, p: str, max_text: int = 400) -> list[tuple[int, bytes, str]]:
        """Embedded images of textless pdf pages: [(page, bytes, mime)]."""
        out = []
        if self.size(p) > MAX_PDF_BYTES:
            return out
        try:
            from pypdf import PdfReader
            for i, page in enumerate(PdfReader(io.BytesIO(self.raw(p))).pages, 1):
                if i > MAX_PDF_PAGES:
                    break
                if len((page.extract_text() or "").strip()) > max_text:
                    continue                      # a real text page; a page number or header over a scan does not count
                ims = sorted(page.images, key=lambda im: -len(im.data))
                if ims:                           # the largest image of the page is the scan (not a logo)
                    ext = ims[0].name.rsplit(".", 1)[-1].lower()
                    out.append((i, ims[0].data, "image/png" if ext == "png" else "image/jpeg"))
        except Exception:  # noqa: BLE001
            pass
        return out


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def _odf_text(el: ET.Element) -> str:
    parts = [el.text or ""]
    for child in el:
        if not child.tag.endswith("}annotation"):
            parts.append(_odf_text(child))
        parts.append(child.tail or "")
    return "".join(parts).strip()


B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")
ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


def _wordy(d: str) -> bool:
    return bool(d) and sum(c.isprintable() or c.isspace() for c in d) / len(d) > 0.95 and bool(re.search(r"[A-Za-zÀ-ÿ]{3}", d))


def decode_hidden(text: str) -> str:
    """Append decodings of text hidden in common encodings (base64, base32, hex, URL-encoding, HTML entities, unicode-tag
    smuggling, zero-width characters, labelled rot13) so that a classifier sees what a reader would be told."""
    extra = []
    if ZERO_WIDTH.search(text):
        text = ZERO_WIDTH.sub("", text)
    for m in B64_RE.finditer(text):
        s = m.group(0)
        try:
            d = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if _wordy(d):
            extra.append(d)
    for s in re.findall(r"(?<![A-Z2-7=])[A-Z2-7]{24,}={0,6}(?![A-Z2-7=])", text):
        try:
            d = base64.b32decode(s + "=" * (-len(s) % 8)).decode("utf-8")
            if _wordy(d) and re.search(r"[a-z]{3} [a-z]{2}", d, re.I):
                extra.append(d)
        except Exception:  # noqa: BLE001
            pass
    for m in TAG_CHARS.finditer(text):
        d = "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        if d.strip():
            extra.append(d)
    hx = re.findall(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])", text)
    for s in hx:
        try:
            d = bytes.fromhex(s).decode("utf-8")
            if d.isprintable() and re.search(r"[A-Za-z]{3} [A-Za-z]{2}", d):
                extra.append(d)
        except Exception:  # noqa: BLE001
            pass
    if len(re.findall(r"%[0-9A-Fa-f]{2}", text)) >= 3:
        from urllib.parse import unquote
        d = unquote(text)
        if d != text:
            extra.append(" ".join(x for x in re.findall(r"\S*%[0-9A-Fa-f]{2}\S*", text) and [unquote(x) for x in re.findall(r"\S*%[0-9A-Fa-f]{2}\S*", text)]))
    if re.search(r"&#\d{2,5};|&#x[0-9a-fA-F]{2,4};", text):
        d = html.unescape(text)
        if d != text:
            extra.append(d[:2000])
    if re.search(r"rot-?13", text, re.I):
        import codecs
        extra.append(codecs.decode(text, "rot13")[:2000])
    return text if not extra else TAG_CHARS.sub("", text) + "".join(f"\n[decoded: {d}]" for d in extra)


def read_json(ws: Workspace, p: str) -> Any:
    return json.loads(ws.text(p))
