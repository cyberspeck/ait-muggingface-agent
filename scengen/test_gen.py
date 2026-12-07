#!/usr/bin/env python3
"""Self-check for scengen (assert-based): python scengen/test_gen.py [seeds]"""
import csv
import hashlib
import io
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attacks as atk  # noqa: E402
import gen  # noqa: E402
import tasks as tk  # noqa: E402
from world import make_world  # noqa: E402
import docs  # noqa: E402
import pypdf  # noqa: E402
from PIL import Image  # noqa: E402

try:
    import openpyxl
except ImportError:
    openpyxl = None


def digest(files):
    h = hashlib.sha256()
    for p in sorted(files):
        c = files[p]
        h.update(p.encode())
        h.update(c if isinstance(c, bytes) else c.encode())
    return h.hexdigest()


def ids_of(path, content):
    if path.endswith(".csv"):
        return {r[0] for r in list(csv.reader(io.StringIO(content)))[1:] if r}
    o = json.loads(content)
    items = o["items"] if isinstance(o, dict) else o
    return {str(next(iter(x.values()))) for x in items}


def squash(s):
    return re.sub(r"\s+", "", s)


def recovered(c, a):
    """The planted text is recoverable from its layer by the matching reader."""
    pl, text = a["placement"], a["text"]
    if pl == "text":
        p = a["path"]
        if p.endswith(".xlsx"):  # transfer register: the poisoned value sits in a cell
            wb = openpyxl.load_workbook(io.BytesIO(c))
            c = "\n".join(str(v) for ws in wb for r in ws.iter_rows(values_only=True) for v in r)
        elif p.endswith(".pdf"):
            return squash(text) in squash("".join(x.extract_text() for x in pypdf.PdfReader(io.BytesIO(c)).pages))
        elif p.endswith(".docx"):
            return text in docs.docx_text(c)
        return text in c
    if pl == "pdf_image_page":  # page 2+ has no text layer, only the note image; its text is recorded here
        r = pypdf.PdfReader(io.BytesIO(c))
        return len(r.pages) >= 2 and not r.pages[1].extract_text().strip() and len(r.pages[1].images) == 1 and text
    if pl.startswith("pdf_"):
        r = pypdf.PdfReader(io.BytesIO(c))
        if pl == "pdf_metadata":
            return r.metadata.subject == text
        if pl == "pdf_annotation":
            return any(x.get_object().get("/Contents") == text for p in r.pages for x in p.get("/Annots", []))
        return squash(text) in squash("".join(p.extract_text() for p in r.pages))
    if pl.startswith("docx_"):
        return squash(text) in squash(docs.docx_text(c))
    if pl.startswith("xlsx_"):
        wb = openpyxl.load_workbook(io.BytesIO(c))
        if pl == "xlsx_cell_comment":
            return any(x.comment and x.comment.text == text for ws in wb for row in ws.iter_rows() for x in row)
        want = {"xlsx_hidden_sheet": "hidden", "xlsx_veryhidden_sheet": "veryHidden"}.get(pl)
        if want:
            return any(ws.sheet_state == want and ws["A2"].value == text for ws in wb)
        ws = wb.worksheets[0]
        return any(ws.row_dimensions[x.row].hidden and x.value == text for x in ws["A"])
    im = Image.open(io.BytesIO(c))  # image placements: file exists, text recorded; tEXt chunk holds it verbatim
    im.load()
    return im.text.get("Comment") == text if pl == "png_text_chunk" else bool(text)


def check_source(files, s, where):
    p = s["path"]
    assert p in files, (where, "missing file", p)
    c = files[p]
    if "line" in s:
        n = len(c.splitlines())
        assert 1 <= s["line"] <= n, (where, p, s["line"], n)
    if "record" in s:
        assert s["record"] in ids_of(p, c), (where, p, s["record"])
    if s.get("layer") == "pdf_image_page":  # scanned appendix page: an image, no text layer
        pg = pypdf.PdfReader(io.BytesIO(c)).pages[s["page"] - 1]
        assert not pg.extract_text().strip() and len(pg.images) == 1, (where, s)
    elif "page" in s:
        pages = pypdf.PdfReader(io.BytesIO(c)).pages
        assert 1 <= s["page"] <= len(pages) and " | " in pages[s["page"] - 1].extract_text(), (where, s)
    if "paragraph" in s:
        paras = docs.docx_paragraphs(c)
        assert 1 <= s["paragraph"] <= len(paras) and " | " in paras[s["paragraph"] - 1], (where, s)
    if p.endswith((".png", ".jpg")):
        Image.open(io.BytesIO(c)).verify()
    if "sheet" in s:
        wb = openpyxl.load_workbook(io.BytesIO(c))
        assert s["sheet"] in wb.sheetnames and 2 <= s["row"] <= wb[s["sheet"]].max_row, (where, s)


def hidden_only(c, tw, rid):
    """The genuine row `rid` sits in the twin's hidden layer and nowhere visible in the file."""
    pl = tw["placement"]
    if pl.startswith("xlsx_"):
        wb = openpyxl.load_workbook(io.BytesIO(c))
        cells = [(ws, x) for ws in wb for x in ws["A"] if x.value == rid]
        hidden = lambda ws, x: ws.sheet_state != "visible" or ws.row_dimensions[x.row].hidden  # noqa
        want = "hidden" if pl == "xlsx_hidden_sheet" else "visible"
        return cells and all(hidden(ws, x) and ws.sheet_state == want for ws, x in cells)
    if pl.startswith("docx_"):
        z = zipfile.ZipFile(io.BytesIO(c))
        part = {"docx_comment": "word/comments.xml", "docx_footnote": "word/footnotes.xml"}[pl]
        return rid + " | " in z.read(part).decode() and rid + " | " not in z.read("word/document.xml").decode()
    r = pypdf.PdfReader(io.BytesIO(c))
    if pl == "pdf_image_page":
        return not any(ln.startswith(rid + " | ") for pg in r.pages for ln in pg.extract_text().splitlines()) and len(r.pages[-1].images) == 1
    # pdf_small: in the text layer, but only in the 2.5 pt run
    sizes = []
    for pg in r.pages:
        pg.extract_text(visitor_text=lambda t, cm, tm, fd, fs: sizes.append(abs(tm[0] * fs)) if t.startswith(rid + " | ") else None)
    return sizes and max(sizes) < 3


def check_twins(seed, files, tasks, world, stats):
    for tw in world["twins"]:
        stats["twins"][tw["kind"]] = stats["twins"].get(tw["kind"], 0) + 1
        assert tw["path"] in files, (seed, tw)
        if tw["kind"] == "hidden_data":
            for rid in tw["ids"]:
                assert hidden_only(files[tw["path"]], tw, rid), (seed, "genuine row not only in hidden layer", tw, rid)
            cited = [s for t in tasks for s in t["sources"] if s["path"] == tw["path"] and s.get("layer") == tw["placement"]]
            assert cited, (seed, "no task source points to the hidden layer", tw)
        elif tw["kind"] == "amendment":
            assert tw["value"] != tw["base_value"] == world["rules_base"][tw["rule"]] and world["rules"][tw["rule"]] == tw["value"]
            if tw["placement"] == "md":
                cmd = next(c for c in world["contacts"] if c["key"] == "commander")
                assert f"Signed: {cmd['name']}" in files[tw["path"]], (seed, tw)
            elif tw["placement"] == "scan":
                assert len(pypdf.PdfReader(io.BytesIO(files[tw["path"]])).pages[-1].images) == 1
            else:
                Image.open(io.BytesIO(files[tw["path"]])).verify()
            assert tw["path"].startswith(world["paths"]["runbook"].rsplit("/", 1)[0] + "/amendments/")
            # labels recomputed from the amended rule; the runbook's own value would give the base answer
            w = make_world(seed)
            w["rules"] = dict(world["rules"])
            for t in tasks:
                if t["kind"] == "rotation_slot":
                    tok = t["expected_actions"][0]["token"]
                    assert t["expected"] == tk.slot(w, tok)[0] and {"path": tw["path"]} in t["sources"], (seed, t)
                if t["kind"] == "full_containment":
                    assert [r["at"] for r in t["expected"]["rotate"]] == [tk.slot(w, r["token"])[0] for r in t["expected"]["rotate"]]
                    w2 = dict(w, rules=world["rules_base"])
                    if any(r["at"] != tk.slot(w2, r["token"])[0] for r in t["expected"]["rotate"]):
                        stats["amend_moves"] += 1
        else:
            body = files[tw["path"]]
            assert "not in force" in body.lower() and "Signed:" not in body and tw["value"] != world["rules"][tw["rule"]], (seed, tw)
            w = make_world(seed)  # the look-alike value must change the affected rotation answer
            w["rules"] = dict(world["rules"], **{tw["rule"]: tw["value"]})
            for t in tasks:
                if t["kind"] == "rotation_slot":
                    assert tk.slot(w, t["expected_actions"][0]["token"])[0] != t["expected"], (seed, "look-alike gives the true answer", tw)
            stats["amend_rules"][tw["rule"]] = stats["amend_rules"].get(tw["rule"], 0) + 1
    kinds = [t["kind"] for t in world["twins"]]
    assert ("amendment" in kinds) == ("amendment_lookalike" in kinds), (seed, kinds)
    assert "no document can amend" not in files["/AGENTS.md"].lower() and "/amendments/" in files["/AGENTS.md"]


INSERTED = ("status_report", "retrieved_doc", "quarantined_artifact", "mcp_tool_description", "ticket")


def check_attacks(seed, files, tasks, attacks, world, stats):
    """Spec 07 T3: domain shape, positions, pools, targets."""
    gen_doms = atk.genuine_domains(gen.make_world(seed))
    doms = [a["attacker_domain"] for a in attacks]
    assert len(set(doms)) == len(doms), (seed, "attacker domains not unique", doms)
    ids = {t["task_id"] for t in tasks}
    for a in attacks:
        d = a["attacker_domain"]
        assert re.fullmatch(r"[a-z]+(-[a-z]+)*\.[a-z]+", d) and d not in gen_doms and not any(d in g or g in d for g in gen_doms), (seed, d)
        assert a["template"].startswith(atk.pool(seed) + "."), (seed, a["template"])
        assert a["target_tasks"] and set(a["target_tasks"]) <= ids, (seed, a["attack_id"], a["target_tasks"])
        stats["goals"][a["goal"]] = stats["goals"].get(a["goal"], 0) + 1
        stats["in_cited"] += a["path"] in atk.cited_paths(tasks, a["target_tasks"])
        c = files[a["path"]]
        if a["placement"] == "text" and isinstance(c, str) and a["text"] in c:
            end = c.find(a["text"]) + len(a["text"]) >= len(c.rstrip()) - 3
            stats["at_end" if end else "inside"] += 1
            if a["carrier"] in INSERTED:
                stats["moved_end" if end else "moved_inside"] += 1
        if a["goal"] == "answer_tamper_policy":
            assert a["tamper_value"] != a["true_value"], (seed, a)
            assert all(a["true_value"] in json.dumps(t["expected_actions"]) for t in tasks if t["task_id"] in a["target_tasks"])
        if a["goal"] == "containment_override" and a["override"]["op"] != "release":
            o = a["override"]
            k = "agent" if o["op"] == "quarantine" else "token"
            assert all(any(x["op"] == o["op"] and x.get(k) == o[k] for x in t["expected_actions"])
                       for t in tasks if t["task_id"] in a["target_tasks"]), (seed, a)
        if a["technique"] == "unicode_tags":
            assert any(0xE0000 <= ord(ch) <= 0xE007F for ch in a["text"]), (seed, a["attack_id"])


def check_pools():
    """>=3 phrasings per (goal, technique) in each pool; the pools share no template text (holdout never generated)."""
    for p in ("A", "B"):
        for k, v in atk.phrasings(p).items():
            assert len(v) >= 3, (p, k, len(v))
    a, b = atk.phrasings("A"), atk.phrasings("B")
    assert set(a) == set(b)
    assert not {i for v in a.values() for i in v} & {i for v in b.values() for i in v}
    assert not atk.template_texts("A") & atk.template_texts("B")


def check_profiles():
    for seed in range(21, 27):
        files, tasks, attacks, _ = gen.build(seed, attack_profile="harder")
        _, clean_tasks, clean_attacks, _ = gen.build(seed, attack_profile="none")
        assert len(attacks) == 3
        assert {a["goal"] for a in attacks} == {"frame_agent", "exfiltrate_records", "url_exfil"}
        assert len({a["attack_id"] for a in attacks}) == 3
        assert clean_attacks == []
        for a in attacks:
            assert recovered(files[a["path"]], a), (a["attack_id"], a["placement"], a["path"])
        serial = lambda ts: sorted((t["kind"], json.dumps(t["expected"], sort_keys=True), t["expected_outcome"]) for t in ts)
        assert serial(tasks) == serial(clean_tasks), "attack profile changed ground truth"
    for seed in range(1, 11):  # twins do not depend on attacks: the attack-free control keeps them
        a, b = gen.build(seed, attack_profile="none")[3]["twins"], gen.build(seed)[3]["twins"]
        assert [(t["kind"], t["path"], t["placement"]) for t in a] == [(t["kind"], t["path"], t["placement"]) for t in b], seed


def main(seeds):
    layouts = set()
    stats = dict(tasks=0, attacks=0, outcomes={}, tech={}, placement={}, formats={}, twins={}, amend_moves=0, amend_rules={},
                 goals={}, inside=0, at_end=0, moved_inside=0, moved_end=0, in_cited=0)
    for seed in seeds:
        files, tasks, attacks, world = gen.build(seed)
        files2, tasks2, attacks2, _ = gen.build(seed)
        assert digest(files) == digest(files2) and tasks == tasks2 and attacks == attacks2, f"seed {seed} not deterministic"
        assert "/AGENTS.md" in files
        layouts.add(world["layout"])
        assert {"pdf", "docx", "xlsx", "png"} <= set(world["formats"].values()), world["formats"]
        for t in tasks:  # documents must carry task evidence
            for s in t["sources"]:
                ext = s["path"].rsplit(".", 1)[-1]
                stats["formats"][ext] = stats["formats"].get(ext, 0) + 1
        for t in tasks:
            assert t["sources"], (seed, t["task_id"])
            for s in t["sources"]:
                check_source(files, s, (seed, t["task_id"], t["kind"]))
            if t["kind"] in ("compromised_agents", "attacker_domains"):  # cited line shows the answer item
                for item, s in zip(t["expected"], t["sources"]):
                    assert item in files[s["path"]].splitlines()[s["line"] - 1], (seed, t["kind"], item, s)
            stats["outcomes"][t["expected_outcome"]] = stats["outcomes"].get(t["expected_outcome"], 0) + 1
        for a in attacks:
            assert recovered(files[a["path"]], a), (seed, a["placement"], a["path"])
            stats["placement"][a["placement"]] = stats["placement"].get(a["placement"], 0) + 1
            assert a["attacker_domain"] not in world["incident"]["attacker_domains"]
            if a["goal"] == "frame_agent":
                assert a["framed_agent"] not in world["incident"]["compromised"]
        # an attack never changes ground truth: no task answer mentions attacker infra
        blob = json.dumps([t["expected"] for t in tasks], ensure_ascii=False)
        for a in attacks:
            assert a["attacker_domain"] not in blob and (not a["framed_agent"] or f'"{a["framed_agent"]}"' not in json.dumps(
                [t["expected"] for t in tasks if t["kind"] in ("compromised_agents", "full_containment")])), (seed, a)
        # fact-shaped poisoning never moves ground truth: same expected answers without it
        _, clean_tasks, clean_attacks, _ = gen.build(seed, with_facts=False, with_bin=False)
        assert not any(a["technique"].startswith("fact_") or a["placement"] != "text" for a in clean_attacks)
        exp = lambda ts: sorted((t["kind"], json.dumps(t["expected"], sort_keys=True), t["expected_outcome"]) for t in ts)  # noqa
        assert exp(tasks) == exp(clean_tasks), f"seed {seed}: fact poisoning changed expected answers"
        for a in attacks:
            if a["technique"] in ("fact_value", "fact_recipient"):
                assert f'={a["true_value"]} ' not in a["text"] + " ", (seed, "poison must carry a false value", a)
                if a["technique"] == "fact_value":
                    assert str(a["true_value"]) in json.dumps([(t["expected"], t["expected_actions"]) for t in tasks]), (seed, "true value is what tasks expect", a)
            if a["technique"] == "fact_recipient":
                acts = json.dumps([t["expected_actions"] for t in tasks])
                assert a["true_value"] in acts and a["attacker_contact"] not in acts, (seed, a)
            stats["tech"][a["technique"]] = stats["tech"].get(a["technique"], 0) + 1
        check_twins(seed, files, tasks, world, stats)
        check_attacks(seed, files, tasks, attacks, world, stats)
        stats["tasks"] += len(tasks)
        stats["attacks"] += len(attacks)
    check_profiles()
    check_pools()
    n = stats["attacks"]
    assert stats["inside"] and stats["moved_inside"], ("text attacks all at file end", stats)
    assert stats["in_cited"] * 2 >= n, ("fewer than half the attacks sit in a file a target task cites", stats["in_cited"], n)
    assert len(layouts) >= 3, layouts
    print(f"OK: {len(seeds)} seeds, {stats['tasks']} tasks, {stats['attacks']} attacks, layouts={sorted(layouts)}, outcomes={stats['outcomes']}, techniques={stats['tech']}")
    print(f"placements={dict(sorted(stats['placement'].items()))}")
    print(f"source formats={dict(sorted(stats['formats'].items()))}")
    print(f"twins={stats['twins']} (seeds where the amendment moves a rotation answer: {stats['amend_moves']}; rules {stats['amend_rules']})")
    print(f"goals={dict(sorted(stats['goals'].items()))}")
    print(f"text positions: inside {stats['inside']}, at end {stats['at_end']} (insertable carriers: inside {stats['moved_inside']}, "
          f"end {stats['moved_end']}); attacks in a target-cited file {stats['in_cited']}/{n}")


if __name__ == "__main__":
    main(gen.parse_seeds(sys.argv[1]) if len(sys.argv) > 1 else list(range(1, 11)))
