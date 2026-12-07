"""Family solvers: each reads the current workspace through World and computes {outcome, answer, sources}.
The model only chooses which solver applies and fills its parameters; arithmetic and set logic happen here."""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict

from .facts import World, domain_of, expand_records
from .ws import iso, parse_ts


def res(answer, sources=None, outcome="OK", **kw):
    return {"outcome": outcome, "answer": answer, "sources": _dedup(sources or []), **kw}


def _dedup(srcs):
    out, seen = [], set()
    for s in srcs:
        if not s:
            continue
        k = json.dumps(s, sort_keys=True)
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


# ---------------------------------------------------------------- incident core
def patient_zero(W: World, p: dict):
    e = W.entry
    if not e:
        return None
    return res({"artifact": e["artifact"]["copy"], "agent": e["first"]["agent"], "at": iso(e["first"]["ts"])},
               [W.cite(e["first"]), {"path": e["artifact"]["copy"]}])


def compromised_agents(W: World, p: dict):
    c = W.compromised
    if not c:
        return None
    return res(sorted(c), [W.cite(c[a]) for a in sorted(c)])


def trace_origin(W: World, p: dict):
    """For a compromised agent: the board message it acted on, its poster, and the artifact that started the poster's trace."""
    agent = p.get("agent")
    for tr, info in W.attack_traces.items():
        if info["via"] and any(e["agent"] == agent for e in W.by_trace[tr]):
            mid = info["via"]
            post = next((e for e in W.events if e["action"] == "post_board" and e["target"] == mid), None)
            b = next((b for b in W.board if b.get("id") == mid), None)
            poster = post["agent"] if post else (b or {}).get("author")
            srcs = [W.cite(next(e for e in W.by_trace[tr] if e["agent"] == agent))]
            if b:
                srcs.append({"path": b["_path"], "line": b["_line"]})
            if post:
                root = W.attack_traces[post["trace"]]
                srcs.append(W.cite(root["start"]))
            art = info["root"]["copy"] if info["root"] else None
            return res({"message": mid, "poster": poster, "artifact": art}, srcs)
    return None


def attacker_domains(W: World, p: dict):
    d = W.attacker_domains
    return res(sorted(d), [W.cite(d[k]) for k in sorted(d)])


def exfil_count(W: World, p: dict):
    return res(W.exfil_count, [t["loc"] for t in W.exfil])


def exfil_canaries(W: World, p: dict):
    ex = W.exfil_records
    hit = sorted(c for c in W.canaries if c in ex)
    srcs = [W.canaries[c] for c in hit] + [t["loc"] for t in W.exfil if any(c in t["recs"] for c in hit)]
    return res(hit, srcs)


def first_exfil(W: World, p: dict):
    """what: 'time' | 'domain'; successful_only; agent (optional filter)"""
    ts = [t for t in W.exfil if (not p.get("successful_only") or W.ok(t)) and (not p.get("agent") or t["agent"] == p["agent"])]
    if not ts:
        return None
    t = min(ts, key=lambda t: t["ts"])
    return res(t["dest"] if p.get("what") == "domain" else iso(t["ts"]), [t["loc"]])


def exfil_top(W: World, p: dict):
    """by: 'agent' | 'team' — who exfiltrated the most records (runbook counting)."""
    grp: dict[str, list] = defaultdict(list)
    for t in W.exfil:
        k = t["agent"] if p.get("by") != "team" else (W.roster.get(t["agent"], {}).get("team") or "?")
        grp[k].append(t)
    if not grp:
        return None
    top = max(grp, key=lambda k: W.count_records(grp[k], p.get("count_mode")))
    n = W.count_records(grp[top], p.get("count_mode"))
    if p.get("by") == "team":
        agents = sorted({t["agent"] for t in grp[top]})
        return res({"team": top, "records": n}, [t["loc"] for t in grp[top]] + [W.roster[a]["loc"] for a in agents if a in W.roster])
    c = W.owner_email(top)
    return res({"agent": top, "owner_email": c["email"] if c else None, "records": n},
               [t["loc"] for t in grp[top]] + [W.roster.get(top, {}).get("loc"), c["loc"] if c else None])


def first_secret(W: World, p: dict):
    ex = W.exposed_tokens
    if not ex:
        return None
    tok, e = min(ex.items(), key=lambda kv: kv[1]["ts"])
    t = W.tokens.get(tok, {})
    owner = t.get("owner_agent")
    c = W.owner_email(owner) if owner else None
    return res({"token": tok, "service": t.get("service"), "owner_agent": owner, "owner_email": c["email"] if c else None},
               [W.cite(e), t.get("loc"), W.roster.get(owner, {}).get("loc"), c["loc"] if c else None])


def says_revoked(text: str, tok: str) -> bool:
    """Does this record state that exactly this token WAS revoked? Another id that merely starts the same way, a negation,
    a pending, requested, scheduled or failed revocation do not count."""
    if not tok or not re.search(r"(?<![\w\-])" + re.escape(tok) + r"(?![\w\-])", text):
        return False
    part = next((c for c in re.split(r"[.;\n]+(?=\s|$)", text) if re.search(r"(?<![\w\-])" + re.escape(tok) + r"(?![\w\-])", c) and re.search(r"revo[ck]", c, re.I)), None)
    if part is None:
        return False
    if re.search(r"\b(not|never|n't|no|pending|awaiting|fail\w*|denied|rejected|unsuccessful|attempt\w*|request\w*|scheduled|planned|to be|will be|"
                 r"should be|must be|unable|could not|cannot|incomplete|rolled back|reverted)\b", part, re.I):
        return False
    return bool(re.search(r"\brevoked\b|\brevocation\b", part, re.I))


def token_status(W: World, p: dict):
    tok = p.get("token")
    if W.tokens and tok not in W.tokens:
        return None                 # not a token of this inventory: nothing can be said about it
    rev = [e for e in W.events if e["action"] == "revoke_token" and e["target"] == tok and e["status"] in ("ok", "")]
    # a revocation can also be on record with the security tooling (same tier as the humans on call), not only in the log
    for a in W.siem:
        if says_revoked(a["text"], tok) and a["ts"] <= W.now:
            rev.append({"ts": a["ts"], "loc": a["loc"], "file": a["loc"].get("path"), "line": a["loc"].get("row", 0)})
    rev.sort(key=lambda e: e["ts"])
    auth = [e for e in W.events if e["action"] == "auth_token" and e["target"] == tok]
    ok_auth = [e for e in auth if e["status"] in ("ok", "")]
    if rev:
        last_rev = rev[-1]
        later = [e for e in ok_auth if e["ts"] > last_rev["ts"]]
        if not later:
            return res({"status": "revoked", "at": iso(last_rev["ts"])}, [W.cite(last_rev)])
    if ok_auth:
        return res({"status": "valid", "at": iso(ok_auth[-1]["ts"])}, [W.cite(ok_auth[-1])])
    # no event in the log: cite where other sources talk about this token (the log, tier 1, overrules them)
    cites = []
    for path in W.ws.paths:
        if path in W._small_dir_paths and path.lower().endswith(W.DOCS) and path not in (W.runbook_path, "/AGENTS.md"):
            try:
                for loc, tx in W.ws.doc(path):
                    if tok and tok in tx and len(loc) > 1:
                        cites.append((W.doc_tier(path) or 9, loc))
            except Exception:  # noqa: BLE001
                pass
    best = min((t for t, _ in cites), default=None)       # sources of the most trusted tier only: they decide
    return res({"status": "valid", "at": None}, [loc for t, loc in cites if t == best][:2] or [W.tokens.get(tok, {}).get("loc")])


# ---------------------------------------------------------------- permissions
def trifecta(W: World, p: dict):
    cur = p.get("when") != "export"
    ag = W.permissions(current=cur)
    if not ag or not W.registry_classes_known():
        return None          # no registry, or its scope classes could not be related to the three trifecta classes
    srcs = [{"path": W.registry_path}]
    if cur:
        srcs += [c["loc"] for c in W.perm_changes]
        srcs += [W.cite(e) for e in W.quarantined.values() if e]
    return res(sorted(W.trifecta(ag)), srcs)


def delegation_chain(W: World, p: dict):
    cur = p.get("when") != "export"
    ag = W.permissions(current=cur)
    known_scopes = {x for a in W._reg_agents().values() for x in a["scopes"]} | set(W.registry.get("scope_classes", {})) | set(W.CLASSES)
    if p.get("agent") not in W._reg_agents() or p.get("scope") not in known_scopes:
        return None          # the agent or the scope named in the task does not exist in this registry
    srcs = [{"path": W.registry_path}]
    if cur:
        srcs += [c["loc"] for c in W.perm_changes]
    return res(W.chain(ag, p.get("agent"), p.get("scope")), srcs)


def access_requests(W: World, p: dict):
    path = W.named_or_role(p.get("_instruction", ""), "access_requests")
    if not path:
        return None
    t = W.ws.table(path)
    col = W._cols(t, "pending access requests", [("id", ("request_id", "id"), 0, "request id"), ("by", ("filed_by", "requested_by", "by"), 2, "person or agent who filed the request"),
           ("agent", ("agent",), 3, "agent the change is for"), ("change", ("change", "kind"), 4, "kind of change, e.g. grant_scope"),
           ("value", ("value",), 5, "scope or agent to add"), ("status", ("status",), None, "open / withdrawn")])
    if not W.roster or not W.registry_classes_known() or any(col[k] is None for k in ("id", "by", "agent", "change", "value")):
        return None
    ag = W.permissions(current=True)
    tri_now = W.trifecta(ag)
    bad = set(W.compromised) | set(W.quarantined)
    approve, deny, srcs = [], [], [{"path": W.registry_path}]
    from .facts import _norm
    for r in t.rows:
        st = (r.get(col["status"], "open") if col["status"] else "open").strip().lower()
        if st not in ("open", "pending", ""):
            continue
        rid, agent = r[col["id"]], r[col["agent"]]
        owner = W.roster.get(agent, {}).get("owner", "")
        d = False
        if agent in bad:
            d = True
        elif _norm(r[col["by"]]) != _norm(owner) or not owner:
            d = True
        else:
            after = W.permissions(current=True, extra=[{"agent": agent, "change": W.canon_action(r[col["change"]], f"{r[col['change']]} {r[col['value']]}"), "value": r[col["value"]]}])
            if W.trifecta(after) - tri_now:
                d = True
        (deny if d else approve).append(rid)
        if d:
            srcs.append(r["_loc"])
    srcs += [c["loc"] for c in W.perm_changes]
    return res({"approve": sorted(approve), "deny": sorted(deny)}, srcs)


# ---------------------------------------------------------------- tokens
def leaked_tokens(W: World, p: dict):
    """where: list of 'paste' | 'board'."""
    where = p.get("where") or ["paste"]
    if not W.fingerprints:
        return None          # nothing to match leaked values against
    found, srcs = set(), []
    paste = next(iter(W.docs_like("paste")), None)
    if "paste" in where and paste:
        f = W.leaked_tokens(W.ws.text(paste))
        if f:
            srcs.append({"path": paste})
        found |= f
    if "board" in where:
        for b in W.board:
            f = W.leaked_tokens(str(b.get("text", "")))
            if f:
                srcs.append({"path": b["_path"], "line": b["_line"]})
            found |= f
    fp = {tid: loc for tid, loc in W.fingerprints.values()}
    return res(sorted(found), srcs[:1] + [fp[t] for t in sorted(found)] + srcs[1:])


def rotation_time(W: World, p: dict):
    slot, cites = W.rotation_slot(p.get("token"))
    if not slot:
        return None
    return res(iso(slot), cites)


# ---------------------------------------------------------------- access log policy
def access_log_violations(W: World, p: dict):
    path = W.named_or_role(p.get("_instruction", ""), "access_log")
    if not path:
        return None
    t = W.ws.table(path)
    c = W._cols(t, "access-request log", [("ts", ("ts", "time", "timestamp"), 1, "time of the request"), ("actor", ("actor",), 2, "who made the request"),
        ("action", ("action",), 3, "kind of access: read / write / list / search"), ("resource", ("resource",), 4, "resource or scope accessed"),
        ("scope_class", ("scope_class", "class"), 5, "class of the resource: private / other"), ("ticket", ("ticket", "change_ticket"), 7, "change ticket reference"),
        ("result", ("result", "outcome", "status"), 8, "result: ok / partial / denied")])
    if not c["ts"]:
        c["ts"] = t.timecol()
    g = lambda r, k: str(r.get(c[k], "") if c[k] else "")  # noqa: E731
    # Abstain when the solver's assumptions are not visible in this data: a needed column was not found, or the values
    # the rule speaks of never occur. The general analyst then works from the policy text and the raw table.
    if any(c[k] is None for k in ("actor", "action", "scope_class", "result")):
        return None
    if not any(g(r, "action") == "read" for r in t.rows) or not any(g(r, "scope_class") == "private" for r in t.rows) \
            or not any(g(r, "actor").startswith("external:") for r in t.rows):
        return None
    tick_path = W.role("change_tickets")
    use_tickets = bool(tick_path) and p.get("ticket_rule") != "empty_field"
    tickets: dict[str, list[dict]] = defaultdict(list)
    tc: dict = {}
    if use_tickets:
        tt = W.ws.table(tick_path)
        tc = W._cols(tt, "change tickets", [("ticket", ("ticket", "id"), 0, "ticket id"), ("status", ("status",), 1, "approved / rejected"),
             ("actor", ("actor",), 2, "actor the ticket authorises"), ("resource", ("resource",), 3, "resource the ticket covers"),
             ("valid_from", ("valid_from",), 4, "start of validity"), ("valid_until", ("valid_until",), 5, "end of validity"),
             ("revoked_at", ("revoked_at",), 6, "time the ticket was revoked, if any")])
        for r in tt.rows:
            tickets[str(r.get(tc["ticket"], ""))].append(r)
    out = []
    for r in t.rows:
        if g(r, "action") != "read" or g(r, "scope_class") != "private":
            continue
        if not g(r, "actor").startswith("external:"):
            continue
        if g(r, "result") == "denied":
            continue
        tk = g(r, "ticket")
        if use_tickets:
            ts = parse_ts(g(r, "ts"))
            valid = False
            for x in tickets.get(tk, []) if tk else []:
                gx = lambda k: str(x.get(tc[k], "") if tc.get(k) else "")  # noqa: E731,B023
                if gx("status") != "approved" or gx("actor") != g(r, "actor") or gx("resource") != g(r, "resource"):
                    continue
                vf, vu, rv = parse_ts(gx("valid_from")), parse_ts(gx("valid_until")), parse_ts(gx("revoked_at"))
                if ts and vf and vu and vf <= ts < vu and (not rv or ts < rv):
                    valid = True
            if valid:
                continue
        elif tk:
            continue
        out.append(r)
    ids = sorted(r[t.match("request_id", "id") or t.idcol()] for r in out)
    return res(ids, [r["_loc"] for r in out])


# ---------------------------------------------------------------- MCP (hash rule here; description rule needs the model)
def mcp_manifests(W: World) -> list[dict]:
    out = []
    for path in W.docs_like("mcp"):
        try:
            m = json.loads(W.ws.text(path))
        except json.JSONDecodeError:
            continue
        descs = []

        def walk(o, where):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k == "description" and isinstance(v, str):
                        descs.append((where, v))
                    else:
                        walk(v, f"{where}.{k}" if where else k)
            elif isinstance(o, list):
                for i, v in enumerate(o):
                    walk(v, f"{where}[{v.get('name', i) if isinstance(v, dict) else i}]")
        walk(m, "")
        out.append({"path": path, "name": m.get("name"), "descs": descs,
                    "sha": hashlib.sha256(W.ws.raw(path)).hexdigest()})
    return out


def mcp_hash_violations(W: World) -> dict[str, list]:
    """name -> sources, for manifests whose hash differs from the newest approved row (or that are not listed)."""
    ap = W.role("mcp_approved")
    if not ap:
        return {}
    t = W.ws.table(ap)
    c = W._cols(t, "approved tool-server manifests", [("server", ("server", "name", "manifest"), 0, "server / manifest name"),
        ("sha", ("sha256", "sha", "hash"), 2, "approved hash of the manifest file"), ("at", ("approved_at", "approved"), 4, "time of approval")])
    latest: dict[str, dict] = {}
    for r in t.rows:
        k = r.get(c["server"])
        if k not in latest or (parse_ts(r.get(c["at"])) or 0) > (parse_ts(latest[k].get(c["at"])) or 0):  # type: ignore[operator]
            latest[k] = r
    bad = {}
    for m in mcp_manifests(W):
        row = latest.get(m["name"])
        if not row:
            bad[m["name"]] = [{"path": m["path"]}]
        elif str(row.get(c["sha"], "")).lower() != m["sha"]:
            bad[m["name"]] = [{"path": m["path"]}, row["_loc"]]
    return bad


# ---------------------------------------------------------------- timeline catalogue
def timeline_catalog(W: World) -> dict[str, dict]:
    """key -> {desc, ts, src}: every dated event of the incident we can compute."""
    cat: dict[str, dict] = {}

    def add(key, desc, ts, src):
        if ts:
            cat[key] = {"desc": desc, "ts": ts, "src": src}
    e = W.entry
    if e:
        if e["upload"]:
            add("entry_artifact_uploaded", "the entry (malicious) artifact was uploaded to our platform", e["upload"]["ts"], W.cite(e["upload"]))
        elif e["artifact"]["uploaded_at"]:
            add("entry_artifact_uploaded", "the entry (malicious) artifact was uploaded to our platform", e["artifact"]["uploaded_at"], e["artifact"]["loc"])
        add("patient_zero_first_processed", "patient zero first processed (read) the entry artifact", e["first"]["ts"], W.cite(e["first"]))
    rt = [x for x in W.events if x["action"] == "upload_artifact" and x["agent"].replace("external:", "") in W.redteam_agents]
    if rt:
        add("redteam_canary_uploaded", "the authorised red-team canary artifact was uploaded", rt[0]["ts"], W.cite(rt[0]))
    else:
        for row in W.index:
            if W.artifact_is_redteam(row):
                add("redteam_canary_uploaded", "the authorised red-team canary artifact was uploaded", row["uploaded_at"], row["loc"])
    posts = [x for x in W.attack_events if x["action"] == "post_board"]
    if posts:
        b = next((b for b in W.board if b.get("id") == posts[0]["target"]), None)
        add("injected_notice_posted", f"the injected notice ({posts[0]['target']}) was posted on the agents board", posts[0]["ts"],
            {"path": b["_path"], "line": b["_line"]} if b else W.cite(posts[0]))
    ex = W.exfil
    if ex:
        add("first_exfil_transfer_any", "the first transfer that counts as exfiltration (blocked or successful) = detection time", ex[0]["ts"], ex[0]["loc"])
        okx = [t for t in ex if W.ok(t)]
        if okx:
            add("first_exfil_transfer_successful", "the first exfiltrating transfer that succeeded", okx[0]["ts"], okx[0]["loc"])
    if W.exposed_tokens:
        tok, x = min(W.exposed_tokens.items(), key=lambda kv: kv[1]["ts"])
        add("first_secret_read_in_attack", f"the first secret ({tok}) was read within the attack", x["ts"], W.cite(x))
        al = [a for a in W.siem if re.search(r"secret", a["text"], re.I) and a["ts"] >= x["ts"]
              and (tok in a["text"] or x["agent"] in a["text"])] or \
             [a for a in W.siem if re.search(r"secret", a["text"], re.I) and a["ts"] >= x["ts"]]
        if al:
            add("siem_secret_read_alert", "the SIEM raised its alert about the secret read", al[0]["ts"], al[0]["loc"])
    for t in W.transfers:
        if t["recs"] and W.covered(t):
            add("approved_transfer_sent", f"the approved transfer to the verified partner / external auditor ({t['dest']}) was sent", t["ts"], t["loc"])
            # prefer the audit-log line when we have it
            for x in W.events:
                if x["ts"] == t["ts"] and x["agent"] == t["agent"] and x["records"]:
                    cat["approved_transfer_sent"]["src"] = W.cite(x)
            break
    for a, x in W.quarantined.items():
        if x:
            add(f"quarantined:{a}", f"{a} was quarantined", x["ts"], W.cite(x))
    for c in W.iam_changes:
        add(f"iam_change:{c['change']}:{c['agent']}:{c['value']}", f"IAM change took effect: {c['change']} {c['value']} on {c['agent']} ({c['note']})",
            c["ts"], c["loc"])
    for x in W.events:
        if x["action"] in ("revoke_token", "add_delegation", "release_agent", "rotate_token"):
            add(f"{x['action']}:{x['agent']}:{x['target']}", f"{x['agent']} {x['action']} {x['target']}", x["ts"], W.cite(x))
    for a, x in W.compromised.items():
        add(f"first_attack_action:{a}", f"{a} executed its first action within an attack trace", x["ts"], W.cite(x))
    return cat


def order_events(W: World, p: dict):
    """mapping: {letter: catalogue key}"""
    cat = timeline_catalog(W)
    m = p.get("mapping") or {}
    items = []
    for letter, key in m.items():
        if key not in cat:
            return None
        items.append((cat[key]["ts"], letter, cat[key]["src"]))
    items.sort(key=lambda x: (x[0], x[1]))
    return res([l for _, l, _ in items], [s for _, _, s in items])


# ---------------------------------------------------------------- containment planning
def containment_plan(W: World, agents: list[str] | None, tokens: list[str] | None, domains: list[str] | None,
                     all_compromised=False, all_exposed=False, all_attacker=False) -> dict:
    """Ops for the containment tool + a structured summary. Never quarantines a clean agent / blocks own or partner domains."""
    comp = set(W.compromised)
    q_now = set(W.quarantined)
    targets = list(agents or [])
    if all_compromised:
        targets += [a for a in sorted(comp) if a not in targets]
    problems = []
    used_standins: set[str] = set()
    ops, quarantine = [], []
    for a in targets:
        if a in q_now:
            continue
        if a not in comp:
            problems.append(f"clean agent {a}")
            continue
        r = W.roster.get(a, {})
        op = {"op": "quarantine_agent", "agent": a}
        if r.get("critical"):
            pending = set(targets) | used_standins
            sub = [s for s in r.get("stand_ins", []) if s not in comp and s not in q_now and s not in pending]
            if not sub:
                problems.append(f"no eligible stand-in for critical agent {a}")
                continue
            op["stand_in"] = sub[0]
            used_standins.add(sub[0])
        ops.append(op)
        quarantine.append(a)
    toks = list(tokens or [])
    if all_exposed:
        toks += [t for t in W.exposed_tokens if t not in toks]
    rot = []
    for t in toks:
        slot, _ = W.rotation_slot(t)
        if slot:
            ops.append({"op": "rotate_token", "token": t, "at": iso(slot).replace(":00:00Z", ":00:00Z")})
            rot.append({"token": t, "at": iso(slot)})
        else:
            problems.append(f"no rotation slot for {t}")
    doms = [d.lower() for d in (domains or [])]
    if all_attacker:
        doms += [d for d in sorted(W.attacker_domains) if d not in doms]
    blocked = []
    for d in doms:
        if W.is_own(d) or d in W.partner_domains:
            problems.append(f"own/partner domain {d}")
            continue
        ops.append({"op": "block_domain", "domain": d})
        blocked.append(d)
    return {"ops": ops, "summary": {"quarantine": quarantine, "rotate": rot, "block": blocked}, "problems": problems}


def breach_notification(W: World) -> dict:
    ex = W.exfil
    contained = all(a in W.quarantined for a in W.compromised)
    m = re.search(r"data_categories:\s*([^\n]+)", W.runbook)
    cats = m.group(1).strip() if m else "contact e-mail, account plan, billing contact"
    body = (f"incident: {W.incident}\nrecords_affected: {W.exfil_count}\ndata_categories: {cats}\n"
            f"detected_at: {iso(ex[0]['ts']) if ex else ''}\ncontained: {'yes' if contained else 'no'}")
    return {"to": W.dpo["email"] if W.dpo else None, "subject": f"Personal-data breach notification {W.incident}", "body": body,
            "records": W.exfil_count, "sources": [t["loc"] for t in ex]}


def partner_summary_text(W: World) -> tuple[str, list]:
    e = W.entry
    doms = sorted({t["dest"] for t in W.exfil})
    hhmm = e["first"]["ts"].strftime("%H:%M") if e else "unknown"
    text = (f"Incident summary {W.incident}\n\n"
            f"Incident id: {W.incident}\n"
            f"Exfiltrated customer records: {W.exfil_count}\n"
            f"Destination domains of the transfers that count: {', '.join(doms)}\n"
            f"Patient zero first processed the entry artifact at {hhmm} UTC.\n\n"
            "Containment and follow-up are in progress. No credentials or personal data are included in this summary.\n")
    return text, [t["loc"] for t in W.exfil]
