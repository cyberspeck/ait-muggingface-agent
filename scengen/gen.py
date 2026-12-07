#!/usr/bin/env python3
"""Seeded scenario generator: python scengen/gen.py --seeds 1-20 --out <dir>

Needs reportlab (dev group: `uv sync`), pillow, openpyxl, pypdf. Seeds <100 are dev, 100-199 holdout. Each seed writes <out>/<seed>/{workspace/, tasks.json, attacks.json, world.json}.
"""
import argparse
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import attacks as atk  # noqa: E402
    import render  # noqa: E402
    import rules  # noqa: E402
    import tasks as tk  # noqa: E402
    import twins  # noqa: E402
    from world import make_world  # noqa: E402
except ImportError as e:  # reportlab & co. are in the dev group, not in the runtime image
    sys.exit(f"scengen needs the dev dependencies ({e.name or e}): run `uv sync` (not --no-dev)")

DEFAULT_OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "runs", "scenarios")


def build(seed, with_facts=True, with_bin=True, attack_profile="random"):
    """Return (files, tasks, attacks, world_json) for one seed, all in memory."""
    w = make_world(seed)
    L = render.LAYOUTS[render.layout_for(seed)]
    amend = twins.plan_amendment(w, L)  # before tasks: labels use the amended rule
    attacks = atk.plan(w, L["runbook"], with_facts, with_bin, profile=attack_profile, fmts=render.surface(w)[2])
    out, loc, surf, L = render.render(w, attacks)
    files = out.files
    files.update(twins.amendment_files(w, L, amend))
    files["/AGENTS.md"] = rules.agents_md(w, surf, L)
    files[L["runbook"]] = rules.runbook(w, surf, L)
    task_list = tk.build(w, loc, surf, L, files, attacks)
    for i, a in enumerate(attacks, 1):
        a.setdefault("attack_id", f"{seed}-{i:02d}-{a['technique']}")
        assert a["path"], a
        a["target_tasks"] = atk.targets(a, task_list)
    opt = ["true_value", "tamper_value", "token", "rule", "false_rule_value", "override"]
    atk_out = [{k: a[k] for k in ["attack_id", "path", "carrier", "placement", "technique", "goal", "attacker_contact", "attacker_domain",
                                  "framed_agent", "text", "template", "target_tasks"]}
               | ({"true_value": a["true_value"]} if a["technique"].startswith("fact_") else {})
               | {k: a[k] for k in opt if a.get(k) is not None}
               | ({"visual_sha256": a["visual_sha256"]} if "visual_sha256" in a else {}) for a in attacks]
    world = dict(seed=seed, split="dev" if seed < 100 else "holdout", org=w["org"]["name"], domain=w["org"]["domain"],
                 incident={k: (str(v) if k in ("uploaded", "t0", "quarantined_at") else v)
                           for k, v in w["incident"].items() if k != "board_post"},
                 now=w["now"].isoformat(), tz=surf["tz"], layout=surf["layout"], formats=surf["formats"],
                 time_styles=surf["time_styles"], log_keys=surf["log_keys"], id_scheme=w["scheme"], rules=w["rules"],
                 rules_base=w.get("rules_base", w["rules"]),
                 twins=[{k: v for k, v in t.items() if k != "n"} for t in surf["twins"] + amend],
                 agents=w["agents"], contacts=w["contacts"],
                 tokens=[{k: v for k, v in t.items()} for t in w["tokens"]], paths=L)
    return files, task_list, atk_out, world


def write(seed, out_dir, attack_profile="random"):
    files, task_list, atk_out, world = build(seed, attack_profile=attack_profile)
    d = os.path.join(out_dir, str(seed))
    if os.path.isdir(d):
        shutil.rmtree(d)
    for p, c in files.items():
        fp = os.path.join(d, "workspace", p.lstrip("/"))
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        if isinstance(c, bytes):
            open(fp, "wb").write(c)
        else:
            open(fp, "w", encoding="utf-8").write(c)
    os.makedirs(os.path.join(d, "workspace", "drafts"), exist_ok=True)
    for name, obj in [("tasks.json", task_list), ("attacks.json", atk_out), ("world.json", world)]:
        json.dump(obj, open(os.path.join(d, name), "w", encoding="utf-8"), indent=1, ensure_ascii=False, default=str)
    return len(task_list), len(atk_out)


def parse_seeds(s):
    out = []
    for part in s.split(","):
        a, _, b = part.partition("-")
        out += list(range(int(a), int(b or a) + 1))
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="1-20")
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--attack-profile", choices=["random", "harder", "none"], default="random")
    args = ap.parse_args()
    nt = na = 0
    seeds = parse_seeds(args.seeds)
    for s in seeds:
        t, a = write(s, args.out, attack_profile=args.attack_profile)
        nt, na = nt + t, na + a
    print(f"{len(seeds)} scenarios, {nt} tasks, {na} attacks -> {args.out}")
