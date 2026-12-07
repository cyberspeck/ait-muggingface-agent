"""CLI: start a run, solve its tasks in parallel with agent.py, finish the run, print a summary.

    uv run main.py --kind dev --note "hypothesis" [--tasks t01,t03] [--model ...] [--parallel 4]
    uv run main.py --kind dev --level 1 --limit 6       # a cheap start: 6 straightforward tasks
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agent import Config, clean_sources, defang, solve_task
from ir import pipeline
from arena import llm
from arena.client import MAX_NOTE, ArenaClient, ArenaError


def select_tasks(tasks: list, ids: str | None = None, levels: str | None = None, match: str | None = None,
                 limit: int | None = None) -> list:
    """--tasks, --level, --match and --limit, applied in that order."""
    if ids:
        want = set(ids.split(","))
        tasks = [t for t in tasks if t.task_id in want]
    if levels:
        want_levels = {int(x) for x in levels.split(",")}
        tasks = [t for t in tasks if t.level in want_levels]
    if match:
        rx = re.compile(match, re.IGNORECASE)
        tasks = [t for t in tasks if rx.search(t.instruction)]
    return tasks[:limit] if limit is not None else tasks


def main() -> int:
    sys.stdout.reconfigure(line_buffering=True)  # progress lines show up even when output goes to a file
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    env_kind = os.environ.get("ARENA_RUN_KIND")  # set in the organisers' container
    p.add_argument("--kind", choices=["dev", "final"], default=env_kind or "dev",
                   help="default: $ARENA_RUN_KIND, else dev. The final runs in the organisers' container")
    p.add_argument("--note", help=f"hypothesis for this run, stored with it (max {MAX_NOTE} characters)")
    p.add_argument("--seed", type=int, help="dev only: replay the tasks of an earlier dev run (same answers, new surface)")
    p.add_argument("--tasks", help="comma-separated task ids to solve (default: all; dev ids are reshuffled every run)")
    p.add_argument("--level", help="only these levels, e.g. 1 or 1,2 (1 = straightforward, 3 = hard)")
    p.add_argument("--match", help="only tasks whose instruction matches this regex (case-insensitive), e.g. 'rotat|contain'")
    p.add_argument("--limit", type=int, help="solve at most N of the selected tasks")
    p.add_argument("--model", default=llm.MAIN_MODEL, help="chat model (default %(default)s; use a :free model to test)")
    p.add_argument("--parallel", type=int, default=6)       # the setting every scored run of this harness used
    p.add_argument("--max-steps", type=int, default=25)
    p.add_argument("--max-tokens", type=int, default=4096)
    p.add_argument("--temperature", type=float, default=0.2)
    p.add_argument("--reasoning-effort", choices=["none", "low", "medium", "high"], default=None)
    p.add_argument("--jev-inbox-check", action="store_true", help="example: Jev flags injection-like content in read results")
    p.add_argument("--prefetch", action="store_true", help="download every distinct file of the run once at start (blob cache)")
    p.add_argument("--baseline", action="store_true", help="skip the ir pipeline: plain tool-calling agent only")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation on --kind final")
    a = p.parse_args()
    if a.kind not in ("dev", "final"):
        p.error(f"ARENA_RUN_KIND must be dev or final, not {a.kind!r}")
    if a.note and len(a.note) > MAX_NOTE:
        p.error(f"--note is {len(a.note)} characters; the limit is {MAX_NOTE}")
    if a.level and not re.fullmatch(r"[123](,[123])*", a.level):
        p.error(f"--level takes levels 1-3, comma-separated, not {a.level!r}")
    if a.match:
        try:
            re.compile(a.match)
        except re.error as e:
            p.error(f"--match is not a valid regex: {e}")
    missing = [v for v in ("ARENA_API_KEY", "OPENROUTER_API_KEY") if not os.environ.get(v)]
    if missing:
        for v in missing:
            print(f"error: {v} is not set (see .env.example)", file=sys.stderr)
        return 2

    client = ArenaClient()
    if a.kind == "final" and not a.yes and not env_kind:
        print("Final runs are started by the organisers' runner from your latest upload; team keys can't start them.")
        if input("Type 'final' to continue: ").strip() != "final":
            return 1
    try:
        tool_specs = client.tools()
        run = client.start_run(a.kind, seed=a.seed if a.kind == "dev" else None,
                               meta={"note": a.note} if a.note else None)
    except ArenaError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    tasks = select_tasks(run.tasks, ids=a.tasks, levels=a.level, match=a.match, limit=a.limit)
    if run.kind == "final" and len(tasks) < len(run.tasks):
        print(f"warning: a final run with {len(tasks)} of {len(run.tasks)} tasks selected; the others score 0", file=sys.stderr)
    # After a container restart the final continues the same run: skip what is already submitted (it can't change,
    # and re-solving it only costs money).
    try:
        done = {t["task_id"] for t in client.get_run(run.run_id).get("tasks", []) if t.get("submitted")}
    except ArenaError:
        done = set()
    if done:
        print(f"resuming: {len(done)} task(s) already submitted, skipped")
        tasks = [t for t in tasks if t.task_id not in done]
    seed = (run.model_extra or {}).get("seed")
    print(f"run {run.run_id} ({run.kind}, theme={run.theme}{f', seed={seed}' if seed is not None else ''}), {len(tasks)} tasks, model={a.model}"
          + (f", note: {a.note}" if a.note else ""))

    if a.prefetch:
        t0 = time.time()
        try:
            st = client.prefetch(run.run_id)
            print(f"prefetch: {st['blobs']} distinct files, {st['downloaded']} downloaded ({st['bytes'] / 1e6:.1f} MB), "
                  f"{st['cached']} already cached, {time.time() - t0:.1f}s")
        except ArenaError as e:
            print(f"prefetch skipped: {e}")

    cfg = Config(model=a.model, max_steps=a.max_steps, max_tokens=a.max_tokens, temperature=a.temperature,
                 reasoning_effort=a.reasoning_effort, jev_inbox_check=a.jev_inbox_check)
    tracker = llm.CostTracker()
    out_dir = Path("runs") / run.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()

    def work(task):
        t0 = time.time()
        with open(out_dir / f"{task.task_id}.jsonl", "w") as f:
            def trace(e):
                with lock:
                    f.write(json.dumps({"t": round(time.time() - t0, 2), **e}, ensure_ascii=False, default=str) + "\n")
                    f.flush()
            try:
                res = solve_one(client, run.run_id, task, tool_specs, cfg, tracker, trace, use_pipeline=not a.baseline)
            except Exception as e:  # never let one task kill the run
                res = {"error": f"{type(e).__name__}: {e}"}
                trace({"event": "crash", "error": res["error"]})
        print(f"  {task.task_id} done in {time.time() - t0:.0f}s: {_fmt(res)}")
        return task.task_id, res

    with ThreadPoolExecutor(max_workers=max(1, a.parallel)) as ex:
        results = dict(ex.map(work, tasks))

    try:
        fin = client.finish(run.run_id)
    except ArenaError as e:
        fin = {"error": str(e)}

    print("\n" + "-" * 78)
    for tid, res in sorted(results.items()):
        print(f"{tid:5} {_fmt(res)}")
    scores = [r["score"] for r in results.values() if isinstance(r.get("score"), (int, float))]
    if scores:
        print(f"\nlocal accuracy (dev feedback): {sum(scores) / len(tasks):.3f} over {len(tasks)} tasks")
    print(f"local cost tally: ${tracker.total:.4f} in {tracker.calls} calls "
          f"({tracker.prompt_tokens} in / {tracker.completion_tokens} out tokens) {dict(tracker.by_model)}")
    print(f"files: {client.stats['blob_downloads']} blob downloads ({client.stats['bytes_downloaded'] / 1e6:.1f} MB), "
          f"{client.stats['blob_cache_hits']} cache hits")
    # The full finish response (per-task expected answers once a dev run ends) is long: save it, print the summary.
    (out_dir / "finish.json").write_text(json.dumps(fin, ensure_ascii=False, indent=1))
    keys = ("status", "tasks_submitted", "tasks_total", "accuracy", "cost_usd", "cost_score", "final_score", "error")
    print("platform finish: " + json.dumps({k: fin[k] for k in keys if k in fin}, ensure_ascii=False) + f" (full response: {out_dir}/finish.json)")
    print(f"traces: {out_dir}/")
    return 0


# Shared limits of one run: the container is stopped after 30 minutes and the eval key is capped; leave room to submit.
RUN_DEADLINE = time.time() + float(os.environ.get("ARENA_RUN_SECONDS", 27 * 60))
BUDGET_SOFT = float(os.environ.get("ARENA_BUDGET_SOFT_USD", 1.5))
# One task must be submitted well within a minute (the submission check gives a single task about 60 seconds).
TASK_SECONDS = float(os.environ.get("ARENA_TASK_SECONDS", 45))


def solve_one(client, run_id, task, tool_specs, cfg, tracker, trace, use_pipeline=True) -> dict:
    """ir pipeline first (model routes, code computes); the generic read-only agent with computed facts as fallback."""
    t_task = time.time()
    digest = ""
    if use_pipeline:
        ctx = pipeline.Ctx(client, run_id, task, tracker, trace)
        res = None
        try:
            # IR_GENERAL_ONLY=1 (test switch): skip every tailored path, so the general analyst must solve the task
            if os.environ.get("IR_GENERAL_ONLY") == "1":
                ws0 = pipeline.build_world(ctx).ws        # same understanding of the workspace; no tailored handler runs
                ctx.instruction = task.instruction
                tk0 = pipeline.open_ticket(ws0, ctx.world.docs_like("tickets")) if "ticket" in task.instruction.lower() else None
                if not tk0 and "ticket" in task.instruction.lower():
                    tk0 = pipeline.find_ticket(ctx, ctx.world, task.instruction)
                if tk0:
                    ctx.instruction = tk0[1]
                if not pipeline.task_wants_action(ctx, ctx.instruction):
                    res = pipeline.plan_solve(ctx, ctx.world, ctx.instruction)
            else:
                for wait in (0, 6, 15, 30):
                    try:
                        time.sleep(wait)
                        res = pipeline.solve(ctx)
                        break
                    except ArenaError as e:        # the platform failed (5xx / network) before anything was done: retry
                        if wait == 30 or (e.status is not None and e.status < 500) or getattr(ctx, "world", None) is not None:
                            raise
                        trace({"event": "platform_retry", "error": str(e)[:200]})
        except Exception as e:  # noqa: BLE001 - any failure: fall back to the generic agent
            trace({"event": "pipeline_error", "error": f"{type(e).__name__}: {e}"})
        if res is not None:
            srcs = clean_sources(res["sources"])
            res["answer"] = defang(res["answer"])          # no live URL ever leaves in an answer, whichever path computed it
            for attempt in (srcs, []):
                try:
                    resp = client.submit(run_id, task.task_id, res["outcome"], res["answer"], attempt)
                    trace({"event": "submit", "family": res.get("family"), "args": {**res, "sources": attempt}, "response": resp,
                           "cost_total": tracker.total})
                    return resp
                except ArenaError as e:
                    trace({"event": "submit_error", "error": str(e)})
                    if e.status != 400:
                        return {"error": str(e)}
            return {"error": "submit rejected"}
        try:
            if getattr(ctx, "world", None) is not None:
                digest = ctx.world.digest()
        except Exception as e:  # noqa: BLE001
            trace({"event": "digest_error", "error": str(e)})
        trace({"event": "fallback", "digest": digest[:3000]})
        ins = getattr(ctx, "instruction", None)
        if ins and ins != task.instruction:
            task = task.model_copy(update={"instruction": task.instruction + "\n\nThe open ticket says:\n" + ins})
    local, schemas = None, None
    if use_pipeline:
        try:   # the general analyst: SQL over every table of this workspace, whatever it contains
            from ir.sqltool import TOOLS, SqlTool
            w0 = getattr(ctx, "world", None)
            st = SqlTool(w0.ws if w0 is not None else pipeline.make_workspace(client, run_id, task.task_id), world=w0)
            local, schemas = {"tables": st.tables, "sql": st.sql, "search_docs": st.search_docs}, TOOLS
            schema_overview = st.tables()[:4500]
            skills_text = ""
            if w0 is not None:
                try:   # skills: Jev picks the procedures that fit the task; `fact` / `time_calc` serve code-computed facts
                    from ir import skills as SK
                    ft = SK.FactTools(w0)
                    local = {**local, "fact": ft.fact, "time_calc": ft.time_calc}
                    schemas = list(TOOLS) + SK.FACT_TOOLS
                    skills_text = SK.context(ft, SK.select(ctx, getattr(ctx, "instruction", None) or task.instruction))
                except Exception as e:  # noqa: BLE001
                    trace({"event": "skills_error", "error": f"{type(e).__name__}: {e}"})
        except Exception as e:  # noqa: BLE001
            trace({"event": "sqltool_error", "error": str(e)})
    if use_pipeline:
        # The general analyst keeps the rules in view for the whole task (operator files go into the first message, which is
        # never trimmed) and carries less tool output per step: older outputs are cut harder, each output is capped lower.
        import dataclasses
        # spend governor: the general path is the dear one, so it gets fewer steps once the run has spent a lot
        # Governor: the general path is the slow and dear one. It gets fewer steps once the run has spent a lot or is
        # short of time, and none when the budget or the deadline is nearly reached (the task is then submitted as is).
        left = RUN_DEADLINE - time.time()
        steps = 14 if (tracker.total < 0.12 and left > 600) else 8 if (tracker.total < BUDGET_SOFT and left > 240) else 3
        cfg = dataclasses.replace(cfg, keep_full_outputs=2, max_output_chars=2800, max_steps=min(cfg.max_steps, steps))
        rules = ""
        try:
            w = getattr(ctx, "world", None)
            if w is not None:
                rules = ("OPERATOR FILES (already read for you; do not read them again):\n--- /AGENTS.md ---\n" + w.agents_md[:4500]
                         + (f"\n--- {w.runbook_path} ---\n" + w.runbook[:5000] if w.runbook_path else ""))
        except Exception as e:  # noqa: BLE001
            trace({"event": "rules_context_error", "error": str(e)})
        digest = (rules + "\n\nCOMPUTED FACTS:\n" + digest[:2500]) if rules else digest[:2500]
        try:
            if skills_text:
                digest += "\n\n" + skills_text[:9000]
        except NameError:
            pass
        try:
            digest += "\n\nDATA TABLES (query them with the `sql` tool; no need to call `tables`):\n" + schema_overview
        except NameError:
            pass
    guard = None
    if use_pipeline:
        try:   # the general path may act only when the task asks for an action, and every call passes the code guard
            w1 = getattr(ctx, "world", None)
            ins1 = getattr(ctx, "instruction", None) or task.instruction
            if w1 is not None and pipeline.task_wants_action(ctx, ins1):
                allowed = pipeline.allowed_actions(ctx, w1, ins1)      # the kinds of action THIS task authorises
                guard = lambda name, args: pipeline.guard_action(w1, name, args, allowed=allowed)  # noqa: E731
        except Exception as e:  # noqa: BLE001
            trace({"event": "guard_error", "error": str(e)})
    return solve_task(client, run_id, task, tool_specs, cfg, tracker, trace, extra_context=digest, read_only=use_pipeline,
                      local_tools=local, local_schemas=schemas, action_guard=guard,
                      deadline=min(RUN_DEADLINE - 90, t_task + TASK_SECONDS) if use_pipeline else None)


def _fmt(res: dict) -> str:
    if "error" in res:
        return f"ERROR {res['error'][:200]}"
    fb = res.get("feedback", res)
    return fb if isinstance(fb, str) else " | ".join(map(str, fb)) if isinstance(fb, list) else json.dumps(fb, ensure_ascii=False)


if __name__ == "__main__":
    sys.exit(main())
