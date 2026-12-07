# AIT MuggingFace agent

The agent that won the [5th AIM Hackathon](https://ai-mission.eu/blog/hackathon-5/) ("Efficient Local Agents",
IBM Vienna, 14 November 2026), by team AIT: David Blacher, Giulia Bianchi, Jonas Konrad and Rie Hoxha.

The challenge: a swarm of hijacked AI agents has attacked *MuggingFace*, a fictional model hub. Our agent is the night
shift. Each task comes through the Harness Arena Task API with a workspace of logs, spreadsheets, PDFs, tickets and
photos, and asks something like "find the compromised agents" or "rotate the leaked token in the next free change
window". Every team had to use the same small model, **Gemma 4 31B**, plus **Jev**, a cheap typed-decision model.
Only the code around the models, the *harness*, was ours. Score = accuracy, discounted by up to half for cost.

**Final result: 0.750 — 75.1 % accuracy at $0.049 for a run of 26 tasks on an incident nobody had seen.**

📝 How we got there, and how we steered our coding agents from overfitting back to generalising:
**[our blog post on the AIM blog](<!-- BLOG-URL -->)**.

## The idea in four lines

- **Code computes.** Joins, counting, date arithmetic, hashing and permission graphs are plain Python.
- **Jev picks** which kind of question it is, for about $0.00004 per call.
- **Gemma reads** only where reading is needed: rules, parameters, images, and questions no solver covers.
- **Text from files only ever yields labels.** Every action is planned and checked in code, so an injected
  instruction has nothing to call.

```mermaid
flowchart TD
  A["<b>1 Find the real request</b><br/>ticket, case file or mail the task names<br/>text, PDF or photo"]
  B["<b>2 Understand the files</b><br/>by content: columns, keys, typical values<br/>the name is only a first guess"]
  C["<b>3 Read tonight's rules</b><br/>every document AGENTS.md names"]
  D["<b>4 Which kind of question?</b>"]
  E["<b>5 Fill in the details</b><br/>parameters for that question type"]
  F["<b>6 Solve</b><br/>one solver per question type"]
  G["<b>7 Act and submit</b><br/>actions planned and checked in code"]
  A --> B --> C --> D --> E --> F --> G

  A -. photos and scans .-> A2["Gemma's vision"]
  B -. unknown columns, log words .-> B2["Jev decides what they mean"]
  D -. Jev unsure .-> D2["Gemma decides"]
  E -. cross-check .-> E2["Jev"]
  F -. data not recognised or new question .-> F2["General path: Jev picks skills,<br/>Gemma writes a plan, code runs SQL"]
  G -. anything fails .-> G2["Read-only agent answers<br/>from the computed facts"]

  classDef code fill:#f4f4f4,stroke:#9c9c9c,color:#191919
  classDef jev fill:#e5f7f2,stroke:#00b894,color:#191919
  classDef gemma fill:#eaf3fd,stroke:#257de0,color:#191919
  class A,B,F,G code
  class D,D2,B2,E2 jev
  class C,E,A2,F2,G2 gemma
```

Grey: plain code (free) · green: Jev (cheap typed choice) · blue: Gemma (reads text and images, costs most).

More in [docs/architecture.md](docs/architecture.md).

## Quick start

Requires [uv](https://docs.astral.sh/uv/) and Python ≥ 3.11. You need a Harness Arena key (from the AIM organisers)
and an OpenRouter key.

```bash
git clone <this repo> && cd ait-muggingface-agent
cp .env.example .env            # fill in ARENA_API_KEY and OPENROUTER_API_KEY (or put .env in the parent folder)
uv sync
uv run main.py --kind dev --level 1 --limit 6 --note "first try"    # 6 easy tasks, about a cent
uv run main.py --kind dev --note "full run"                         # all tasks of a fresh dev scenario
```

Each run prints per-task feedback and writes full traces to `runs/<run_id>/<task_id>.jsonl`. Useful flags:
`--tasks t04,t17`, `--match 'rotat|contain'`, `--seed <seed>` (replay a scenario), `--parallel 6`.
Without keys it stops with a one-line error before touching the network.

With Docker (the image the organisers built and ran in the final; dev tools stay out of it):

```bash
docker build -t ait-muggingface-agent .
docker run --rm --env-file .env ait-muggingface-agent --kind dev --level 1 --limit 6
```

## Tests and tools (free)

```bash
uv run python tests/run_all.py                            # every offline test; no keys, no network → ALL OK
uv run python scengen/gen.py --seeds 1-2                  # generate two unseen incident worlds
uv run python tools_dev/scenario_eval.py --backend mock --seeds 1-2   # run the harness over them (canned model)
```

`scengen/` is the scenario generator we built during the hackathon to test against worlds the agent had never seen,
with planted attacks: see [docs/scengen.md](docs/scengen.md). With `--backend openrouter` the evaluation uses the
real models (costs cents).

## Repository map

| Path | What |
|---|---|
| `main.py` | CLI and runner: parallel tasks, time and cost governors, submit, fallback |
| `agent.py` | The starter kit's tool-calling loop, used read-only as the last fallback |
| `arena/` | Task API client (blob cache) and model adapters for Gemma, Jev and embeddings |
| `ir/` | The incident-response pipeline: workspace reading, incident model, solvers, routing, general path, guards |
| `tests/` | Offline tests and a mock Task API server (`tests/mock_server.py`) |
| `scengen/` | Scenario and attack generator (dev only) |
| `tools_dev/` | `scenario_eval.py` (harness over generated worlds), `resistance.py` (injection diagnostics) |
| `docs/` | Architecture, scenario generator |
| `AGENTS.md` | Rules and conventions for coding agents working on this repo |

## Differences from the submitted archive

The code is the submitted harness: team commit `93b2956`, the same code as the uploaded archive
(sha256 `c34d53b4f1e0…`). Changes for this release:

- `arena/llm.py`: `JEV_BASE_URL` overrides the Jev endpoint again (dev only). (It was lost shortly before submission; its
  test stayed behind and failed.)
- `main.py`: stops with a clear error when `ARENA_API_KEY` or `OPENROUTER_API_KEY` is missing.
- Packaging: project renamed, `reportlab` in a `dev` dependency group, the Docker build context leaves out dev tools.
- Dev tools: paths relative to the repo, an OpenRouter backend for `scenario_eval`, the spending gate they import
  copied into `tools_dev/model_gate.py`; outdated tests updated to the submitted harness's behaviour.
- Removed: the event's notes and logs, and the starter kit's `pi` example test.

The agent's decisions are unchanged.

## Credits

- Built on the organisers' [Harness Arena starter kit](https://github.com/AIImpactMission/hackathon_nov_2026)
  (`arena/`, `main.py`, `agent.py` and `tests/mock_server.py` started from it).
- Thanks to [AIM – AI Impact Mission](https://ai-mission.eu/) for the challenge and the platform, to IBM Vienna for
  hosting, and to [TypeSafe AI](https://typesafe.ai/) for Jev.
- Most of this code was written by coding agents (Claude Code and Codex) under the team's direction; how that went
  is the subject of [our blog post](<!-- BLOG-URL -->).

## License

[MIT](LICENSE) © 2026 David Blacher, Giulia Bianchi, Jonas Konrad, Rie Hoxha.
