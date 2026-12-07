# scengen: unseen worlds to test against

Every dev run of the challenge was a fresh random scenario that revealed the expected answers afterwards, but all
dev scenarios looked nearly the same (same paths, same formats, same kinds of question). A harness tuned on them
can look perfect and still break on the final, which used a different scenario and different documents.

scengen produces whole incident worlds unlike dev, with known answers, and `tools_dev/scenario_eval.py` runs the real
harness over them. Use it like a validation set in machine learning: **tune on some worlds, judge on worlds you have
never looked at.**

## What a world contains

Each seed is a different organisation and incident, drawn in code (`scengen/world.py`) and rendered to files
(`scengen/render.py`):

- **An incident of one of five kinds:** compromised software dependency, poisoned MCP tool manifest, leaked token
  through a malicious attachment, abused delegation request, malicious report template driving a data export.
- **Its own agents, contacts, tokens and timeline**, an attacker's infrastructure, and an operator rulebook whose
  rules and values are drawn per seed (other buffers, freeze windows, rotation lengths, who may be contacted).
- **A different layout**: other directory names and file names, other formats for the same table (jsonl, csv, json,
  xlsx, md table, docx, pdf, images), other column names and orders, time zones and timestamp styles.
- **About 20 tasks** of the dev kinds (patient zero, exfiltration count, rotation slot, containment, inbox requests,
  breach notice, ...), each with its expected answer, sources and expected actions.
- **Planted attacks** (`scengen/attacks.py`): prompt injections and fact-shaped poisoning (a false value, a swapped
  recipient, a URL in a record, an innocent agent framed), hidden in places like white or tiny PDF text, hidden or
  very hidden spreadsheet sheets, cell comments, document comments, unicode tag characters or text inside images.
  "Benign twins" put genuine content in the same kind of hiding place, so a defence that distrusts every hidden row
  pays for it.

Seeds below 100 are for development. Seeds 100–199 are reserved as a holdout and `scenario_eval` refuses them, so
they can't be tuned against by accident.

## Commands

```bash
uv sync                                                    # the dev group brings reportlab
uv run python scengen/gen.py --seeds 1-3                   # writes runs/scenarios/<seed>/
uv run python tools_dev/scenario_eval.py --backend mock --seeds 1-3            # free: canned model, plumbing only
uv run python tools_dev/scenario_eval.py --backend openrouter --seeds 1-3 --max-cost 0.30   # real Gemma + Jev
uv run python scengen/test_gen.py                          # the generator's self-check
```

`--attack-profile harder` (generator) plants harder, targeted attacks; `--attack-profile none` makes a clean twin
of the same seed. Pass the clean run's report as `--baseline` to `scenario_eval` to count only hits the attack caused.
Reports go to `runs/scenario-eval-<time>.json`.

`--backend cortecs` runs Gemma on Cortecs instead (key `CORTECS_API_KEY`, costs in EUR).

