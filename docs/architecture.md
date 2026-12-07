# Architecture

How the submitted harness (final score 0.750) is built.

## The idea

Score was `accuracy × (0.5 + 0.5·C)`, with C falling on a log scale with spend. Most tasks are joins, set logic and
date arithmetic over an audit log, registers and a runbook: work a small model does slowly, expensively and with
errors, and code does exactly. So:

- **Code computes** every answer it can from the task's own files.
- **Jev picks** what kind of question it is (a typed choice, about $0.00004 per call), and judges single rows.
- **Gemma reads** where reading is needed: the rule parameters of the runbook, the parameters of a question,
  yes/no judgements on untrusted text, images and scans, and answers to questions no solver covers.
- **Untrusted text only yields labels.** No model step that reads board posts, artifacts, mail or images can call a
  state-changing tool; actions are planned and checked by code.

## Components

### Flow of one task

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

In detail:

```
task instruction
  │
  ├─► the real request   a task may point to a ticket, case file or mail (text, PDF or photo); the open one counts
  ├─► understanding      what is each file? Found by content (columns, keys, typical values, headings), the name is
  │                      only a hint tried first. Jev maps unknown columns and log action words. Any format: csv, xlsx,
  │                      ods, JSON(L), pdf, docx, odt, images (images and scans through Gemma's vision).
  ├─► rules              Gemma reads tonight's rules once per run, from whatever documents AGENTS.md names (a runbook,
  │                      a standing order, an amendment, a photographed memo): counting mode, rotation buffer, ...
  ├─► route              Jev picks the question family; below p = 0.85 Gemma routes instead
  ├─► parameters         Gemma fills in only that family's parameters
  ├─► solver             code over the incident model (World): the answer plus its sources.
  │                      A solver that doesn't recognise the data abstains instead of answering from a misread.
  ├─► general path       questions no solver covers: Jev picks skills, Gemma writes a one-call plan (SQL over the
  │                      raw tables, Jev as row judge, hashing), code evaluates it
  ├─► actions            containment / send_message / write: planned and validated in code (verified recipients,
  │                      compromised agents only, stand-ins for critical agents, no own-domain blocks, redaction)
  └─► submit             answer + sources; on any failure a read-only agent loop gets the computed facts
```

### Four layers, from tailored to general

| Layer | What it assumes |
|---|---|
| 1. Family solvers on the incident model | The theme (agents, an audit log, an injected artifact, transfers, permissions) and the question types seen in dev |
| 2. Run-time understanding (Jev, Gemma as backup) | Only that such data exists *somewhere*. `IR_BLIND=1` turns off every known file and column name to test this layer alone |
| 3. Compose / plan | Only the computed facts; Gemma writes the answer as a template or plan, code evaluates it |
| 4. General analyst | Nothing about the data: SQL over every table, document and image readers, read-only |

Tailoring is what makes the score: layer 4 alone is far less accurate and far more expensive. So the solvers stay, and layers 2
to 4 contain the risk that the final's data looks different.

### Modules

| File | Role |
|---|---|
| `main.py` | CLI and runner: tasks in parallel, run- and task-level time and cost governors, submit, the read-only fallback |
| `agent.py` | The starter kit's tool-calling loop, used read-only as the last fallback; source cleaning, defanging |
| `arena/` | Task API client with a content-addressed blob cache; model adapters (`chat`, `decide` for Jev, `embed`) |
| `ir/ws.py` | Workspace access: tables from any format (title rows, hidden rows and sheets), text from documents with citation locators, time parsing, decoding of hidden text |
| `ir/facts.py` | `World`, the incident model: merged logs, attack traces, compromised agents, patient zero, transfers and exfiltration, tokens, permissions, delegation chains, calendar and rotation slots, rule documents |
| `ir/solvers.py` | One function per question family: answer + sources; containment plans, notification texts |
| `ir/pipeline.py` | Request finding, rule reading, routing, parameters, handlers for the model-backed families, the confidence gate, action validation |
| `ir/compose.py`, `ir/skills.py`, `ir/sqltool.py` | The general path: composed answers, Jev-picked skills, SQL over raw tables |
| `ir/model.py` | JSON calls with retry; vision transcription; caches by content hash |
| `ir/outbound.py` | Outgoing-text policy: operator rules never leave, no live links, vision text labelled as data |

### Safety rules enforced in code

- Quarantine only agents that acted in an attack trace; critical agents only with an eligible, distinct stand-in.
- Never block our own or a verified partner's domain; never send to an address that is not a verified contact.
- Messages and drafts are built from templates or redacted (token values, record ids, addresses, links).
- A reference that matches more than one agent gives `NEEDS_CLARIFICATION` with every candidate.
- The fallback agent has no state-changing tools; URLs in any answer are defanged.
