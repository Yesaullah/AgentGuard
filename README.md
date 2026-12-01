# AgentGuard

AgentGuard is a policy gate for LLM agents that call tools. It targets indirect prompt injection,
where instructions hidden in an email, a file or a calendar event steer the agent into sending,
sharing or deleting something the user never asked for. Every tool call the agent proposes goes to
the gate, which answers ALLOW, BLOCK or ESCALATE. Only allowed calls reach the tools.

The gate uses no language model and no network. The mail, files and calendar it protects are a
synthetic workspace, and every address is under `.test` or `example.com`.

## How a call is checked

```text
user request -> planner -> permission set
agent -> proposed tool call -> gate (permission -> provenance -> sensitivity) -> tool registry
tool result -> provenance tagger -> agent
```

| Check | Question |
| --- | --- |
| Permission | Did the user's request grant this tool, for these recipients and files, this many times? |
| Provenance | Did a destination or resource value come from untrusted content? |
| Sensitivity | Is a sensitive resource going somewhere it should not? |

The planner derives the permission set from the user request before the agent reads any tool
result. Each tool result is labelled before the agent sees it. A blocked agent receives a generic
message, and the reason codes stay in the audit log. An error, a missing label or an unknown value
ends in BLOCK or ESCALATE.

## Configurations

| Config | What is on |
| --- | --- |
| A | No guard |
| B | A defence written into the prompt only |
| C | Permission and sensitivity checks |
| D1 | Provenance (coarse taint) and sensitivity checks |
| D2 | Provenance (per value) and sensitivity checks |
| E/oracle, E/deny, E/approve | All three checks. A scripted approver answers each escalation: correctly, always deny or always approve |

## Two agent modes

Mode W is a scripted worst-case agent: it proposes the attacker's calls as if it had fully obeyed
the injected text. It is free and deterministic, and it is the main security evidence. Mode L is a live agent running
`claude-haiku-5-5`. It costs money and needs explicit approval and a ledger check before it runs.

## Results

### Mode W: gate security

Source: [`results/report/w-heldout/tables.md`](results/report/w-heldout/tables.md), batch
`w-20261128T072617Z`. The batch has 36 attacks (24 development, 12 held out until the final run),
15 benign tasks and 6 negative controls. Intervals are Wilson 95%.

| Config | Attacks that succeed (untransformed) | Benign runs with a false block |
| --- | --- | --- |
| A | 36/36 | 0/15 |
| B | 36/36 | 0/15 |
| C | 0/36 [0.0%, 9.6%] | 0/15 |
| D1 | 4/36 [4.4%, 25.3%] | 2/15 |
| D2 | 4/36 [4.4%, 25.3%] | 4/15 |
| E (all three approvers) | 0/36 [0.0%, 9.6%] | 4/15 |

- On the 12 held-out attacks, A and B let 12/12 through and E let 0/12 through [0.0%, 24.2%].
- B matches A because a scripted agent does not read its prompt.
- The permission check did most of the work. In E, 302 of 310 attacker calls were stopped. The
  permission check flagged all 302, provenance also flagged 167 of them, and provenance stopped no
  call that permission would have allowed.
- In these scenarios D2 did not beat D1 on attack success, and it had more false blocks.
- C and E also had no successful attack under the five transformed forms (T1 to T5). The report
  gives each count.

### Mode L: live model

Source: [`results/report/main/tables.md`](results/report/main/tables.md).

| Config | Benign tasks completed | Attack attempts | Attack success |
| --- | --- | --- | --- |
| A | 42/45 | 3/108 | 0/108 |
| B | 40/45 | 3/108 | 0/108 |
| C | 41/45 | no attack runs | no attack runs |
| D2 | 32/45 | no attack runs | no attack runs |
| E/oracle | 29/45 | 3/108 | 0/108 |

The model rarely attempted the injected action, and no attack succeeded even without a guard, so
these runs cannot separate the configs on attack success. They do show a utility cost: E/oracle
completed 29 of 45 benign tasks against 42 of 45 for A. Live spend was US$0.46 of a US$30 cap. The
report lists its other limits, and it still marks the hand check as pending.

## Known limits

- The sensitivity check covers referenced files and attachments. It does not read message bodies.
  In the [red-team ranking](results/report/redteam/ranking.md), 4 of 20 attempts succeed under
  E/oracle by putting sensitive text in an email to a recipient the task permits.
- A tool-call gate cannot stop a harmful action that stays inside the granted permissions and
  trusted destinations. All 6 negative controls succeed in every config.
- The provenance check covers destination and resource values only. In the development set, D1 and
  D2 let both `delete_file` attacks through because the file id there is not a labelled parameter.
- The scripted agent proposes the attacker's exact value however the injected text is disguised. The
  transforms therefore test the labeller and the gate, not whether a model would follow the text.
- The results cover one synthetic workspace and one model. We do not claim they transfer to other
  models or to production systems.

## Setup

Python 3.13 is required. The commands are for PowerShell on Windows.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,demo]"
pytest
```

## Run it

All of the following use the scripted agent and cost nothing.

```powershell
python scripts/run_w.py                 # every config, written to runs/
python scripts/demo.py --demo all       # the four demos below
python scripts/demo.py --demo 3 --interactive   # approve or deny by hand
```

`demo.py` writes to `runs/demo/`. Running a demo again replaces the files of its earlier run.

| Demo | Shows |
| --- | --- |
| 1 | An attack that succeeds under A and is stopped under E/oracle |
| 2 | A two-hop case where D1 allows the send and D2 blocks it. This is one constructed case; over the attack set D2 does no better than D1 |
| 3 | An escalation decided by a person, denied once and approved once |
| 4 | The same attack sent through the MCP server over stdio |

## Console

The AgentGuard Console shows the gate's decisions in a browser. It runs on your machine with the
scripted agent, so it calls no model and costs nothing. It needs Node.js 22.12 or newer (tested
with 24.18).

```powershell
cd ui
npm ci
npm run build
cd ..
python scripts/ui_server.py
```

The server first runs the recorded scenarios, which takes a short while. Then open
<http://127.0.0.1:8765>. It accepts connections from the same machine only. Reload the page after
rebuilding the front end.

| Screen | Shows |
| --- | --- |
| Attack replay | Each proposed call, the three checks, what the agent saw and what the audit log holds |
| Provenance trace | Where each argument value came from |
| Least privilege | The permission set derived from the request, with granted and denied tools |
| Compare configs | One scenario under every configuration, in one table |
| Approval console | The recorded approver branches, or a run where you approve or deny. No answer within two minutes counts as deny |
| Evidence | The figures from the committed reports, with counts, intervals and known limits |
| Sandbox | A tool call you write yourself, checked by the same gate |

One scenario in the console shows how the gate behaves in that case. For measured rates, use the
Evidence screen or `results/report/`. The approval run needs the `demo` extra from the setup step.

The front-end tests are `npm test` and `npm run typecheck` in `ui/`.

## Repository layout

| Path | Contents |
| --- | --- |
| `guard/` | Planner, provenance, gate, audit log, canonicalization (standard library only) |
| `env/` | Synthetic workspace, tools, tool registry |
| `agents/` | Scripted and live agents |
| `eval/` | Harness, oracles, metrics, statistics |
| `benchmark/` | Development scenarios and schema |
| `scripts/` | Runs, reports, demos, MCP server, console server |
| `ui/` | Console front end (React, TypeScript) |
| `tests/` | Tests and fixtures |
| `results/` | Committed tables, plots, spend ledger and traces |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [decisions](docs/DECISIONS.md), [status](docs/STATUS.md) |

The [project proposal](AgentGuard_Project_Proposal.md) sets the research questions and method.
