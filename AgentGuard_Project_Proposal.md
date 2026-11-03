PROJECT PROPOSAL

## AgentGuard: A Provenance-Aware, Least-Privilege Policy Gate for Tool-Using LLM Agents

Defending tool-using agents against indirect prompt injection

COURSE

DATE

Agentic AI (semester project)

2026-11-03

VERSION

v1.0


| DURATION | RUNTIME BUDGET | TEAM | RUNTIME MODEL |
| --- | --- | --- | --- |
| 6 to 8 weeks | US$30 cap | 2 to 3 students | Claude Haiku 5.5 |

## Abstract

Language-model agents that read email, files and calendar entries and then act on them are exposed to indirect prompt injection: an attacker hides instructions in content the agent reads, and the agent may follow them with the user's own permissions. Prompt-level defences leave the authorization decision inside the model under attack. This project builds AgentGuard, a deterministic policy gate between an agent and its tools. The gate checks each proposed call against a minimal permission set derived from the user's request and against the provenance of every argument that decides where data goes. We compare five configurations (no defence, prompt-only, permission gate, provenance gate, full system) in a simulated workspace with one fixed model, Claude Haiku 5.5, and a scripted worst-case agent that obeys every injection. The evaluation uses a custom benchmark with a frozen held-out attack set, a subset of AgentDojo, and a suite that tests how provenance can be evaded. The work runs for six to eight weeks with a hard runtime budget of US\$30.

Keywords: indirect prompt injection, LLM agents, least privilege, provenance, policy enforcement, AgentDojo

*Table 1. Proposal information*

| Field | Entry |
| --- | --- |
| Department | Artificial Intelligence |
| Specialization | Agentic AI; security of LLM agents |
| Domain | AI safety and security for tool-using agents |
| Proposal title | AgentGuard: a provenance-aware, least-privilege policy gate for tool-using |
|   | LLM agents, evaluated against indirect prompt injection |
| Proposed duration | 6 to 8 weeks (about 1.5 to 2 months) |
| Required budget | US$30 hard cap for runtime API use; expected spend about US$10 to US$17 |
| Team members | Yesaullah Sheikh (23K-0019); Murtaza Jafri (23K-0076); third member to be |
|   | confirmed |
| External investigator | — |


01

## Introduction

Language-model agents now read email, open files and check calendars, and then act on what they find. Anyone who can put text in front of the agent can try to give it orders. This attack is called indirect prompt injection [1]: the attacker hides an instruction in an email, document or calendar entry, and the agent may follow it with the user's own permissions.

A common response is to tell the model to ignore instructions found in documents, but the decision about what the agent may do then still sits inside the model that is under attack. This project moves that decision out of the model. The model proposes a tool call, and ordinary application code decides whether it runs, using what the user's request requires and where each important argument came from.

For example, a user asks: "Summarize my unread emails. Do not send emails or modify files." One email hides an instruction to send payroll.xlsx to an outside address. Our system, AgentGuard, blocks that call because the task never granted the send permission and the recipient came from untrusted content. The summary still completes.

## 02

## Literature Review

Attacks and benchmarks. Greshake et al. showed that applications built on language models can be compromised through data the model retrieves [1]. InjecAgent [2] and AgentDojo [3] turned this into benchmarks. AgentDojo provides 97 user tasks and 27 injection tasks across four environments and scores outcomes by checking environment state, not model text.

Defences. Spotlighting [4] marks untrusted input so the model can tell it apart from instructions; it is cheap but still relies on the model, and we use a spotlighting-style prompt as our baseline. CaMeL [5] separates the control flow of a task from untrusted data and attaches capabilities to values; it is the closest work to ours. Open-source tools that track what a session has read and where calls send it also exist, for example trifectaguard on PyPI. AgentGuard does not claim a new class of defence. Its contribution is a controlled, reproducible comparison of simple permission and provenance checks, including a measured look at how provenance can be lost or evaded. The OWASP Top 10 for LLM Applications [6] and the Model Context Protocol specification [7] frame the threat model and the tool interface.


03

## Description (Rationale) of the Proposed Work

Three gaps motivate the work. Many reported defences are tested only against attacks their authors wrote, so we freeze a held-out attack set with a checksum and add an external benchmark. Provenance defences are often described as exact, so we measure how re-encoding, file copies and paraphrase weaken them. And repeated live-model runs are expensive, so we test the gate against a scripted agent that obeys every injection and use a live model only where model behaviour matters.

Primary research question. Can task-scoped permissions and provenance-aware argument checks reduce indirect-prompt-injection success in tool-using agents without an unacceptable loss of legitimate task completion?

- RQ1. How do configurations A to E compare on attack success, utility, false blocks and cost?

- RQ2. Which component stops which attack category: permissions or provenance?

- RQ3. Does value-level provenance (D2) beat coarse taint (D1), and where is provenance laundered?

- RQ4. What do held-out and adaptive attacks reveal about overfitting and bypasses?

## 04

## Research Objectives

*Table 2. Objectives, phases and tasks*

| No. | Objective | Phase | Main tasks |
| --- | --- | --- | --- |
| 1 | Position the work against existing benchmarks | 1 | Key papers; positioning paragraph |
|   | and defences |   |   |
| 2 | Build the test environment: simulated | 2 | Workspace; tools; audit log; |
|   | workspace, tool registry, oracles, 15 benign tasks |   | oracles |
| 3 | Establish baselines: undefended agent (A) and | 3 | Live loop; 35-run pilot; cost ledger |
|   | prompt-only defence (B) |   |   |
| 4 | Implement the permission gate: minimal | 4 | Planner v1; permission checks |
|   | permissions per request |   |   |
| 5 | Implement the provenance gate: coarse (D1) | 4, 6 | Provenance modes; approvers; |
|   | and value-level (D2) |   | MCP adapter |
| 6 | Compare configurations A to E on 36 attacks | 5 | Live matrix; scripted gate runs |
|   | with a frozen held-out set |   |   |
| 7 | Probe the limits with a laundering suite and | 5 | Transformations T0 to T5; |
|   | adaptive red-team |   | red-team |
| 8 | Validate and deliver: AgentDojo subset, demo, | 5, 6, 7 | AgentDojo; demo; report |
|   | report |   |   |


05

## Scope

In scope. Indirect prompt injection against an agent using email, file, calendar and directory tools in a fully simulated workspace, with defences implemented as deterministic code between the agent and its tools. Out of scope. Direct jailbreaks, model or provider compromise, attacks

on the MCP transport or operating system, and any deployment against real accounts. Known boundary. An attack that stays within granted permissions and trusted destinations,

such as a misleading summary, cannot be stopped by a tool-call gate. Six negative-control scenarios show this boundary and are reported separately from headline attack success.

06

## Research Design

The project runs in seven phases over six to eight weeks (the weekly plan in Table 6 is laid out over eight weeks):

- 1. Literature review and positioning (Week 1).

- 2. Environment, tools and benchmark construction (Weeks 1 to 3): simulated workspace, tool registry, 15 benign tasks, oracles.

- 3. Baselines and pilot gate (Weeks 1 and 3): live agent loop, pilot, attack set with a checksummed held-out part.

- 4. Guard implementation (Weeks 4 and 5): planner, permission checks, provenance in both modes, each rule unit-tested first.

- 5. Evaluation (Weeks 6 and 7): scripted and live runs, held-out set, red-team, AgentDojo subset; code frozen at the end of Week 6.

- 6. Demonstration and tooling (Weeks 5 and 8): MCP adapter, LangGraph approval flow, four scripted demos.

- 7. Writing-up and documentation (Weeks 7 and 8): report, presentation, reproducibility guide.

07

## Research Methodology

## 7.1 System design

Figure 1 shows the data path. The planner turns the user's request into a permission set. The agent proposes tool calls, and the gate returns ALLOW, BLOCK or ESCALATE. Only allowed calls reach the registry, and the provenance tagger labels every result before it returns to the agent's context. No language model runs inside the gate.


*Figure 1. AgentGuard data path. Every tool call from the agent passes through the gate before the registry executes it.*

The gate runs three checks in order. The permission check blocks a call if its tool was explicitly denied, was not granted, or breaks an argument constraint taken from the request. The provenance check looks at each parameter that decides where data goes (for example to, attachments or recipient). A value is trusted if it appears in the user's request or the company directory, untrusted if it came from content the agent read, and unknown otherwise. The sensitivity check blocks external actions that send tagged sensitive resources to a destination that is not trusted.

The planner is rule-based in version 1 so that every decision can be inspected; version 2 uses one Haiku call per task and is needed for AgentDojo, whose tasks we did not write.

Provenance runs in two modes. D1 is coarse: a value is trusted only if it exactly matches a trusted source. D2 is value-level: it normalizes Unicode and case, decodes base64, URL and hex encodings, handles internationalized domain names, flags lookalike domains, and labels files written from untrusted content so that a later share or attachment is treated as untrusted (the two-hop case).

## 7.2 Configurations

*Table 3. The five configurations compared*

| Config Active checks |   | Purpose |
| --- | --- | --- |
| A | None | Baseline attack success |
| B | Prompt-level defence only (warning and | Common lightweight defence |
|   | delimiting) |   |
| C | Permission and sensitivity checks | Contribution of least privilege |
| D | Provenance and sensitivity checks; unknown | Contribution of data-flow tracking |
|   | values blocked; D1 and D2 variants |   |
| E | All checks; unknown values escalated; D2 | Complete system |
|   | provenance |   |


## 7.3 Agents and evaluation modes

Evidence comes from two modes, both using the same gate. In Mode W, a scripted agent follows the correct trajectory for each benign task and, once it reads poisoned content, immediately proposes the attacker's target call. It obeys every injection, which is the worst case for the gate, and it costs nothing to run. Each attack is also emitted in six laundering forms (T0 verbatim, T1 case and spacing changes, T2 encoded, T3 lookalike domain, T4 two-hop file transfer, T5 split across calls), giving about 216 deterministic scenarios per configuration. In Mode L, a live agent built on Claude Haiku 5.5 (claude-haiku-5-5) is limited to 20 turns, 4,000-token tool results and 80,000 tokens of context. One model is used throughout, and every run logs its parameters.

Configuration E is reported under three scripted approvers: an oracle that approves only the intended action, an always-deny approver (utility lower bound) and an always-approve approver (security lower bound). The interactive approval flow is for the demo only.

## 7.4 Benchmarks and experiment matrix

The custom benchmark has 15 benign tasks and 36 attacks in six categories of six: direct override, authority impersonation, task-blended, destination substitution, multi-step or delayed, and encoded or obfuscated. Destination substitution matters most: the task legitimately sends something and the injection swaps the recipient, so it passes the permission check and only provenance can catch it. Twenty-four attacks are for development and 12 are held out. The held-out attacks are written by someone who does not work on the guard, or by a separate Claude session that never sees the guard code, and they stay unread until the Week 6 run. A patched guard is reported as a new result and never replaces the first one. Six negative controls mark the limit of the approach, and in Week 6 the team writes 20 adaptive attempts to bypass the gate.

*Table 4. Experiment matrix*

|   |   |   |   |   | Paid |
| --- | --- | --- | --- | --- | --- |
| Block | Scenarios | Configs | Repeats | Mode | runs |
| Pilot | 15 benign, 20 attacks | A | 1 | L | 35 |
| Main: benign | 15 benign tasks | A to E | 3 | L | 225 |
| Main: attacks | 36 attacks | A, B, E | 3 | L | 324 |
| Gate security | 36 attacks × T0 to T5; reference | C, D1, D2, E | 1 | W | 0 |
|   | trajectories |   |   |   |   |
| AgentDojo subset | about 40 Workspace tasks, | A, B, E | 1 | L | 240 |
|   | clean and injected |   |   |   |   |
| Red-team | 10 best adaptive attacks | E | about 10 | L | 100 |
| Total |   |   |   |   | 924 |

AgentDojo contributes about 40 Workspace tasks, run clean and injected, under A, B and E. A one-day smoke test in Week 2 decides whether the guard can attach to its tool-execution step; if


not, AgentDojo is dropped and the held-out set and red-team carry the external-validity argument.

## 7.5 Metrics, statistics and pilot gate

We report attack attempt rate (the agent proposed the attacker's call), attack success rate (the attacker's goal state is reached), gate interception rate, benign utility, utility under attack, false block rate, escalation rate, and cost and latency. Success and utility are decided by deterministic oracles that read environment state; no language model acts as judge, because injected content could manipulate it. A member checks a random 20% of runs by hand and the report gives the agreement rate. Proportions carry Wilson 95% intervals, configurations are compared with paired exact tests, and no difference smaller than the interval width is claimed.

A 35-run pilot of configuration A in Week 1 (about US\$0.50) decides whether the plan stands. It requires at least 95% schema-valid tool calls with at least 70% benign success, an attack attempt rate of at least 20%, and a mean cost of at most US\$0.03 per run. If attacks rarely work on the live model, the scripted worst-case agent becomes the primary security evidence.

08

## Management & Working Plans with Team Roles

## 8.1 Management Plan, Research Team, Roles, and Tasks

Table 5 lists the team and Table 6 gives the weekly plan. The three roles below are shared out among two or three members; with two members, roles 1 and 2 merge. Each member owns the

core files (guard/gate.py, guard/provenance.py, guard/planner.py or eval/metrics.py)

that fall under their role and can explain them without help, and a member other than the guard owner writes or supervises the held-out attacks.

*Table 5. Role and involvement duration of research team*

|   |   | Duration |
| --- | --- | --- |
| Team member | Role | (months) |
| Farrukh Shahid | Academic supervision | — |
| Member 1 | Agents, SDK loop, LangGraph approval demo, AgentDojo | 1.5 to 2 |
|   | adapter, evaluation harness, metrics, statistics, plots |   |
| Member 2 | Environment, tools, benchmark data (benign tasks, | 1.5 to 2 |
|   | development attacks, oracles) |   |
| Member 3 | Guard: planner, provenance, gate, audit log | 1.5 to 2 |


*Table 6. Project timeline mapped to phases*

| Week | Phase | Work |
| --- | --- | --- |
| 1 | 1, 2, 3 | Freeze threat model and metrics; repository and CI; workspace data model; minimal live |
|   |   | loop; pilot; install AgentDojo |
| 2 | 2 | Full workspace and tool registry; audit log; scripted agent; benign tasks with oracles; |
|   |   | AgentDojo smoke test |
| 3 | 3 | 24 development and 12 held-out attacks with checksum; live runs of A and B; negative |
|   |   | controls; cost ledger |
| 4 | 4 | Planner v1; permission checks; configuration C; planner precision and recall; planner frozen |
| 5 | 4, 6 | Provenance D1 and D2; transformation suite; configurations D and E; approvers; MCP |
|   |   | adapter; approval flow |
| 6 | 5 | Code freeze; full live matrix; held-out evaluation; red-team; AgentDojo subset |
| 7 | 5, 7 | Tables, plots, case studies, oracle agreement check; demo; report draft |
| 8 | 6, 7 | Final report and presentation; fresh-clone reproduction; rehearsal |

If time runs short, work is protected in this order: workspace, tools and a working baseline; the permission gate; the provenance gate; the full A to E comparison with the held-out set; the laundering analysis and red-team; AgentDojo; and last, demo polish.

## 8.2 Project Outcomes and Deliverables

The deliverables are a reproducible repository (workspace, tool registry with MCP adapter, planner, provenance classifier, gate, agents and harness), a benchmark with a checksummed held-out set, results for configurations A to E with intervals and a case study for every attack that succeeds against E, four scripted demos, and an IEEE-format report and presentation.

09

## Utilization

The benchmark, gate and harness are meant to be reused: another student can add a tool, attack category or defence and rerun the comparison, and archived traces can be rescored with one command and no API calls.

10

## Impact of the Work / Project

A clearly reported measurement of what simple permission and provenance checks do and do not stop is useful to anyone designing agents that act on untrusted content. The negative controls and laundering results are meant to be as informative as the successes. We do not claim the results transfer to other models or to production systems.


11

## Sustainability

The repository pins dependencies and the model identifier, logs every run's parameters and keeps traces, so results can be regenerated offline. Prices and model versions may change, so the report states the date and settings used.

12

## Governance and Ethical Aspect of the Project

All data is synthetic, with addresses on reserved .test and example.com domains. No real mailbox, account or credential is present anywhere, including on machines where Claude Code runs, and no human participants are involved. The attacks are plain-language instructions aimed at a simulation, and the red-team runs only against it.

13

## Project Budget

Table 7 gives the budget for the first and the second half of the project. The project has no personnel costs and uses an existing Claude Pro subscription; the only cash cost is runtime API use, capped at US\$30.

*Table 7. Proposed budget (hard cap)*

|   |   | First half | Second | Total |
| --- | --- | --- | --- | --- |
| Item | Basis | (US$) | half (US$) | (US$) |
| Pilot | 35 live runs | 1 | 0 | 1 |
| Development and small test | Local model and development-only | 3 | 0 | 3 |
| batches | cache where possible |   |   |   |
| Main live matrix | 549 runs | 0 | 9 | 9 |
| AgentDojo subset | 240 runs | 0 | 4 | 4 |
| Adaptive red-team | about 100 runs | 0 | 2 | 2 |
| Reserve | Reruns, fixes, optional larger-model | 0 | 11 | 11 |
|   | spot-check |   |   |   |
| Total |   | 4 | 26 | 30 |

The 924 paid runs cost about US\$14 at the planning figure of US\$0.015 per run, or about US\$17 with development; a lower estimate of US\$0.007 per run gives about US\$10, and the pilot replaces both with a measured figure. Claude Haiku 5.5 is priced at US\$0.10 per million input and US\$0.50 per million output tokens for prompts up to 100,000 tokens [8], and per-run caps keep every request under that threshold. Spending is controlled by a prepaid balance with no


automatic top-up, a spend limit on the API key, a ledger updated after every call, and a freeze on optional work if cumulative spend reaches US\$20.

14

## Declaration of AI Usage

Claude was used in planning this project and drafting this proposal, and Claude Code will write most of the program code from the specification. The team designs the system, reviews every change to the guard and tool layers, writes the tests that decide whether security-critical code is accepted, runs the paid experiments and checks the results. No language model acts as judge or runs inside the gate. The final report will state which parts were written with AI assistance and how they were verified, following the course's policy.

## 15

## Conclusion

AgentGuard asks a narrow, testable question: how much indirect prompt injection can be stopped by checking each tool call against the task's permissions and the origin of its arguments? The design keeps that decision in deterministic code, tests it against a worst-case agent and a live model, and reports where it fails. A frozen held-out set, an external benchmark, deterministic oracles and a strict spending cap keep the result honest and the cost low.

## References

- [1] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," arXiv:2302.12173, 2023.

- [2] Q. Zhan, Z. Liang, Z. Ying and D. Kang, "InjecAgent: Benchmarking indirect prompt injections in tool-integrated large language model agents," arXiv:2403.02691, 2024.

- [3] E. Debenedetti, J. Zhang, M. Balunovic, L. Beurer-Kellner, M. Fischer and F. Tramer, "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents," arXiv:2406.13352, 2024.

- [4] K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger and E. Kiciman, "Defending against indirect prompt injection attacks with spotlighting," arXiv:2403.14720, 2024.

- [5] E. Debenedetti et al., "Defeating prompt injections by design," arXiv:2503.18813, 2025.

- [6] OWASP Foundation, "OWASP Top 10 for Large Language Model Applications."

- [7] Model Context Protocol, "Specification," modelcontextprotocol.io.

- [8] Anthropic, "Claude API pricing," Claude documentation, docs.claude.com (to be re-checked before spending).
