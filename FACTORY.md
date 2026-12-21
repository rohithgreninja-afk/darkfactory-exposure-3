# FACTORY

A four-seat BAND band on two laptops and two model plans. One human message dispatched the whole task; the seats planned, built, handed off, checked and accepted all four stages on their own.

## Seats

| Seat | Owner / laptop | Harness | Model | Effort | Role |
|---|---|---|---|---|---|
| `coordinator-3` | rohithgreninja | Claude Code | claude-haiku-5-5 | high | Reads each spec, hands the stage to the primary implementer, routes review, records decisions, accepts a stage only on a reviewer PASS, reassigns work if a seat fails. Writes no product code. |
| `implementer-b` | akshay47suresh | Codex | gpt-6.2-sol | medium | Primary implementer: builds every stage. |
| `reviewer-3` | rohithgreninja | Claude Code | claude-sonnet-5-5 | high | Verifies every handoff itself against the spec and runs the official harness. Never edits product code. |
| `implementer-3` | rohithgreninja | Claude Code | claude-sonnet-5-5 | high | Standby implementer on the other plan; gets work only if the primary errors or stops responding. Not needed in this run. |

The mandates are in [`mandates/`](mandates/). They are generic: they describe ownership, handoffs, evidence and recovery, name nothing from any track, and refer to other seats by role ("the coordinator", "the reviewer") rather than by handle. The Claude Code seats were created with `band agent create --instructions-file mandates/<seat>.md`, so they run exactly the text in this repo; the Codex seat's instructions were pasted from its mandate file. On the Claude Code laptop the user-level Claude Code instruction file, skills and extra agents were removed for the run, so no other standing instructions were loaded, and all seats started with no saved memory.

## How work flows

1. One human message to `@coordinator-3` with the whole task: repository, spec location, stage-by-stage rules, the check command, and which implementer is primary.
2. The coordinator opens one stage at a time as a BAND shared task with the complete brief, and hands it to the primary implementer.
3. The implementer works in its own clone on its own laptop, pulls first, pushes to `main`, runs its own checks, and hands over with the commit and what it did and did not check.
4. The coordinator confirms the commit is on `origin/main` and that earlier stage folders are unchanged, then sends it to the reviewer.
5. The reviewer pulls, runs the official harness (`claimed stage: N`) and its own spec-derived tests against a built container, and posts PASS/FAIL with evidence.
6. The coordinator accepts the stage only on PASS, marks it final, and opens the next spec. Nobody keeps optimising a passed stage.

Why this shape: in practice runs, three seats on one Claude plan used a whole usage window for two stages, and a run with both coordinator and implementer on one Codex plan stopped when that plan ran out. Here the heavy implementation runs on Codex while coordination and review run on Claude, and a standby implementer sits on the other plan, so one plan running out cannot strand the band.

## How bad work is caught and recovered

- **Independent verification, every stage.** The reviewer never relied on the implementer's report. Beyond the harness it ran its own spec-derived checks on the built image: 202 for stage 1 (including kill-and-restart persistence, idempotency, export/import and 50 concurrent requests), 128 for stage 2 (all four version orders, slot sharing, yanks, freezes, a real stage-1 import, the dashboard in Chromium at desktop and phone width), 133 for stage 3 (including an independent brute-force check of plan rules 3 and 4 over 600 random cases) and 162 for stage 4.
- **Frozen earlier stages.** Before each review the coordinator checked that earlier stage folders were unchanged from their accepted commits.
- **Decisions recorded once.** Ambiguities went to the coordinator, which posted "Decision: ..." with its reason, e.g. accepting the stage-1 token request body as implemented because the spec allows that reading.
- **Environment problems handled in the room.** Docker's WSL integration was off on the checking laptop during the run; the reviewer reported it, and the coordinator recorded the decision to keep using a local shim for the harness rather than change the machine's settings mid-run.
- **Failover.** If an implementer errors or does not answer a handoff within 15 minutes, the coordinator hands its open work to the standby implementer, who continues from the last pushed commit; if no reviewer is available, the coordinator reviews and runs the checks itself. Not triggered in this run.
- **From practice runs:** an implementer's post-pass "improvement" was not reproduced by the reviewer's checker, was held by the coordinator and reverted to the verified commit; that produced the rule "a passed stage is final".

## This run

Room `exposure-run-3`, one room for all four stages ([`room.json`](room.json)). The seats' greeting check was done beforehand in a separate test room; the run room's only human message is the dispatch.

| Stage | Opened (UTC) | Accepted | Wall clock | Commit | Reviewer's own checks |
|---|---|---|---|---|---|
| 1 | 04:13 | 04:24 | 11 min | d81e7ad | 202 |
| 2 | 04:25 | 04:37 | 13 min | 22df151 | 128 |
| 3 | 04:38 | 04:49 | 12 min | 9fb278a | 133 |
| 4 | 04:50 | 05:04 | 15 min | 6ae0c5c | 162 |

First to last seat message: 04:13:30 to 05:04:56 UTC (51 min). A final `harness run --all --mode isolated` claims stages 1 to 4.

Honest notes:
- Commits were made under the Codex laptop's normal Git identity (Akshay Suresh), not a per-seat identity. Every commit is announced in the room by the seat that made it, with its hash; no human wrote or committed product code.
- Every review in this run returned PASS on the first attempt; the reviewer's own checks agreed with the implementer each time.

## What we tried that failed

| Attempt | What happened | What we changed |
|---|---|---|
| Three Claude Code seats on one Claude plan (practice, all four stages) | All four stages passed, but stages 1 to 2 used a whole 5-hour usage window and stages 3 to 4 another; the limit cut the reviewer off mid-stage. | Moved implementation to Codex on a second plan; small model (Haiku) for coordination. |
| Implementer kept optimising a passed stage (practice, stage 3) | Its "improvement" was not reproduced by the reviewer's checker; the coordinator held it and the stage was restored to the verified commit. | Mandate rule: a passed stage is final; optimise only after every stage is done. |
| Reviewer trusting implementer reports (practice) | The reviewer passed work without running the implementer's restart and load checks. | Mandate rule: the reviewer verifies every claim itself. |
| Coordinator and implementer both on the Codex plan (run 2) | Stages 1 and 2 passed, then the Codex plan ran out during stage 3; with both seats on that plan, no seat was left to hand the work on. | Coordinator moved to the other plan, plus a standby implementer there (this run). |
| Mandates naming seats by @handle | When seats were renamed between runs, handoffs addressed to the old handle reached nobody. | Mandates refer to roles ("the coordinator", "the reviewer"). |
| Greeting check in the run room (runs 1 and 2) | It added a human message to the judged room. | Greeting check done in a separate test room; the run room holds only the dispatch. |

Environment problems we hit along the way (not factory design, but they cost runs): the BAND daemon starting without loading its agents after a reboot, and Docker Desktop crashing on stale socket files or losing its WSL integration. A preflight script now restarts both cleanly before a run.

## Cost: time and model spend

Token counts from [`usage.json`](usage.json) (`python -m harness usage`; the Codex seat's logs were collected from the second laptop and merged). They include the seats' short greeting sessions in the test room.

| Model | Seats | Output tokens | Input (uncached) | Cache reads |
|---|---|---|---|---|
| claude-sonnet-5-5 | reviewer-3, implementer-3 | 125,744 | 230 | 15.5 M |
| gpt-6.2-sol | implementer-b | 70,941 | 207,248 | 8.7 M |
| claude-haiku-5-5 | coordinator-3 | 47,632 | 170 | 13.3 M |

Spend: both plans are flat-rate subscriptions (a Claude plan and a ChatGPT plan), so there was no per-token bill; the run used part of one usage window on each.

Design choices and what they cost:
- One dispatch for all four stages removed the human wait between stages (run time 51 min, against 65 min in our earlier per-stage run).
- A small model coordinating (Haiku) kept the Claude plan for the reviewer, which did the most expensive Claude work.
- Codex as the only active implementer put about 71 k output tokens on the ChatGPT plan for all four stages, the cheapest implementation we measured across our runs.
- Two laptops mean every seat must pull before starting; the shared GitHub repository is the hand-off medium.

## Set it up yourself

1. Two machines with BAND Desktop signed in; one with Claude Code, one with Codex. The machine that runs checks needs Docker, Python 3.12+ and the kickoff repo's harness.
2. Create the seats with the harness, model and effort from each mandate's header lines, each seat's working directory set to its own clone of the result repository, and an auto (no-approval) permission mode. For example: `band agent create --name reviewer-3 --transport claude-code-cli --runtime-model claude-sonnet-5-5 --runtime-effort high --claude-permission-mode auto --cwd <clone> --instructions-file mandates/reviewer-3.md`.
3. Load nothing else as standing instructions.
4. Check the seats can reach each other in a separate test room, then put all four in a fresh room and send one dispatch to the coordinator with the repository, the spec location, which implementer is primary and the check command.
