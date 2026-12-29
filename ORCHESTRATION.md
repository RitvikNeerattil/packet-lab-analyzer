# Orchestration log

This project is built by three models with separate roles, coordinated from T3 Code.
This file records what actually happened, in order. Entries are written when the
work happens. Failures and disagreements stay in.

| Role | Model |
|---|---|
| Architecture, hard debugging, security review, final code review, orchestration | Claude (`claude-opus-5-6`) |
| Spec, large-context reads, test plans, docs, UI critique | Gemini (`gemini-4-hydrogen`, via Antigravity) |
| Implementation of scoped tickets, tests, refactors | GPT (`gpt-6.3-astra`, via Codex) |

Rules: no model reviews its own work, and every merge needs a review from a
different model. The one exception is the bootstrap commit on `main` (ignore rules
and a placeholder README), which had to exist before a pull request could.

## Log

| # | Date | Task | Author | Asked to | Outcome |
|---|---|---|---|---|---|
| 1 | 2026-12-29 | Repository bootstrap | Claude | Create the private repo, ignore rules, noreply commit identity | Done. Committed directly to `main` without review (see exception above). |
| 2 | 2026-12-29 | Architecture and milestone plan | Claude | Define service boundaries, sandbox design, trust model, delivery order | Drafted, review pending. |
| 3 | 2026-12-29 | Product spec (`docs/SPEC.md`) | Gemini | Write the spec from a brief with fixed architecture decisions and a precise detection contract | Delivered: 11 finding types with exact rules, API, UI and evaluation method. |
| 4 | 2026-12-29 | Workspace scaffold, CI, AGENTS.md (PR 1) | Claude | Set up the uv workspace, strict checks, history secret scan, agent rules | Opened. First review requested changes. |
| 5 | 2026-12-29 | Review of PR 1 | GPT | Look for CI that checks nothing, supply-chain gaps, contradictory rules | Changes requested, 4 findings: dangling console script (high), gitleaks checksum not independently pinned, docs referenced before they exist, coverage could miss unimported modules. |
| 6 | 2026-12-29 | Fixes for PR 1 | Claude | Address the review | Fixed three in code. The missing docs arrive with the M0 docs pull request. Sent back to GPT for re-review. |
| 7 | 2026-12-29 | Re-review of PR 1 | GPT | Confirm each fix and CI on the new head | Approved. Merged by Claude. |
| 8 | 2026-12-29 | Architecture review of the spec | Claude | Read the draft against ARCHITECTURE.md and look for rules two engineers could read differently | Seven amendments, listed with reasons in SPEC.md section 13. |
| 9 | 2026-12-29 | Review of PR 2, spec and architecture | GPT | Find rules two engineers could implement differently, contradictions, and weak points in the sandbox | Changes requested: 12 blocking, 3 non-blocking. Included a real isolation gap: a compromised parser job could read other queued uploads. |
| 10 | 2026-12-29 | Revision after the review | Claude | Fold the findings into SPEC, ARCHITECTURE and AGENTS.md | 12 points accepted as proposed or nearly so, 3 resolved differently (below). The first push was incomplete: an edit script failed partway and the commit still went out with only SPEC.md changed. A re-review had already started on it and was cancelled. Corrected in the next commit. |
| 11 | 2026-12-29 | Re-review of PR 2 | GPT | Judge the revision, including the three points resolved differently | Changes requested, 2 blocking. A forked job would inherit the server's memory with the previous result in it, and two more full-table cases could invent findings. The DELETE decision was accepted. |
| 12 | 2026-12-29 | Second revision | Claude | Close both gaps | Accepted in full: clean `exec` per job, seccomp filter, verified cleanup, per-connection TCP state, tighter DNS rule, aggregate limits. Sent back to GPT. |
| 13 | 2026-12-29 | Third review of PR 2 | GPT | Check the two remaining blockers | Isolation resolved. One DNS overflow case still open. Also reported that the CI secret scan was failing, which Claude had not noticed on this pull request. |
| 14 | 2026-12-29 | Third revision | Claude | Fix the DNS case and the scan | DNS detector now stops at the first lost query. The scan hit was an invented sample token in the spec: replaced with a placeholder, and that single historical match is listed in `.gitleaksignore`. |
| 15 | 2026-12-29 | Fourth review of PR 2 | GPT | Check the last fix and the scan exception | Approved with CI green. Merged by Claude. M0 complete. |
| 16 | 2026-12-29 | Engine type contract | Claude | Define the shared packet, finding, detector and limits types so tickets can run in parallel | Written with 9 tests. Sent to GPT for review. |
| 17 | 2026-12-29 | Review of PR 3 | GPT | Check that the types serve every detector and cannot carry credentials or payloads | Changes requested: the evidence type accepted raw `bytes`, because Python treats them as a sequence of integers. |
| 18 | 2026-12-29 | Fix for PR 3 | Claude | Close the hole | Concrete list and tuple types, plus a type test that fails if byte buffers are ever accepted again. |
| 19 | 2026-12-29 | Re-review of PR 3 | GPT | Prove the hole is closed and the type test would catch it coming back | Approved after restoring the old type and seeing the test fail. Merged by Claude. |
| 20 | 2026-12-29 | Capture generator framework | Claude | Seeded capture builder, scenario registry, scorer, address audit | Written from the spec only. Scenarios follow Gemini's test plan. |
| 21 | 2026-12-29 | Parser job sandbox (PR 4, draft) | Claude | Restrict a parser job to a short system call allowlist plus rlimits before it reads a capture | 40 probes passed on the CI Linux kernel. Claude then added control tests showing the same actions succeed without the sandbox. Sent to GPT for security review. |
| 22 | 2026-12-29 | Detectors for all 11 finding types (PR 5) | GPT | Implement SPEC section 6 and the overflow rules without seeing the capture generator or test plan | Delivered with 91 new tests, CI green. Review assigned to a separate Claude context that reports only its verdict to the orchestrating Claude, so the generator author stays blind to the detector code. |
| 23 | 2026-12-29 | Accuracy test plan (`docs/TEST_PLAN.md`) | Gemini | Catalogue of labelled scenarios with exact expected findings, written from the current spec | 111 scenarios covering every section 6 rule except two marked as uncovered, plus 8 remaining ambiguities that the scenarios avoid. |
| 24 | 2026-12-29 | Engine core (PR 6) | GPT | Reader, decoders, statistics, analysis pass, command line | Delivered with 51 tests, CI green. Review pending. |
| 25 | 2026-12-29 | Security review of PR 4 | GPT | Check the seccomp filter and its tests | Not done: the GPT account reached its workspace spend cap before the review started. |
| 26 | 2026-12-29 | Review of PR 5 (detectors) | Claude, separate context | Check every rule against the spec without telling the orchestrating Claude how the code works | Approved: 0 blocking, 5 non-blocking findings. |
| 27 | 2026-12-29 | Scenario implementation | Claude | Build all 111 scenarios from Gemini's plan and the spec | Done and committed before any detector was run on them and before the author read detector code or its review. |
| 28 | 2026-12-29 | Merge of PR 5 (detectors) | Claude | Merge after the separate-context approval | Merged. Its 5 non-blocking findings are open follow-ups. |
| 29 | 2026-12-29 | Review of PR 6 (engine core) | Claude | Read all source and tests, corrupt valid files, run the full pipeline | Approved: 0 blocking, 5 non-blocking. About 220,000 corrupted files raised only the documented errors. Merged. |
| 30 | 2026-12-29 | Review of PR 7 (capture generator) | Gemini | Judge every label against the spec alone | Approved: 0 blocking, 6 non-blocking. Gemini wrote its own decoder and evaluator and found no label mismatch in 888 split and 3,330 extra captures. Merged. |
| 31 | 2026-12-29 | First accuracy measurement (PR 9) | Claude | Score GPT's detectors against the labelled captures | Development and held-out splits both scored 100% (held-out: 360 of 360 findings, 0 false positives). Claude then injected 394 single faults into the detectors: the suite noticed 207. Both figures are published together. Sent to Gemini for review. |
| 32 | 2026-12-29 | Parser supervisor (PR 8, draft) | Claude | PID 1 server, job entry point, tests with hostile jobs | Three failed CI runs. Two were test mistakes. The third found a real bug: the capture descriptor reached the job twice, because Python's `recv_fds` ignores its flags. Fixed, 331 tests pass on CI. Not reviewed yet; waits for PR 4. |
| 33 | 2026-12-29 | Second request for the security review of PR 4 | GPT | Same brief as before | Sent. The run had not started when this row was written. |
| 34 | 2026-12-29 | Engine gaps and spec ambiguities (PR 10) | Claude | Fix the gaps found in the PR 6 review and settle the 8 ambiguities from Gemini's test plan | Three gaps fixed in GPT's code. Sent to Gemini for review. |
| 35 | 2026-12-29 | Review of PR 9 (accuracy) | Gemini | Recompute everything, judge the write-up, sort the undetected faults | Approved: 0 blocking, 3 non-blocking. Reproduced both figures. Of 187 undetected faults, 19 change nothing, 151 are outside the score by design, 17 are real gaps. Designed 11 scenarios for those. Merged. |
| 36 | 2026-12-29 | Scenarios for the gaps (PR 11) | Claude, design by Gemini | Implement the 11 scenarios and correct the write-up | The suite now notices 224 of 394 faults, and all 17 gaps are closed. Held-out score on 122 scenarios: 395 of 395, 0 false positives. Sent to Gemini for review. |
| 37 | 2026-12-29 | Review of PR 10 | Gemini | Check the fixes and whether the detectors match the settled rules | Changes requested, 1 blocking: Claude had written that all 8 rules matched the existing code. One did not, because the decoder dropped the source MAC when the second VLAN tag was cut off. Also 4 non-blocking. |
| 38 | 2026-12-29 | Fixes for PR 10 | Claude | Address the review | Accepted. Decoder fixed with a test, wrong statement corrected in SPEC and in this log, reader now also accepts a cut in a later section header. |
| 39 | 2026-12-29 | Re-review of PR 10 | Gemini | Check the VLAN fix at every captured length | Approved, no findings left. Merged. |
| 40 | 2026-12-29 | Review of PR 11 | Gemini | Decode the new scenarios without the engine, recompute all figures | Approved: 0 blocking, 2 non-blocking. 200 extra seeds per scenario broke no label. Merged. M2 complete. |
| 41 | 2026-12-29 | Worst-case memory test (PR 12) | Claude | Prove that full state tables fit the 1 GB limit | Reported a peak of 551 MB on CI as the worst case. |
| 42 | 2026-12-29 | Review of PR 12 | Gemini | Check every table's fill level and look for a worse capture | Changes requested, 3 blocking. Claude's capture left several tables empty because its resets were discarded early, and the test could not tell. Gemini built a capture that needed 915 MB. |
| 43 | 2026-12-29 | Fixes for PR 12 | Claude | Address the review | Rebuilt the capture along Gemini's lines and reproduced the problem (905 MB). Two limits lowered, the most severe findings are kept when capped, and the test now checks the fill level of 16 tables. New worst case on the development machine: 691 MB. |
| 44 | 2026-12-29 | Re-review of PR 12 | Gemini | Check the fixes and try to beat the new worst case | Not done: Gemini reached its usage quota partway and reported nothing. To be repeated after the reset. |
| 45 | 2026-12-29 | Security review of PR 4, second request | GPT | Same brief as before: look for ways out of the sandbox | Declined. GPT confirmed that CI passed and the Linux tests ran, but would not investigate escapes and gave no verdict. PR 4 stays unreviewed. |
| 46 | 2026-12-29 | Correctness review of PR 4 | GPT | Ordinary review of the module against its written design, without adversarial testing | Sent. The adversarial part is planned for Gemini. |
| 47 | 2026-12-29 | Backend ticket 1: API, storage, queue | GPT | Implement SPEC section 8 with Postgres, Redis and hostile upload handling | Sent. |
| 48 | 2026-12-29 | Correctness review of PR 4 (sandbox) | GPT | Compare the module with its written design; no adversarial testing, which GPT had declined earlier | CHANGES REQUESTED at dcff5ba. All 95 syscall numbers and the filter program were right. Two blocking points: the documented order of steps differed from the code, and a test could have signalled pytest itself. |
| 49 | 2026-12-29 | Fixes for PR 4 and three re-checks | Claude, reviewed by GPT | Resolve the findings | GPT rejected the first two rounds for good reasons: getppid is refused inside the sandbox, so probes aimed at the parent had no target, and wait() is refused too, so a delivered signal could have passed as denied. APPROVE at 5167c7e. |
| 50 | 2026-12-29 | Re-review of PR 12 (worst-case memory) | Gemini | Check the fixes, try again to exceed the measured peak | APPROVE. A second capture built to use more memory reached the same peak (701 MB on Windows). Noted that DNS names in the tool do not end in a reserved suffix; open. |
| 51 | 2026-12-29 | Security review of PR 4 | Gemini | Judge the sandbox as if the parser were fully compromised | APPROVE with five non-blocking points. Its main one, that a job needs no file access after its imports, was adopted in PR 8. Not adopted: SECCOMP_FILTER_FLAG_TSYNC, because each job is a fresh process that checks for threads first. |
| 52 | 2026-12-29 | Backend API, database, queue, uploads (PR 13) | GPT, reviewed by Claude | Implement ticket 1 of M3 | CHANGES REQUESTED once: the server listened on 127.0.0.1 only, unexpected errors left no log line, and uploads had no time limit. Fixed by GPT without disagreement. APPROVE at 3b18c6a, merged. |
| 53 | 2026-12-29 | Explanation layer (PR 14) | Claude | Strict result schema, pseudonymised prompts, three providers, rule-based text | Pull request open, review requested from GPT. No provider was called for real, because no API key is available. |
| 54 | 2026-12-29 | Tighter sandbox in PR 8 | Claude | Adopt Gemini's proposal | Parser jobs can no longer open or look up any file, sleep, or map executable memory. All 122 scenarios give the same result inside and outside the sandbox (CI). |

## Disagreements

| Date | Between | About | Resolution |
|---|---|---|---|
| 2026-12-29 | Gemini (spec), Claude (architecture) | The draft had the API check the parser socket and return filenames, and kept the raw capture until the job finished, including the LLM step. Claude's architecture gives the API no path to the parser, stores no filenames, and deletes the capture when parsing ends. | Architecture kept. Spec amended. |
| 2026-12-29 | Gemini (spec), Claude (architecture) | The draft cleared a DNS timeout only when a retry reused the same transaction id. Claude argued that resolvers usually retry with a new id, so lookups that succeeded would be reported as failures. | Rule changed: any answered retry within 10 seconds clears it. |
| 2026-12-29 | GPT (review), Claude (architecture) | How to stop one parser job reading another's capture. GPT proposed per-job namespaces and cgroups. Claude objected that creating them needs privileges the container should not have. | GPT's finding accepted, different fix: the parser loses its upload mount and receives one file descriptor. GPT then showed this was still incomplete (memory inherited across `fork`, reachable socket path), and Claude added a clean `exec` and a seccomp filter per job. |
| 2026-12-29 | GPT (review), Claude (architecture) | What to do when a detector's table fills. GPT: discard all its output. Claude: counted events did happen. | Only findings that lost state could have invented are discarded. GPT then found two more such cases, which were added. |
| 2026-12-29 | GPT (review), Claude (architecture) | Whether DELETE should wait for a running parse. | It returns at once. The row and file are gone, and the late result is discarded. |
