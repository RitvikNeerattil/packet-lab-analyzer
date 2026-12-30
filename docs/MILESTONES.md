# Milestone plan

Every milestone ends with a pull request into `main` that a different model from the
author has reviewed, green CI, and a push. Who did what is in
[ORCHESTRATION.md](../ORCHESTRATION.md).

| # | Milestone | Done when |
|---|---|---|
| M0 | Spec, architecture, plan | Documents cross-reviewed and merged |
| M1 | Engine core and synthetic data: reader, decoders, stats, pcap generator with ground truth, CI | A generated capture produces correct protocol, talker, conversation and timeline output; lint, types and tests run in CI |
| M2 | Detections and accuracy suite | All finding types implemented; precision and recall measured on held-out seeds and written to a report by the test suite |
| M3 | Backend and sandbox: API, storage, queue, parser server, retention | Upload to stored result works in CI against real Postgres and Redis; limits and deletion are tested |
| M4 | Explanation layer | Rule-based text for every finding type; three providers behind one interface; pseudonymisation, cache and fallback tested without network access |
| M5 | Frontend | Upload, live status, results, demos, delete; responsive from 360 px; accessibility checks pass |
| M6 | Compose and end-to-end | `docker compose up` from a clean clone passes a browser test in CI, including checks that the sandbox really is isolated; screenshots come from that run |
| M7 | Documentation and release | README, deployment guide, changelog, resume notes with measured numbers only |
| M8 | Pre-public audit, then stop | `PUBLIC_RELEASE_CHECKLIST.md` complete, findings fixed. The repository has been public since 2026-12-29, on the user's decision |

## Independence rule for the accuracy suite

Accuracy numbers mean little if one author writes both the detectors and the test
data, because the same misunderstanding lands on both sides. Here the detectors and
the labelled capture generator are written by **different models**, each working from
SPEC.md without seeing the other's code. Disagreements are settled against the spec
and logged.

## Environment constraint

The development machine has no Docker. Container behaviour is therefore verified on
GitHub Actions Linux runners from a clean checkout, not locally.
