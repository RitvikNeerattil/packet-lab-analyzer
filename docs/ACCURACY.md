# Detection accuracy

Measured on synthetic captures only. The numbers come from
[`accuracy/held-out.json`](accuracy/held-out.json). A test recomputes that file on
every CI run and fails if the engine scores anything else.

| | |
|---|---|
| Finding types | 11 |
| Scenarios | 111 |
| Held-out captures | 555 (5 random instances per scenario) |
| Captures that must produce no finding | 315 |
| Expected findings | 360 |
| True positives, false positives, false negatives | 360, 0, 0 |
| Precision, recall, F1 | 1.00, 1.00, 1.00 (also for each type) |

## What this does and does not show

A finding counts only if its type and its key (which host, flow or name) are exactly
right. The detectors were written by GPT, the test plan by Gemini, and the generator
and labels by Claude. All three worked from [`SPEC.md`](SPEC.md) without seeing each
other's code. The labels were committed before a detector ran on them. Gemini then
checked them with a second evaluator of its own.

So the score says that the detectors do what the specification says. **It does not
predict accuracy on real networks.** The traffic is generated from the same rules
that the detectors implement. Held-out captures differ from the development ones in
their random values, not in the kind of scenario. After the labels were frozen,
review comments changed the traffic of three scenarios but no label.

## Would the suite notice a wrong detector?

`tools/mutate_detectors.py` makes one small edit at a time to the detectors, for
example `<` to `<=` or 5 to 6, and scores the development captures again.

**207 of 394 edits (52.5%) lowered the score.** The rest did not. The score covers
only the type and key of a finding, so edits to severity thresholds, evidence and
state limits stay invisible here. Those are the job of the detector unit tests, which this
figure leaves out. Some unnoticed edits are real gaps in the scenarios, such as the
exact 5 s and 10 s limits for DNS timeouts.

## Reproduce

    uv run python -m packetlab_testgen.evaluate --split held-out --out docs/accuracy
    uv run python tools/mutate_detectors.py
