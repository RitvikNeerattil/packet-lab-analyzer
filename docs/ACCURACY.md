# Detection accuracy

Measured on synthetic captures only. The numbers come from
[`accuracy/held-out.json`](accuracy/held-out.json). A test recomputes that file on
every CI run and fails if the engine scores anything else.

| | |
|---|---|
| Finding types | 11 |
| Scenarios | 122 (3 of them combine several faults) |
| Held-out captures | 610 (5 random instances per scenario, about 40 packets each) |
| Captures that must produce no finding | 335 |
| Expected findings | 395 |
| True positives, false positives, false negatives | 395, 0, 0 |
| Precision, recall, F1 | 1.00, 1.00, 1.00 (also for each type) |
| Development captures, for comparison | 366, with the same scores |

## What this does and does not show

A finding counts only if its type and its key (which host, flow or name) are exactly
right. The detectors were written by GPT, the test plan by Gemini, and the generator
and labels by Claude. All three worked from [`SPEC.md`](SPEC.md) without seeing each
other's code. The labels were committed before a detector ran on them. Gemini then
checked them with a second evaluator of its own.

So the score says that the detectors do what the specification says. **It does not
predict accuracy on real networks.** The traffic is generated from the same rules
that the detectors implement. Held-out captures differ from the development ones in
their random values, not in the kind of scenario. A capture on which the engine
reports a state limit fails the run instead of being scored.

Two later changes weaken the separation a little. Review comments changed the traffic
of three scenarios, but no label. And 11 of the 122 scenarios were added after the
detectors were known to pass the first 111, to close the gaps described below. The
first run, on 111 scenarios, scored 360, 0, 0.

## Would the suite notice a wrong detector?

`tools/mutate_detectors.py` makes one small edit at a time to the detector modules,
for example `<` to `<=` or 5 to 6, and runs the development captures again.

| | First version | With 11 more scenarios |
|---|---|---|
| Edits made | 394 | 394 |
| Noticed | 207 (52.5%) | 224 (56.9%) |
| of these, wrong findings | 161 | 176 |
| of these, detector crashed | 46 | 48 |

Gemini went through the 187 edits that the first version missed: 19 do not change
the behaviour, 151 change only what this score leaves out by design (severity,
evidence, titles, behaviour at state limits), and 17 were real gaps. The 11 added
scenarios close all 17. The detector unit tests cover severity, evidence and limits,
but how many of the 151 edits they notice has not been measured. The tool does not edit
the reader, the decoders or the statistics.

## Reproduce

    uv run python -m packetlab_testgen.evaluate --split held-out --out docs/accuracy
    uv run python tools/mutate_detectors.py
