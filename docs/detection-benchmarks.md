# Detection benchmarks

Run the native development benchmark without external scanners:

```sh
cargo run --locked --manifest-path src-tauri/Cargo.toml --example detection_benchmark
```

The corpus contains only synthetic values and explicit rule/line expectations.
Private-key labels describe marker detection, not validation of a usable key.
An unmatched finding is a false positive; an unmatched expectation is a false
negative. Matching consumes an expectation, so duplicate findings are penalized.
Undefined precision or recall is printed as `n/a`, not a perfect score. Rule
execution failures abort evaluation instead of being counted as clean scans.
Output contains counts and rule IDs, not source text. The first timing covers direct rule checks.
The following [repository checks](detection-evaluation.md#repository-checks)
include discovery and report separate scores for each tree size.

## Evaluation integrity

Initial native baseline (parent commit `066e5d7`, development corpus):

| Rule | True positives | False positives | False negatives |
| --- | --- | --- | --- |
| AWS access key | 1 | 1 | 0 |
| Private key marker | 1 | 0 | 0 |
| Generic secret assignment | 2 | 1 | 3 |

These counts are a development baseline, not an independent quality rating.

After the first rule-quality pass, the same development set reports AWS 1/0/0,
private-key markers 1/0/0, and generic assignments 5/0/0 (TP/FP/FN). Rules were
developed against these examples, so these results demonstrate regression fixes
only. They are not a held-out score or a comparison with Gitleaks/Semgrep.

These initial AI-authored development labels require independent human review.
This corpus is intentionally visible during rule development and must never be
described as held-out or independent evidence of superiority. Have a separate
reviewer prepare a frozen evaluation corpus before making comparative claims.
Record fixture provenance, reviewer, scope, and expected locations. Use synthetic
credentials rather than collecting real leaked secrets.

For external comparisons, record the exact scanner version, rule set and license,
configuration, file exclusions, machine, and commit. Use working-tree scope for
all tools. Independently adjudicate disagreements; do not use another scanner's
output as ground truth. Keep those tools optional and run them locally.

Before release, extend measurements to end-to-end coverage, peak memory, multiple
representative repositories, and Windows/macOS/Linux. Do not infer memory bounds
or repository-scale performance from these twelve short strings.
