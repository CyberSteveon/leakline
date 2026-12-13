# Native detection evaluation

Run `cargo run --locked --manifest-path src-tauri/Cargo.toml --example detection_benchmark`.
The command reports aggregate counts, precision/recall per rule, and elapsed
time. Unexpected or missed matches cause a nonzero exit code, enforced in both
three-platform CI workflows. Matching uses rule ID and one-based line location.

## Direct rule checks

The 60-case synthetic development corpus covers Python, JavaScript, TypeScript,
Rust, PowerShell, JSON, YAML and environment files. Positives include direct,
quoted, typed and configuration assignments; negatives include references,
function calls, comparisons, type annotations, comments, empty values, booleans,
and placeholders. Private-key markers and AWS identifiers have separate controls.
Regression tests also check bounded output, cancellation and secret redaction.

These cases are authored and tuned alongside the implementation. They are not a
held-out evaluation and do not establish accuracy on real repositories or
superiority over another scanner. Per-rule sample sizes are uneven, especially
for private keys and AWS identifiers. Keep benchmark labels under review; grow
those classes before making quality claims. Precision/recall is `n/a` when its
denominator is zero.

## Repository checks

The same command then creates two disposable local trees and runs the production
`ScanEngine` with default limits. Each project has eight selected files with four
expected matches per rule. Labels live alongside the synthetic inputs in
`src-tauri/examples/detection_benchmark/repository.rs`. Checks include CRLF,
multiple matches on one line, environment references and lookalike identifiers.
The larger run repeats the project 100 times to exercise scale. Its 800 files
provide the same eight distinct inputs, so keep their scores separate.

Each tree also contains four files with synthetic markers under Git metadata,
a Python virtual environment, Node dependencies and an unsupported extension.
A scan issue, incomplete status, unexpected selection or processing count,
incorrect exclusion counts or out-of-scope finding invalidates the run.
Coverage checks use counts. The scanner does not return individual paths for
clean files. Findings must match relative path, rule and starting line, with
each label consumed once. Columns are outside this check.

Repository timings cover discovery through scan completion after target
validation. They exclude fixture setup, scoring and the desktop UI. The direct
checks run first and may warm regex caches. Compare repeated runs on the same
machine and build profile. Timing has no pass threshold.

## Independent evaluation

Next evaluation gates: independently label a separate corpus; preserve its
holdout status; assess false alarms on permissioned real repositories; compare
reference scanners only on equivalent file scopes and pinned rule versions.
Never commit real credentials to fixtures. Record counts rather than source
lines or matched values. Controlled performance and memory measurements and general language parsing
remain outside this small regression harness.
