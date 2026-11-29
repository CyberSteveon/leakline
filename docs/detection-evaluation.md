# Native detection evaluation

Run `cargo run --locked --manifest-path src-tauri/Cargo.toml --example detection_benchmark`.
The command prints only aggregate counts, precision/recall per rule, and elapsed
time. Unexpected or missed matches cause a nonzero exit code, enforced in both
three-platform CI workflows. Matching uses rule ID and one-based line location.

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

Next evaluation gates: independently label a separate corpus; preserve its
holdout status; assess false alarms on permissioned real repositories; compare
reference scanners only on equivalent file scopes and pinned rule versions.
Never commit real credentials to fixtures. Record counts rather than source
lines or matched values. Runtime/memory benchmarking and general language parsing
remain outside this small regression harness.
