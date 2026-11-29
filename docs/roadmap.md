# Leakline roadmap

## Product direction

Build a local-first secret scanner for code repositories and script folders on
Windows, macOS, and Linux. Provide a useful native Rust engine, with optional
external adapters. Keep the core reusable within a future software stack while
retaining the option to commercialize later. Commercialization is not required
for the project to succeed.

Keep runtime detection deterministic and local. AI can help develop rules and
tests, but generated labels need independent review. No target content should
be sent to AI services by the application.

## Current foundation

- Modular Rust backend, structured findings and issues, in-memory results.
- Directory discovery, VCS exclusions, native read limits, coverage reporting.
- React scan controls and results with explicit incomplete outcomes.
- Three basic native heuristics; these are not a mature detection library.
- External adapter parsers retained for future work; execution and installation
  disabled for the native-only preview.
- Cross-platform CI, formatting, lint, and unit tests.
- Repository ignore improvements committed on `codex/repository-hygiene`.

Passing checks does not establish production readiness or detection superiority.

## Ordered work

Keep each implementation task on a focused branch. Larger phases can require
multiple independently reviewable changes.

1. **Finish repository hygiene and document direction.** Review and land the
   ignore rules and this roadmap. Preserve sanitized examples, synthetic
   fixtures, and lockfiles. No public license is selected in this update.
2. **Make the development baseline reliable.** Align Tauri Rust and JavaScript
   versions. Verify an ordinary desktop build without a mismatch override, then
   smoke-test the native-only scan flow. Remove the installer’s dummy-success
   behavior and report unavailable or broken tools honestly; defer a full
   installer redesign until the adapters are prioritized.
3. **Establish detection benchmarks before expanding rules.** Build a small
   local harness and reviewed synthetic positive/negative corpus. Record the
   current native baseline. Separate development fixtures from held-out
   evaluation, pin reference scanners/configurations, and compare equivalent
   file scope. Measure precision, recall by secret type, false alarms, location
   accuracy, coverage, runtime, and memory. Reference tools are not ground truth.
   Keep any external comparison runs optional and separate from native CI.
4. **Harden the scanning core.** Address file replacement/symlink races, bound
   findings/issues/result retention, and test cancellation and resource limits.
   Review generated-directory exclusions explicitly without silently skipping
   files. Remove Tauri-specific tool lookup from the manager so the core can run
   without a desktop host. Add failure-path and cross-platform integration tests.
5. **Improve native detection incrementally.** Start with token validation,
   assignment syntax, private-key recognition, and false-positive controls.
   Require benchmark evidence and regression fixtures for each rule change.
   Make only scoped quality claims supported by held-out results.
6. **Finish the desktop experience and optional adapters.** Replace obsolete UI
   tests with current scan lifecycle tests. Adapters are disabled for the first release by product decision. Before
   re-enabling them, enforce local
   configuration, process timeout/cancellation, bounded output, safe normalization,
   and verified installation. Keep native scanning available without them.
7. **Prepare a distributable release.** Validate desktop packages on all three
   platforms, correct documentation, inventory exact dependency and rule licenses,
   supply required notices, and choose a deliberate project license. Review
   commercial redistribution/service rights before any commercial offering.

## Implementation progress

- Repository hygiene, compatible desktop baseline, development benchmark harness,
  native quality improvements, bounded result retention, safe file opens, and
  bounded/cancellable native rule emission are implemented on focused branches.
- Current desktop lifecycle tests run in CI. A Windows test cleanup failure caused
  by an open directory handle was corrected; the follow-up three-platform run passed.
- Optional adapter execution, probing, and installation are disabled for this
  preview by product decision. Full adapter hardening is deferred, not complete.
- Preview package automation and dependency inventory tooling are provided.
  See [release preparation](release-preparation.md) for commands and open gates.
- Independent benchmark review, held-out evaluation, full platform/architecture
  acceptance, notice review, signing, and a project-license decision remain open.

## Deferred

AD/SCCM/SAP-specific audits, broad language-aware analysis, remote scanning,
persistent history, export, cloud services, accounts, payments, and licensing
enforcement are outside the immediate scope. A CLI or separate core crate should
follow an actual integration need rather than being built speculatively.

## Current implementation round

- Gilded Afterdark UI, native icons, explicit result terminology, severity filter,
  and path/rule/detection search are implemented with frontend regression tests.
- Discovery and file reads share the validated directory capability. Root-path
  replacement has an end-to-end regression. Depth/entry limits and unsupported
  filesystem entries are reported; common extensionless SSH keys are included.
- The native benchmark contains 60 synthetic development cases and fails CI on
  unexpected or missed matches. This is a regression gate, not independent
  accuracy evidence. See [evaluation](detection-evaluation.md).
- Preview packages are built by the three-platform workflow for review branches
  and PRs. Interactive platform acceptance, held-out evaluation, signing, notice
  review, and the undecided project license remain explicit release gates.
