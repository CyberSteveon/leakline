# Native-only preview release preparation

This is a testable preview, not a production release or a grant of commercial
rights. Leakline's project license remains undecided. No LICENSE file is added,
no public release is published, and no signing credentials are configured.

## Build and inspect

Use Rust 1.88 or newer and Node 22.22.2+, 24.15.0+, or 26+. The declared Rust floor
comes from the locked dependencies; testing the minimum compiler is still a
release check. Local validation used Rust 1.98 and Node 24.15.0. Platform build
prerequisites are documented by [Tauri](https://v2.tauri.app/start/prerequisites/).

```sh
npm ci
python3 scripts/test_dependency_inventory.py
python3 scripts/dependency_inventory.py
# macOS .app preview (substitute nsis on Windows or deb on Linux)
npm run tauri build -- --debug --bundles app --config src-tauri/tauri.preview.conf.json
```

On Windows use `python` instead of `python3`. The inventory command may fetch
locked Cargo source packages for other platforms. It does not scan user files
or send repository contents to a service. Native scans do not need network access.

The `Native preview packages` workflow builds a macOS app, Windows NSIS installer,
and Ubuntu DEB. It stores seven-day test artifacts, without creating a GitHub
release or tag. The tar archive preserves bundle permissions. These are debug,
unsigned and unnotarized test packages, not production installers. Do not distribute
them as a finished product. Download and inspect only artifacts for the reviewed
commit. Build success alone does not verify installation, UI behavior, or uninstall.
See [Tauri distribution](https://v2.tauri.app/distribute/) and
[GitHub workflow artifacts](https://docs.github.com/en/actions/tutorials/store-and-share-data).

## Dependency and rule review

`release-metadata/dependency-inventory.json` records exact locked versions,
license declarations, source locations, lock hashes, and hashes of collected
notice files. `THIRD_PARTY_NOTICES.txt` collects available texts unchanged, with
explicit markers for missing notices. Preview packages include both files.
Generated output is ignored by Git; regenerate after lock changes.

This deliberately broad inventory includes development tools, platform-specific
packages, and optional packages not installed on the host. It is not a precise
list of code shipped in each binary. Absent optional npm packages remain gaps;
combine inventories from all three runners when reviewing a release. Some crates
omit license files from published archives. Their exact upstream revisions need
manual review; a license label alone is not a substitute for required notices.
The script does not determine license compatibility, choose dual-license options,
or fulfill source-delivery obligations automatically. System libraries, fonts,
icons, and toolchain/runtime components also need review outside this inventory.

Current native rules are implemented in `scanner/native/builtins.rs`, with synthetic
fixtures in this repository. No Gitleaks/Semgrep binary or external rule pack is
bundled. Their execution, version probes, and downloads are disabled. Re-enable
only after separate scope/privacy/process/installation and license review.

## Desktop acceptance checks

Run these on each packaged platform; record commit, OS/architecture, outcome,
and any issue without copying secrets into screenshots or logs.

- Launch the packaged app and confirm the native-only availability message.
- Browse to a disposable folder with synthetic `.env` assignments and confirm
  findings, relative paths, line locations, and no raw values in the report.
- Scan a clean supported text file and an empty directory; scope the conclusion
  to checks that ran. A file target must be rejected.
- Scan invalid UTF-8, oversized files, denied paths, and symlinks where supported;
  verify visible issues/coverage and no clean conclusion for failed coverage.
- Cancel a large scan, then run another. Confirm the UI stays responsive and
  cancellation does not masquerade as a completed empty scan.
- Inspect package installation/uninstallation and platform launch warnings.

## Remaining release gates

- User decision on the project license; exact third-party notice/rights review.
- Independent review of benchmark labels and a separate held-out evaluation set.
- Packaged interactive acceptance on Windows and Linux as well as macOS.
- Signing/notarization and production packaging policy, if distributing publicly.
- Minimum supported Rust/OS versions and both intended CPU architectures tested.

Do not infer these gates are satisfied from green CI or the small development
corpus. They require evidence or an explicit product decision.

## Recorded local evidence

The native-only preview passed local formatting, ESLint, production frontend
build, 30 Rust unit tests, two benchmark-harness tests, ten Vitest tests, four
outcome tests, and three inventory-tool tests. The macOS debug `.app` bundle
built with inventory resources included. A desktop automation attach timed out,
so interactive packaged-app acceptance is **not verified** here.

A previous inventory collected 783 locked dependency records (528 Cargo, 255 npm).
98 records lack a declaration or collected notice text, including 34 npm packages
not installed on this host. These counts describe this lock revision and host,
not unresolved legal obligations or the number of libraries shipped in a binary.

## Current review pass

The preview workflow now runs on main, codex branches, pull requests, and manual
dispatch. It tests before packaging and includes the detection regression gate.
Artifacts remain unsigned debug previews, retained for seven days; no public
release is created. Licensing remains undecided and adapters remain disabled.

This update adds the Gilded Afterdark UI and native app icons, explicit Potential
secrets / File coverage / Scan warnings & errors labels, severity and metadata
filters, capability-rooted discovery, bounded traversal, special-entry warnings,
and extensionless SSH key coverage. The development benchmark now has 60 cases.

Record CI run links and reviewed commit SHAs when the branches are pushed. Do
not substitute a successful package build for interactive installation and scan
acceptance on Windows/macOS/Linux. The earlier evidence above is historical;
current validation results belong to the reviewed revision.
