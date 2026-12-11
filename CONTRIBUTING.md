# Code conventions

Keep changes focused and preserve behavior during readability refactors.

- Use rustfmt for Rust and Prettier for JavaScript, JSX, CSS, HTML, JSON, and YAML.
  Run `npm run format` before review and `npm run format:check` to verify formatting.
- Use descriptive names for scan results, rule matches, paths, and units. Keep IPC
  field names compatible with the frontend.
- Prefer straightforward control flow and small functions with a clear purpose.
  Introduce helpers or components when they remove meaningful duplication or
  isolate a responsibility, rather than merely moving code between files.
- Explain intent, constraints, and security decisions in comments. Avoid comments
  that restate the code or claim unfinished behavior is complete.
- Never put matched secrets or source lines in findings or logs. Keep scanner
  failures separate from findings and preserve coverage reporting.

Before submitting changes, run:

```sh
npm run format:check
npm run lint
npm run build
npm test
cargo check --locked --manifest-path src-tauri/Cargo.toml
cargo clippy --locked --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path src-tauri/Cargo.toml --all-targets
python3 scripts/test_dependency_inventory.py
git diff --check
```

The desktop lifecycle tests mock Tauri IPC and run in jsdom. They exercise UI
outcomes and cancellation without requiring a native window. Rust tests and
packaged desktop smoke tests cover different layers.

## Local files and test fixtures

Environment files such as `.env` and `.env.production` are ignored at any depth.
Sanitized `.env.example`, `.env.*.example`, `.env.sample`, and `.env.template`
files may be committed; these names do not make their contents safe automatically.
For synthetic fixtures that require an ignored filename, add a narrowly scoped
exception in the fixture directory's `.gitignore` and review the contents.

Keep manually generated scan reports in the root `.scan-reports/` directory and
local credentials or private keys in the root `.local-secrets/` directory. Both
are ignored. These are developer conventions, not application storage settings.
We intentionally do not ignore every JSON, PEM, or key file, because those can
be legitimate source files or synthetic scanner fixtures.

Keep `package-lock.json` and `src-tauri/Cargo.lock` tracked. Git ignore rules do
not remove files already committed, and they do not control Leakline's file
discovery: an ignored environment file can still need scanning for secrets.

For preview packages and dependency review, see [release preparation](docs/release-preparation.md).

## Architecture boundaries

- Keep Tauri transport in `commands.rs` and `src/scanClient.js`.
- Keep job admission/retention in `ScanManager`; put synchronous filesystem/rule
  execution in `ScanEngine`. Inject native rules when testing execution failures.
- Add built-in detection behavior in `scanner/native/builtins.rs`, using the
  location-only contract in `native/rule.rs`. Keep normalization centralized.
- Test UI session ownership with a fake client through `useScan`; keep presentation
  in `App` and the result view components.
- Changes to IPC models must pass the shared fixture tests in
  `src-tauri/tests/scan_contract.rs` and `src/__tests__/scanContract.test.jsx`.
- Keep partial/cancelled/failed results distinguishable. Worker unwinding and
  abandoned UI sessions must release job capacity without pretending a scan succeeded.
