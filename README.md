# Leakline

A desktop security scanner focused on local code repositories and script folders on Windows, macOS, and Linux. Leakline scans files locally for potential secrets and security issues.

Built with Tauri v2, Rust, and React.

See [CONTRIBUTING.md](CONTRIBUTING.md) for code conventions, formatting commands, and validation checks.

The direction is a native-first scanner with a reusable Rust core and optional
external integrations. See [the roadmap](docs/roadmap.md) for the plan, including
future reuse in a broader software stack and preparation for possible commercial
distribution. The project license remains undecided. See [release preparation](docs/release-preparation.md)
for preview packages, third-party inventory, and remaining release gates.

PowerShell scripts and configuration files can be scanned as ordinary local files. Leakline does not connect to or audit AD, SCCM, or SAP systems. Native checks are heuristics: review findings and scan coverage rather than treating a scan with no findings as proof that a repository is secure.

---

## Features

- **Native secret checks** for private key markers, AWS access key patterns, and generic secret assignments
- **Native-only preview** — Gitleaks/Semgrep execution and installation are disabled
- **File system scanning** with allowlist-based filtering, bounded native reads, and coverage reporting
- **Severity classification** — Minimal, Low, Medium, High, Critical
- **Sleek Security Dashboard** — Dark-themed React UI with real-time scan progress and native OS folder selection
- Fully local — no cloud dependency, no telemetry

---

## Tech Stack

| Layer | Technology |
|---|---|
| Desktop shell | Tauri v2 |
| Backend / scanning engine | Rust |
| Frontend | React + JavaScript |
| Secrets detection | Native Rust rules |
| External adapters | Disabled for this release |

---

## Prerequisites

To build and run Leakline from source, you will need:
- [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer
- [Node.js](https://nodejs.org/) 22.22.2+, 24.15.0+, or 26+

Gitleaks and Semgrep are disabled for this preview, including version probes and
installation. Previously installed binaries are not executed. Native scanning
needs neither tool. Re-enabling adapters requires verified installation, bounded
and cancellable processes, local trusted rules, and an explicit coverage contract.

---

## Getting Started

```bash
# Clone the repo
git clone https://github.com/CyberSteveon/leakline.git
cd leakline

# Install frontend dependencies
npm ci

# Run in development mode
npm run tauri dev
```

```powershell (windows)
# Clone the repo
git clone https://github.com/CyberSteveon/leakline.git
Set-Location leakline

# Install frontend dependencies
npm ci

# Run in development mode
npm run tauri dev
```

---

## How to Use

1. **Launch the App:** Open Leakline via `npm run tauri dev` or by launching the built executable.
2. **Check Scanner Availability:** The dashboard identifies this as a native-only release.
3. **Select a Target:** Click the **Choose folder** button to open your OS's native file picker and select the project directory you want to scan.
4. **Scan:** Click **Start Scan**. You will see real-time progress as Leakline discovers files and processes them.
5. **Review Results:** Review **Potential secrets** for matches requiring investigation, **File coverage** for scope and exclusions, and **Scan warnings & errors** for scanner limitations. Filter potential secrets by severity or search by path, rule, or detection name; report totals remain unchanged.

---

## Scan scope and limits

Scans cover one local directory, including eligible untracked files and `.env`
files; Git ignore rules do not hide files from the scanner. Nested `.git`, `.hg`,
`.svn`, `.venv`, `venv`, and `node_modules` directories are excluded. To inspect a
dependency directory, select it directly as the target. Exclusions are counted in
File coverage. Symlinks are not followed, and unsupported filesystem entries,
traversal errors, unreadable files, and invalid UTF-8 produce visible warnings or
errors. Common extensionless SSH private-key filenames are eligible.

Discovery and reads use the same open root directory handle. A scan is not an
atomic filesystem snapshot: files can change while scanning. Native reads are
bounded to 10 MiB per file and 1 GB total; discovery is bounded to 100,000 eligible
files, 1,000,000 filesystem entries, and 64 directory levels. Reports are capped
at 10,000 findings and issues, with incomplete coverage reported explicitly.

The three native rules identify private-key markers, AWS access-key identifiers,
and literal assignments to secret-related fields. They do not validate active
credentials or perform general vulnerability analysis. Generic detection expects
quoted literals in source code; supported configuration and shell formats also
accept bare values. Computed values, complex language syntax, encodings, and
obfuscated secrets may be missed. No values or source lines are retained in
findings. See [detection evaluation](docs/detection-evaluation.md) for evidence
and limitations.

## Project Structure

```text
leakline/
├── src/                  # React frontend
├── src/__tests__/        # Current dashboard lifecycle tests
├── src-tauri/
│   ├── src/
│   │   ├── scanner/      # Core scanning engine module
│   │   ├── commands.rs   # Tauri commands
│   │   ├── lib.rs        # App setup and routing
│   │   └── main.rs       # Entry point
│   ├── Cargo.toml
│   └── Cargo.lock
└── package.json
```

---

## Status

Experimental and under active development. The core scan flow exists, but native
detection quality still needs independent evaluation. Cross-platform tests and
packaging are separate from hands-on desktop acceptance tests. External adapters
remain disabled. See [the ordered roadmap](docs/roadmap.md) for
the next steps and completion criteria.

---

## Author

Steven — [github.com/CyberSteveon](https://github.com/CyberSteveon)
