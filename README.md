# Leakline

A desktop security scanner focused on local code repositories and script folders on Windows, macOS, and Linux. Leakline scans files locally for potential secrets and security issues.

Built with Tauri v2, Rust, and React.

See [CONTRIBUTING.md](CONTRIBUTING.md) for code conventions, formatting commands, and validation checks.

The direction is a native-first scanner with a reusable Rust core and optional
external integrations. See [the roadmap](docs/roadmap.md) for the plan, including
future reuse in a broader software stack and preparation for possible commercial
distribution. The project license remains undecided.

PowerShell scripts and configuration files can be scanned as ordinary local files. Leakline does not connect to or audit AD, SCCM, or SAP systems. Native checks are heuristics: review findings and scan coverage rather than treating a scan with no findings as proof that a repository is secure.

---

## Features

- **Optional scanner adapters** for Gitleaks and Semgrep; integration hardening remains in progress
- **Native secret checks** for private key markers, AWS access key patterns, and generic secret assignments
- **Dynamic Dependency Management** — one-click download/uninstall for third-party scanners (Gitleaks & Semgrep) directly from the UI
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
| Secrets detection | Gitleaks (Dynamically Managed) |
| Static analysis | Semgrep (Dynamically Managed) |

---

## Prerequisites

To build and run Leakline from source, you will need:
- [Rust](https://www.rust-lang.org/tools/install)
- [Node.js](https://nodejs.org/)

Gitleaks and Semgrep are optional. The current dependency manager uses the local
app data directory, but installation and executable validation are unfinished.
An installed indicator alone does not establish that an external scanner works.

---

## Getting Started

```bash
# Clone the repo
git clone https://github.com/CyberSteveon/leakline.git
cd leakline

# Install frontend dependencies
npm install

# Run in development mode
npm run tauri dev
```

```powershell (windows)
# Clone the repo
git clone https://github.com/CyberSteveon/leakline.git
Set-Location leakline

# Install frontend dependencies
npm install

# Run in development mode
npm run tauri dev
```

---

## How to Use

1. **Launch the App:** Open Leakline via `npm run tauri dev` or by launching the built executable.
2. **Manage Dependencies:** On the dashboard, you can optionally click **Install Missing** for Gitleaks and Semgrep to enable advanced static analysis and secrets detection. If you skip this, Leakline will gracefully fall back to its native Rust scanning engine.
3. **Select a Target:** Click the **Browse** button to open your OS's native file picker and select the project directory you want to scan.
4. **Scan:** Click **Start Scan**. You will see real-time progress as Leakline discovers files and processes them.
5. **Review Results:** Once complete, review the aggregated findings in the table, categorized by severity, to locate vulnerabilities and hardcoded secrets.

---

## Project Structure

```text
leakline/
├── src/                  # React frontend
├── __tests__/            # Frontend unit tests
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
detection quality, file safety, external scanner reliability, desktop packaging,
and UI testing still need work. See [the ordered roadmap](docs/roadmap.md) for
the next steps and completion criteria.

---

## Author

Steven — [github.com/CyberSteveon](https://github.com/CyberSteveon)
