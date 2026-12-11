//! Disabled external scanner compatibility. No executable is launched here.
use super::models::{IssueStage, ScanIssue, ScanResult, ScanStatus, ScannerRunSummary};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Optional scanner locations supplied by the application, never resolved by the core.
#[derive(Default)]
pub struct ExternalScanners {
    pub gitleaks: Option<PathBuf>,
    pub semgrep: Option<PathBuf>,
    pub issues: Vec<ScanIssue>,
}

pub(super) fn append_disabled_scanners(
    result: &mut ScanResult,
    external: ExternalScanners,
    cancellation: &AtomicBool,
    limits: super::limits::ScanLimits,
) {
    for issue in external.issues {
        if result.issues.len() >= limits.max_issues {
            result.coverage.resource_limit_reached = true;
            break;
        }
        result.issues.push(issue);
    }
    for (configured, scanner_id, stage, message) in [
        (
            external.gitleaks.is_some(),
            "gitleaks",
            IssueStage::Gitleaks,
            "Gitleaks is disabled in this native-only release.",
        ),
        (
            external.semgrep.is_some(),
            "semgrep",
            IssueStage::Semgrep,
            "Semgrep is disabled in this native-only release.",
        ),
    ] {
        if configured && !cancellation.load(Ordering::Relaxed) {
            if result.issues.len() < limits.max_issues {
                result
                    .issues
                    .push(super::report::issue(stage, "adapter_disabled", message));
            } else {
                result.coverage.resource_limit_reached = true;
            }
            result.scanner_runs.push(ScannerRunSummary {
                scanner_id: scanner_id.into(),
                status: ScanStatus::Failed,
                findings_count: 0,
                issues_count: 1,
                duration_ms: 0,
            });
        }
    }
}
