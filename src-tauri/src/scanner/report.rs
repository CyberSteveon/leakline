use super::limits::ScanLimits;
use super::models::{
    CoverageSummary, Finding, IssueSeverity, IssueStage, ScanIssue, ScanResult, ScanStarted,
    ScanStatus, ScanSummary, ScannerRunSummary, Severity,
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn remaining_limits(limits: ScanLimits, findings: usize, issues: usize) -> ScanLimits {
    ScanLimits {
        max_findings: limits.max_findings.saturating_sub(findings),
        max_issues: limits.max_issues.saturating_sub(issues),
        ..limits
    }
}

/// One additional diagnostic slot explains truncation. Discovery and evaluation
/// share that slot, rather than adding another marker at each stage.
pub(super) fn push_limit_issue(issues: &mut Vec<ScanIssue>, limits: ScanLimits, issue: ScanIssue) {
    if issues.len() <= limits.max_issues {
        issues.push(issue);
    }
}

pub(super) fn summarize(findings: &[Finding]) -> ScanSummary {
    let mut summary = ScanSummary {
        finding_count: findings.len() as u64,
        ..Default::default()
    };
    for finding in findings {
        match finding.severity {
            Severity::Minimal => summary.minimal_count += 1,
            Severity::Low => summary.low_count += 1,
            Severity::Medium => summary.medium_count += 1,
            Severity::High => summary.high_count += 1,
            Severity::Critical => summary.critical_count += 1,
        }
    }
    summary
}

pub(super) fn native_status(
    cancelled: bool,
    limited: bool,
    coverage: &CoverageSummary,
    issue_count: usize,
) -> ScanStatus {
    if cancelled {
        ScanStatus::Cancelled
    } else if limited
        || coverage.native_processed_files < coverage.selected_files
        || coverage.skipped_oversized > 0
        || coverage.traversal_errors > 0
        || coverage.candidate_limit_reached
        || coverage.resource_limit_reached
    {
        ScanStatus::Partial
    } else if issue_count > 0 {
        ScanStatus::CompletedWithIssues
    } else {
        ScanStatus::Completed
    }
}

pub(super) fn status(
    cancelled: bool,
    coverage: &CoverageSummary,
    runs: &[ScannerRunSummary],
    issue_count: usize,
) -> ScanStatus {
    if cancelled {
        ScanStatus::Cancelled
    } else if coverage.native_processed_files == 0
        && runs
            .iter()
            .filter(|run| run.scanner_id != "native")
            .all(|run| run.status == ScanStatus::Failed)
        && (coverage.traversal_errors > 0 || coverage.unreadable_files > 0)
    {
        ScanStatus::Failed
    } else if coverage.resource_limit_reached
        || runs
            .iter()
            .any(|run| matches!(run.status, ScanStatus::Partial | ScanStatus::Failed))
    {
        ScanStatus::Partial
    } else if issue_count == 0 {
        ScanStatus::Completed
    } else {
        ScanStatus::CompletedWithIssues
    }
}

pub(super) fn worker_failed(started: &ScanStarted, started_at: &str) -> ScanResult {
    let timestamp = now_rfc3339();
    ScanResult {
        scan_id: started.scan_id,
        target: started.target.clone(),
        status: ScanStatus::Failed,
        started_at: started_at.to_owned(),
        finished_at: Some(timestamp),
        summary: ScanSummary::default(),
        coverage: CoverageSummary::default(),
        scanner_runs: Vec::new(),
        findings: Vec::new(),
        issues: vec![ScanIssue {
            issue_id: "result:worker_failed".into(),
            stage: IssueStage::Result,
            code: "worker_failed".into(),
            severity: IssueSeverity::Error,
            message: "The scan worker stopped unexpectedly. No reliable conclusion is available."
                .into(),
            relative_path: None,
            scanner_id: None,
        }],
    }
}

/// Never expose subprocess stderr, source snippets, or report contents in diagnostics.
pub(super) fn issue(stage: IssueStage, code: &str, message: &str) -> ScanIssue {
    let scanner = match stage {
        IssueStage::Gitleaks => "gitleaks",
        IssueStage::Semgrep => "semgrep",
        _ => unreachable!("external scanner stage"),
    };
    ScanIssue {
        issue_id: format!("{scanner}-{code}"),
        stage,
        code: code.into(),
        severity: IssueSeverity::Error,
        message: message.into(),
        scanner_id: Some(scanner.into()),
        relative_path: None,
    }
}

pub(super) fn now_rfc3339() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut seconds = now;
    let days = seconds / 86400;
    seconds %= 86400;
    let hours = seconds / 3600;
    seconds %= 3600;
    let minutes = seconds / 60;
    let seconds = seconds % 60;

    let mut year = 1970;
    let mut days_remaining = days;
    loop {
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let days_in_year = if is_leap { 366 } else { 365 };
        if days_remaining >= days_in_year {
            days_remaining -= days_in_year;
            year += 1;
        } else {
            break;
        }
    }

    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let month_days = [
        31,
        if is_leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1;
    for days_in_month in month_days {
        if days_remaining >= days_in_month {
            days_remaining -= days_in_month;
            month += 1;
        } else {
            break;
        }
    }
    let day = days_remaining + 1;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_precedence_preserves_failure_partial_and_cancelled_states() {
        for (processed, unreadable, limited, cancelled, expected) in [
            (0, 0, false, false, ScanStatus::Completed),
            (0, 1, false, false, ScanStatus::Failed),
            (1, 1, false, false, ScanStatus::Partial),
            (0, 0, true, false, ScanStatus::Partial),
            (0, 1, true, true, ScanStatus::Cancelled),
        ] {
            let coverage = CoverageSummary {
                native_processed_files: processed,
                selected_files: processed + unreadable,
                unreadable_files: unreadable,
                resource_limit_reached: limited,
                ..Default::default()
            };
            let run = ScannerRunSummary {
                scanner_id: "native".into(),
                status: native_status(cancelled, limited, &coverage, unreadable as usize),
                findings_count: 0,
                issues_count: unreadable,
                duration_ms: 0,
            };
            assert_eq!(
                status(cancelled, &coverage, &[run], unreadable as usize),
                expected
            );
        }
    }

    #[test]
    fn budgets_saturate_and_share_one_terminal_diagnostic_slot() {
        let limits = ScanLimits {
            max_findings: 1,
            max_issues: 1,
            ..Default::default()
        };
        let remaining = remaining_limits(limits, 2, 2);
        assert_eq!(remaining.max_findings, 0);
        assert_eq!(remaining.max_issues, 0);
        let diagnostic = issue(IssueStage::Gitleaks, "fixture", "Synthetic issue.");
        let mut issues = vec![diagnostic.clone()];
        push_limit_issue(&mut issues, limits, diagnostic.clone());
        push_limit_issue(&mut issues, limits, diagnostic);
        assert_eq!(issues.len(), 2);
    }
}
