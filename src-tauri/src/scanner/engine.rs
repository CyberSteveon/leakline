//! Synchronous native scan execution, independent of job storage and Tauri.
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::limits::ScanLimits;
use super::models::{
    CoverageSummary, IssueSeverity, IssueStage, ScanCompleted, ScanIssue, ScanPhase, ScanProgress,
    ScanResult, ScannerRunSummary,
};
use super::native::{NativeScanner, RuleFile};
use super::target::ValidatedTarget;
use super::{discovery, report};

pub trait ScanObserver: Send + Sync {
    fn progress(&self, progress: ScanProgress);
    fn completed(&self, completed: ScanCompleted);
}

#[derive(Debug, Default)]
pub struct NoopScanObserver;

impl ScanObserver for NoopScanObserver {
    fn progress(&self, _: ScanProgress) {}

    fn completed(&self, _: ScanCompleted) {}
}

pub struct ScanEngine {
    scanner: NativeScanner,
    limits: ScanLimits,
}

impl ScanEngine {
    pub fn new(scanner: NativeScanner, limits: ScanLimits) -> Self {
        Self { scanner, limits }
    }

    pub fn scan(
        &self,
        scan_id: u64,
        target: &ValidatedTarget,
        cancellation: &AtomicBool,
        observer: &dyn ScanObserver,
    ) -> ScanResult {
        let limits = self.limits;
        let native_scanner = &self.scanner;
        let started_at = report::now_rfc3339();
        observer.progress(progress_for(
            scan_id,
            ScanPhase::Queued,
            &CoverageSummary::default(),
            0,
            0,
            0,
        ));
        observer.progress(progress_for(
            scan_id,
            ScanPhase::Discovering,
            &CoverageSummary::default(),
            0,
            0,
            0,
        ));

        let mut outcome = discovery::discover_open_root(
            &target.canonical_path,
            &target.root,
            limits,
            cancellation,
            |coverage| {
                observer.progress(progress_for(
                    scan_id,
                    ScanPhase::Discovering,
                    coverage,
                    0,
                    0,
                    0,
                ));
            },
        );

        let mut findings = Vec::new();
        let mut total_bytes_read = 0;
        let mut processed_files = 0;
        let mut next_finding_id = 0;

        observer.progress(progress_for(
            scan_id,
            ScanPhase::ScanningNative,
            &outcome.coverage,
            processed_files,
            outcome.issues.len() as u64,
            findings.len() as u64,
        ));

        let native_started = Instant::now();
        let discovery_issue_count = outcome.issues.len();
        let mut limit_reached = false;

        for file in &outcome.files {
            if findings.len() >= limits.max_findings || outcome.issues.len() >= limits.max_issues {
                limit_reached = true;
                outcome.coverage.resource_limit_reached = true;
                report::push_limit_issue(
                    &mut outcome.issues,
                    limits,
                    native_issue(
                        "result_limit",
                        "Scanning stopped at the result limit; coverage is incomplete.",
                        &file.relative_path,
                    ),
                );
                break;
            }
            if cancellation.load(Ordering::Relaxed) {
                break;
            }

            let remaining = limits.max_total_bytes_read.saturating_sub(total_bytes_read);
            if file.size_bytes > remaining {
                limit_reached = true;
                outcome.coverage.resource_limit_reached = true;
                outcome.issues.push(native_issue(
                    "max_bytes_read",
                    "Native read budget exhausted.",
                    &file.relative_path,
                ));
                break;
            }
            let cap = remaining.min(limits.max_file_size_bytes);
            let mut bytes = Vec::new();
            let read = file
                .absolute_path
                .strip_prefix(&target.canonical_path)
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "File outside root")
                })
                .and_then(|relative| super::reader::open_file(&target.root, relative))
                .and_then(|input| input.take(cap.saturating_add(1)).read_to_end(&mut bytes));
            total_bytes_read += bytes.len() as u64;
            if bytes.len() as u64 > cap {
                limit_reached = true;
                outcome.coverage.resource_limit_reached = true;
                outcome.issues.push(native_issue(
                    "read_limit",
                    "File exceeded the read limit during scanning.",
                    &file.relative_path,
                ));
                continue;
            }
            if read.is_err() {
                outcome.coverage.unreadable_files += 1;
                outcome.issues.push(native_issue(
                    "read_failed",
                    "File could not be read.",
                    &file.relative_path,
                ));
                continue;
            }
            let Ok(content) = std::str::from_utf8(&bytes) else {
                outcome.coverage.unreadable_files += 1;
                outcome.issues.push(native_issue(
                    "unsupported_encoding",
                    "File is not valid UTF-8; native rules did not scan it.",
                    &file.relative_path,
                ));
                continue;
            };
            let rule_file = RuleFile::new(&file.relative_path, content);
            let remaining_limits =
                report::remaining_limits(limits, findings.len(), outcome.issues.len());
            let finding_capacity = remaining_limits.max_findings;
            let issue_capacity = remaining_limits.max_issues;
            let native_outcome = native_scanner.scan_file_bounded(
                &rule_file,
                &mut next_finding_id,
                remaining_limits,
                cancellation,
            );
            let truncated = native_outcome.limit_reached;
            let cancelled = native_outcome.cancelled;
            findings.extend(native_outcome.findings.into_iter().take(finding_capacity));
            outcome
                .issues
                .extend(native_outcome.issues.into_iter().take(issue_capacity));
            if truncated {
                limit_reached = true;
                outcome.coverage.resource_limit_reached = true;
                report::push_limit_issue(
                    &mut outcome.issues,
                    limits,
                    native_issue(
                        "result_limit",
                        "File evaluation exceeded the result limit; findings are incomplete.",
                        &file.relative_path,
                    ),
                );
                break;
            }
            if cancelled {
                break;
            }
            processed_files += 1;

            if processed_files == 1 || processed_files % 100 == 0 {
                observer.progress(progress_for(
                    scan_id,
                    ScanPhase::ScanningNative,
                    &outcome.coverage,
                    processed_files,
                    outcome.issues.len() as u64,
                    findings.len() as u64,
                ));
            }
        }

        let mut scanner_runs = Vec::new();

        outcome.coverage.native_processed_files = processed_files;
        let native_issue_count = outcome.issues.len() - discovery_issue_count;
        let native_status = report::native_status(
            cancellation.load(Ordering::Relaxed),
            limit_reached,
            &outcome.coverage,
            native_issue_count,
        );
        scanner_runs.push(ScannerRunSummary {
            scanner_id: "native".to_string(),
            status: native_status,
            findings_count: findings.len() as u64,
            issues_count: native_issue_count as u64,
            duration_ms: native_started.elapsed().as_millis(),
        });

        let summary = report::summarize(&findings);
        let status = report::status(
            cancellation.load(Ordering::Relaxed) || outcome.cancelled,
            &outcome.coverage,
            &scanner_runs,
            outcome.issues.len(),
        );

        ScanResult {
            scan_id,
            target: target.summary.clone(),
            status,
            started_at,
            finished_at: Some(report::now_rfc3339()),
            summary,
            coverage: outcome.coverage,
            scanner_runs,
            findings,
            issues: outcome.issues,
        }
    }
}

fn native_issue(code: &str, message: &str, path: &str) -> ScanIssue {
    ScanIssue {
        issue_id: format!("native:{code}:{path}"),
        stage: IssueStage::Native,
        code: code.into(),
        severity: IssueSeverity::Warning,
        message: message.into(),
        relative_path: Some(path.into()),
        scanner_id: Some("native".into()),
    }
}

pub(super) fn progress_for(
    scan_id: u64,
    phase: ScanPhase,
    coverage: &CoverageSummary,
    processed_files: u64,
    issue_count: u64,
    finding_count: u64,
) -> ScanProgress {
    ScanProgress {
        scan_id,
        phase,
        discovered_files: coverage.discovered_files,
        selected_files: coverage.selected_files,
        processed_files,
        finding_count,
        issue_count,
    }
}

#[cfg(test)]
mod tests {
    use super::super::native::{NativeRule, RuleError, RuleMatches, RuleMetadata};
    use super::super::target::validate_target;
    use super::*;
    use crate::scanner::models::{ScanStatus, Severity};

    struct FailingRule;
    impl NativeRule for FailingRule {
        fn metadata(&self) -> RuleMetadata {
            RuleMetadata {
                id: "test.failure",
                name: "Failure fixture",
                description: "Synthetic rule",
                severity: Severity::Low,
                tags: &[],
                remediation: None,
            }
        }
        fn applies_to(&self, _: &RuleFile<'_>) -> bool {
            true
        }
        fn evaluate(&self, _: &RuleFile<'_>, _: &mut RuleMatches<'_>) -> Result<(), RuleError> {
            Err(RuleError::new("fixture_error", "Synthetic rule failure."))
        }
    }

    #[test]
    fn injected_rule_failures_are_reported_without_a_manager_or_desktop() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("config.env"), "password=synthetic").unwrap();
        let target = validate_target(root.path().to_str().unwrap()).unwrap();
        let engine = ScanEngine::new(
            NativeScanner::new(vec![Box::new(FailingRule)]),
            ScanLimits::default(),
        );
        let result = engine.scan(1, &target, &AtomicBool::new(false), &NoopScanObserver);
        assert_eq!(result.status, ScanStatus::CompletedWithIssues);
        assert_eq!(result.coverage.native_processed_files, 1);
        assert_eq!(result.issues[0].code, "fixture_error");
        assert!(result.findings.is_empty());
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("password=synthetic"));
    }

    #[test]
    fn cancellation_before_native_evaluation_preserves_only_completed_work() {
        struct CancelOnNative<'a>(&'a AtomicBool);
        impl ScanObserver for CancelOnNative<'_> {
            fn progress(&self, progress: ScanProgress) {
                if progress.phase == ScanPhase::ScanningNative {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            fn completed(&self, _: ScanCompleted) {}
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("config.env"), "password=synthetic").unwrap();
        let target = validate_target(root.path().to_str().unwrap()).unwrap();
        let cancellation = AtomicBool::new(false);
        let engine = ScanEngine::new(NativeScanner::default_scanner(), ScanLimits::default());
        let result = engine.scan(1, &target, &cancellation, &CancelOnNative(&cancellation));
        assert_eq!(result.status, ScanStatus::Cancelled);
        assert_eq!(result.coverage.selected_files, 1);
        assert_eq!(result.coverage.native_processed_files, 0);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn exactly_full_finding_budget_can_complete_the_last_file() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("config.env"), "password=synthetic").unwrap();
        let target = validate_target(root.path().to_str().unwrap()).unwrap();
        let engine = ScanEngine::new(
            NativeScanner::default_scanner(),
            ScanLimits {
                max_findings: 1,
                ..Default::default()
            },
        );
        let result = engine.scan(1, &target, &AtomicBool::new(false), &NoopScanObserver);
        assert_eq!(result.status, ScanStatus::Completed);
        assert_eq!(result.findings.len(), 1);
        assert!(!result.coverage.resource_limit_reached);
    }
}
