use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use super::compatibility::ExternalScanners;
use super::engine::{progress_for, ScanEngine};
pub use super::engine::{NoopScanObserver, ScanObserver};
use super::limits::ScanLimits;
use super::models::{
    CancelAcknowledged, ScanCommandError, ScanCompleted, ScanPhase, ScanRequest, ScanResult,
    ScanStarted, ScanStatus,
};
use super::native::NativeScanner;
use super::report;
use super::target::{validate_target, ValidatedTarget};

#[derive(Debug, Clone)]
pub struct ScanManager {
    inner: Arc<Mutex<ManagerState>>,
    limits: ScanLimits,
}

#[derive(Debug)]
struct ManagerState {
    next_scan_id: u64,
    active_targets: HashSet<PathBuf>,
    active_scans: HashMap<u64, ActiveScan>,
    completed_scans: HashMap<u64, ScanResult>,
}

#[derive(Debug)]
struct ActiveScan {
    cancellation: Arc<AtomicBool>,
    discard_result: bool,
}

#[derive(Debug)]
pub struct ScanHandle {
    pub started: ScanStarted,
    target: ValidatedTarget,
    cancellation: Arc<AtomicBool>,
    manager: ScanManager,
    finished: bool,
    started_at: String,
}

impl Default for ScanManager {
    fn default() -> Self {
        Self::new(ScanLimits::default())
    }
}

impl ScanManager {
    pub fn new(limits: ScanLimits) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ManagerState {
                next_scan_id: 1,
                active_targets: HashSet::new(),
                active_scans: HashMap::new(),
                completed_scans: HashMap::new(),
            })),
            limits,
        }
    }

    pub fn start(&self, request: ScanRequest) -> Result<ScanHandle, ScanCommandError> {
        if [
            &request.scanner_ids,
            &request.include_paths,
            &request.exclude_paths,
        ]
        .iter()
        .any(|opt| opt.as_ref().is_some_and(|v| !v.is_empty()))
        {
            return Err(ScanCommandError::new(
                "unsupported_options",
                "Custom scanner selection and path filters are not supported yet.",
            ));
        }
        let target = validate_target(&request.target_path)?;
        let mut state = self.inner.lock().expect("scan manager lock poisoned");

        if state.active_scans.len() >= self.limits.max_active_scans
            || state.completed_scans.len() + state.active_scans.len()
                >= self.limits.max_retained_scans
        {
            return Err(ScanCommandError::new(
                "scan_capacity",
                "Scan capacity reached. Finish active scans or dismiss retained results.",
            ));
        }

        if state.active_targets.contains(&target.canonical_path) {
            return Err(ScanCommandError::new(
                "scan_already_running",
                "A scan is already running for this target.",
            ));
        }

        let scan_id = state.next_scan_id;
        state.next_scan_id += 1;

        let cancellation = Arc::new(AtomicBool::new(false));
        state.active_targets.insert(target.canonical_path.clone());
        state.active_scans.insert(
            scan_id,
            ActiveScan {
                cancellation: cancellation.clone(),
                discard_result: false,
            },
        );

        Ok(ScanHandle {
            started: ScanStarted {
                scan_id,
                target: target.summary.clone(),
            },
            target,
            cancellation,
            manager: self.clone(),
            finished: false,
            started_at: report::now_rfc3339(),
        })
    }

    pub fn run(
        &self,
        mut handle: ScanHandle,
        observer: &dyn ScanObserver,
        external: Option<ExternalScanners>,
    ) {
        let engine = ScanEngine::new(NativeScanner::default_scanner(), self.limits);
        let mut result = engine.scan(
            handle.started.scan_id,
            &handle.target,
            &handle.cancellation,
            observer,
        );
        if let Some(external) = external {
            super::compatibility::append_disabled_scanners(
                &mut result,
                external,
                &handle.cancellation,
                self.limits,
            );
            result.summary = report::summarize(&result.findings);
            result.status = report::status(
                handle.cancellation.load(Ordering::Relaxed),
                &result.coverage,
                &result.scanner_runs,
                result.issues.len(),
            );
        }
        let completion = ScanCompleted {
            scan_id: result.scan_id,
            status: result.status,
            summary: result.summary.clone(),
        };
        let phase = if result.status == ScanStatus::Cancelled {
            ScanPhase::Cancelled
        } else {
            ScanPhase::Completed
        };
        let progress = progress_for(
            result.scan_id,
            phase,
            &result.coverage,
            result.coverage.native_processed_files,
            result.issues.len() as u64,
            result.summary.finding_count,
        );
        // Store the authoritative result before notifying fallible observers.
        handle.finish(result);
        observer.progress(progress);
        observer.completed(completion);
    }

    /// Abandonment cancels work and suppresses retention, including completion races.
    /// Active capacity remains reserved until the worker actually exits.
    pub fn abandon(&self, scan_id: u64) {
        let mut state = self.inner.lock().expect("scan manager lock poisoned");
        if let Some(active) = state.active_scans.get_mut(&scan_id) {
            active.discard_result = true;
            active.cancellation.store(true, Ordering::Relaxed);
        }
        state.completed_scans.remove(&scan_id);
    }

    pub fn cancel(&self, scan_id: u64) -> Result<CancelAcknowledged, ScanCommandError> {
        let state = self.inner.lock().expect("scan manager lock poisoned");
        let cancellation = state.active_scans.get(&scan_id).ok_or_else(|| {
            ScanCommandError::new("scan_not_active", "The scan is not currently running.")
        })?;
        cancellation.cancellation.store(true, Ordering::Relaxed);

        Ok(CancelAcknowledged { scan_id })
    }

    pub fn result(&self, scan_id: u64) -> Result<ScanResult, ScanCommandError> {
        let state = self.inner.lock().expect("scan manager lock poisoned");
        state.completed_scans.get(&scan_id).cloned().ok_or_else(|| {
            if state.active_scans.contains_key(&scan_id) {
                ScanCommandError::new("scan_running", "The scan has not completed yet.")
            } else {
                ScanCommandError::new("scan_not_found", "The scan result is not available.")
            }
        })
    }

    pub fn dismiss(&self, scan_id: u64) -> Result<(), ScanCommandError> {
        let mut state = self.inner.lock().expect("scan manager lock poisoned");
        if state.completed_scans.remove(&scan_id).is_some() {
            Ok(())
        } else {
            Err(ScanCommandError::new(
                "scan_not_found",
                "The scan result is not available.",
            ))
        }
    }
}

impl ScanHandle {
    fn finish(&mut self, result: ScanResult) {
        let mut state = self
            .manager
            .inner
            .lock()
            .expect("scan manager lock poisoned");
        state.active_targets.remove(&self.target.canonical_path);
        if let Some(active) = state.active_scans.remove(&self.started.scan_id) {
            if !active.discard_result {
                state.completed_scans.insert(self.started.scan_id, result);
            }
        }
        self.finished = true;
    }
}

impl Drop for ScanHandle {
    fn drop(&mut self) {
        if !self.finished {
            // Also runs when a worker unwinds or a prepared job is never started.
            // Do not inspect, format, or persist a panic payload.
            self.finish(report::worker_failed(&self.started, &self.started_at));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{NoopScanObserver, ScanManager};
    use crate::scanner::limits::ScanLimits;
    use crate::scanner::models::{ScanCompleted, ScanProgress, ScanRequest, ScanStatus, Severity};

    static NEXT_FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

    fn request(root: &std::path::Path) -> ScanRequest {
        ScanRequest {
            target_path: root.display().to_string(),
            scanner_ids: None,
            include_paths: None,
            exclude_paths: None,
        }
    }

    #[test]
    fn dropping_an_unstarted_job_publishes_failure_and_releases_target() {
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::default();
        let handle = manager.start(request(root.path())).unwrap();
        let id = handle.started.scan_id;
        let started_at = handle.started_at.clone();
        drop(handle);
        let result = manager.result(id).unwrap();
        assert_eq!(result.status, ScanStatus::Failed);
        assert_eq!(result.issues[0].code, "worker_failed");
        assert_eq!(result.started_at, started_at);
        assert!(result.findings.is_empty());
        assert_eq!(manager.cancel(id).unwrap_err().code, "scan_not_active");
        let next = manager.start(request(root.path())).unwrap();
        manager.abandon(next.started.scan_id);
        drop(next);
    }

    #[test]
    fn worker_unwind_cannot_leave_a_scan_running_or_expose_its_payload() {
        struct BrokenObserver;
        impl super::ScanObserver for BrokenObserver {
            fn progress(&self, _: ScanProgress) {
                panic!("synthetic private payload");
            }
            fn completed(&self, _: ScanCompleted) {}
        }
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::default();
        let handle = manager.start(request(root.path())).unwrap();
        let id = handle.started.scan_id;
        assert!(std::panic::catch_unwind(|| manager.run(handle, &BrokenObserver, None)).is_err());
        let result = manager.result(id).unwrap();
        assert_eq!(result.status, ScanStatus::Failed);
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("synthetic private payload"));
        manager.dismiss(id).unwrap();
        assert!(manager.start(request(root.path())).is_ok());
    }

    #[test]
    fn abandonment_handles_both_sides_of_completion_and_is_idempotent() {
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::new(ScanLimits {
            max_retained_scans: 1,
            ..Default::default()
        });
        let handle = manager.start(request(root.path())).unwrap();
        let id = handle.started.scan_id;
        manager.abandon(id);
        manager.abandon(id);
        // A cancellation request must not release capacity while work can still run.
        assert_eq!(
            manager.start(request(root.path())).unwrap_err().code,
            "scan_capacity"
        );
        manager.run(handle, &NoopScanObserver, None);
        assert_eq!(manager.result(id).unwrap_err().code, "scan_not_found");
        let result = scan_repo(&manager, root.path());
        manager.abandon(result.scan_id);
        manager.abandon(result.scan_id);
        assert!(manager.start(request(root.path())).is_ok());
    }

    #[test]
    fn notification_failure_does_not_replace_a_stored_success() {
        struct BrokenCompletion;
        impl super::ScanObserver for BrokenCompletion {
            fn progress(&self, _: ScanProgress) {}
            fn completed(&self, _: ScanCompleted) {
                panic!("completion unavailable");
            }
        }
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::default();
        let handle = manager.start(request(root.path())).unwrap();
        let id = handle.started.scan_id;
        assert!(std::panic::catch_unwind(|| manager.run(handle, &BrokenCompletion, None)).is_err());
        assert_eq!(manager.result(id).unwrap().status, ScanStatus::Completed);
    }

    fn fixture_path(name: &str) -> PathBuf {
        let id = NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "leakline-manager-test-{}-{}-{}",
            std::process::id(),
            name,
            id
        ))
    }

    #[cfg(unix)]
    #[test]
    fn replacing_root_after_start_cannot_hide_original_findings() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("repo");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("id_rsa"), "-----BEGIN RSA PRIVATE KEY-----").unwrap();
        let manager = ScanManager::default();
        let handle = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                include_paths: None,
                exclude_paths: None,
            })
            .unwrap();
        let id = handle.started.scan_id;
        fs::rename(&root, fixture.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(root.join("clean.py"), "print('hello')").unwrap();
        manager.run(handle, &NoopScanObserver, None);
        let result = manager.result(id).unwrap();
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].location.relative_path, "id_rsa");
        assert_eq!(result.coverage.native_processed_files, 1);
        assert_eq!(result.status, ScanStatus::Completed);
    }

    #[test]
    fn cancellation_produces_a_cancelled_in_memory_result() {
        let root = fixture_path("cancel");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("candidate.rs"), "fixture").unwrap();
        let manager = ScanManager::new(ScanLimits::default());
        let handle = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                exclude_paths: None,
                include_paths: None,
            })
            .unwrap();

        manager.cancel(handle.started.scan_id).unwrap();
        let scan_id = handle.started.scan_id;
        manager.run(handle, &NoopScanObserver, None);

        let result = manager.result(scan_id).unwrap();
        assert_eq!(result.status, ScanStatus::Cancelled);
        manager.dismiss(scan_id).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    fn scan_repo(
        manager: &ScanManager,
        root: &std::path::Path,
    ) -> crate::scanner::models::ScanResult {
        let handle = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                include_paths: None,
                exclude_paths: None,
            })
            .unwrap();
        let id = handle.started.scan_id;
        manager.run(handle, &NoopScanObserver, None);
        manager.result(id).unwrap()
    }

    #[test]
    fn read_failures_are_visible_without_losing_valid_findings() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("bad.rs"), [0xff]).unwrap();
        let manager = ScanManager::default();
        assert_eq!(scan_repo(&manager, root.path()).status, ScanStatus::Failed);
        fs::write(root.path().join("config.env"), "password=fixture").unwrap();
        let result = scan_repo(&manager, root.path());
        assert_eq!(result.status, ScanStatus::Partial);
        assert_eq!(result.coverage.native_processed_files, 1);
        assert_eq!(result.coverage.unreadable_files, 1);
        assert_eq!(result.issues[0].code, "unsupported_encoding");
        assert_eq!(result.findings.len(), 1);
    }

    #[test]
    fn empty_repository_and_exhausted_budget_are_distinct() {
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::new(ScanLimits {
            max_total_bytes_read: 1,
            ..ScanLimits::default()
        });
        assert_eq!(
            scan_repo(&manager, root.path()).status,
            ScanStatus::Completed
        );
        fs::write(root.path().join("large.js"), "ab").unwrap();
        let result = scan_repo(&manager, root.path());
        assert_eq!(result.status, ScanStatus::Partial);
        assert_eq!(result.coverage.native_processed_files, 0);
        assert_eq!(result.issues[0].code, "max_bytes_read");
    }

    #[test]
    fn blocks_duplicate_active_target_scans() {
        let root = fixture_path("duplicate");
        fs::create_dir_all(&root).unwrap();
        let manager = ScanManager::default();

        let first = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                exclude_paths: None,
                include_paths: None,
            })
            .unwrap();
        let error = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                exclude_paths: None,
                include_paths: None,
            })
            .unwrap_err();

        assert_eq!(error.code, "scan_already_running");
        manager.cancel(first.started.scan_id).unwrap();
        manager.run(first, &NoopScanObserver, None);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_scanner_produces_findings() {
        let root = fixture_path("native");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("private.key"),
            "-----BEGIN RSA PRIVATE KEY-----\nsecret\n-----END RSA PRIVATE KEY-----",
        )
        .unwrap();
        fs::write(root.join("config.env"), "password=supersecret\n").unwrap();

        let manager = ScanManager::new(ScanLimits::default());
        let handle = manager
            .start(ScanRequest {
                target_path: root.display().to_string(),
                scanner_ids: None,
                exclude_paths: None,
                include_paths: None,
            })
            .unwrap();

        let scan_id = handle.started.scan_id;
        manager.run(handle, &NoopScanObserver, None);

        let result = manager.result(scan_id).unwrap();
        assert_eq!(result.status, ScanStatus::Completed);
        assert_eq!(result.findings.len(), 2);

        let private_key_finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "crypto.private_key")
            .unwrap();
        assert_eq!(private_key_finding.severity, Severity::Critical);

        let generic_finding = result
            .findings
            .iter()
            .find(|f| f.rule_id == "generic.secret")
            .unwrap();
        assert_eq!(generic_finding.severity, Severity::Medium);

        let serialized = serde_json::to_string(&result.findings).unwrap();
        assert!(!serialized.contains("supersecret"));

        assert_eq!(result.summary.finding_count, 2);
        assert_eq!(result.summary.critical_count, 1);
        assert_eq!(result.summary.medium_count, 1);

        manager.dismiss(scan_id).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn configured_external_binaries_are_never_executed_in_native_preview() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("config.env"), "password=fixture").unwrap();
        let manager = ScanManager::default();
        let handle = manager
            .start(ScanRequest {
                target_path: root.path().display().to_string(),
                scanner_ids: None,
                include_paths: None,
                exclude_paths: None,
            })
            .unwrap();
        let id = handle.started.scan_id;
        manager.run(
            handle,
            &NoopScanObserver,
            Some(super::ExternalScanners {
                gitleaks: Some(root.path().join("nonexistent-gitleaks")),
                semgrep: Some(root.path().join("nonexistent-semgrep")),
                issues: Vec::new(),
            }),
        );
        let result = manager.result(id).unwrap();
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.issues.len(), 2);
        assert!(result
            .issues
            .iter()
            .all(|issue| issue.code == "adapter_disabled"));
        assert_eq!(result.status, ScanStatus::Partial);
    }

    #[test]
    fn finding_limit_produces_partial_results() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("config.env"), "password=one\npassword=two").unwrap();
        let manager = ScanManager::new(ScanLimits {
            max_findings: 1,
            ..ScanLimits::default()
        });
        let result = scan_repo(&manager, root.path());
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.status, ScanStatus::Partial);
        assert!(result.coverage.resource_limit_reached);
        assert!(result
            .issues
            .iter()
            .any(|issue| issue.code == "result_limit"));
    }

    #[test]
    fn retained_results_must_be_dismissed_before_capacity_is_reused() {
        let root = tempfile::tempdir().unwrap();
        let manager = ScanManager::new(ScanLimits {
            max_retained_scans: 1,
            ..ScanLimits::default()
        });
        let result = scan_repo(&manager, root.path());
        let request = ScanRequest {
            target_path: root.path().display().to_string(),
            scanner_ids: None,
            include_paths: None,
            exclude_paths: None,
        };
        assert_eq!(
            manager.start(request.clone()).unwrap_err().code,
            "scan_capacity"
        );
        manager.dismiss(result.scan_id).unwrap();
        let handle = manager.start(request).unwrap();
        manager.run(handle, &NoopScanObserver, None);
    }
}
