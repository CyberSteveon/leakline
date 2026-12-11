//! Shared wire fixture: Rust verifies serialization; React consumes the same JSON.
use app_lib::scanner::models::*;
use serde_json::json;

#[test]
fn wire_contract_matches_the_frontend_fixture() {
    let request = ScanRequest {
        target_path: "/fixture".into(),
        scanner_ids: None,
        exclude_paths: None,
        include_paths: None,
    };
    let target = ScanTargetSummary {
        display_path: "/fixture".into(),
    };
    let summary = ScanSummary {
        finding_count: 1,
        medium_count: 1,
        ..Default::default()
    };
    let result = ScanResult {
        scan_id: 7,
        target: target.clone(),
        status: ScanStatus::Partial,
        started_at: "2026-01-01T00:00:00Z".into(),
        finished_at: Some("2026-01-01T00:00:01Z".into()),
        summary: summary.clone(),
        coverage: CoverageSummary {
            inspected_entries: 2,
            discovered_files: 2,
            eligible_files: 2,
            selected_files: 2,
            native_processed_files: 1,
            selected_bytes: 64,
            unreadable_files: 1,
            ..Default::default()
        },
        scanner_runs: vec![ScannerRunSummary {
            scanner_id: "native".into(),
            status: ScanStatus::Partial,
            findings_count: 1,
            issues_count: 1,
            duration_ms: 1000,
        }],
        findings: vec![Finding {
            finding_id: "native-1".into(),
            scanner_id: "native".into(),
            rule_id: "test.assignment".into(),
            title: "Synthetic assignment".into(),
            description: "Synthetic detection metadata.".into(),
            severity: Severity::Medium,
            location: FindingLocation {
                relative_path: "config.env".into(),
                start_line: Some(1),
                start_column: Some(10),
                end_line: Some(1),
                end_column: Some(20),
            },
            tags: vec!["test".into()],
            remediation: Some("Review the synthetic fixture.".into()),
            fingerprint: "synthetic-fingerprint".into(),
        }],
        issues: vec![ScanIssue {
            issue_id: "native:unsupported_encoding:bad.rs".into(),
            stage: IssueStage::Native,
            code: "unsupported_encoding".into(),
            severity: IssueSeverity::Warning,
            message: "File is not valid UTF-8; native rules did not scan it.".into(),
            relative_path: Some("bad.rs".into()),
            scanner_id: Some("native".into()),
        }],
    };
    let actual = json!({
        "request": request,
        "started": ScanStarted { scan_id: 7, target },
        "progress": ScanProgress { scan_id: 7, phase: ScanPhase::ScanningNative, discovered_files: 2, selected_files: 2, processed_files: 1, finding_count: 1, issue_count: 1 },
        "completed": ScanCompleted { scan_id: 7, status: ScanStatus::Partial, summary },
        "cancelAcknowledged": CancelAcknowledged { scan_id: 7 },
        "commandError": ScanCommandError::new("scan_running", "The scan has not completed yet."),
        "result": result,
        "statuses": [ScanStatus::Running, ScanStatus::Completed, ScanStatus::CompletedWithIssues, ScanStatus::Partial, ScanStatus::Failed, ScanStatus::Cancelled],
        "severities": [Severity::Minimal, Severity::Low, Severity::Medium, Severity::High, Severity::Critical],
    });
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/scan-contract.json")).unwrap();
    assert_eq!(actual, fixture);
    let decoded: ScanRequest = serde_json::from_value(fixture["request"].clone()).unwrap();
    assert_eq!(decoded, request);
    // The ordinary UI sends only a target; optional fields must remain optional.
    let minimal: ScanRequest = serde_json::from_value(json!({"targetPath": "/fixture"})).unwrap();
    assert_eq!(minimal, request);
}
