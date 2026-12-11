//! Native rule registry and synchronous execution.
mod builtins;
mod normalization;
mod rule;

use super::limits::ScanLimits;
use super::models::{Finding, ScanIssue};
pub use builtins::{AwsAccessKeyRule, GenericSecretRule, PrivateKeyRule};
use normalization::{normalize_match, normalize_rule_error};
pub use rule::{NativeRule, RuleError, RuleFile, RuleMatch, RuleMatches, RuleMetadata};
use std::sync::atomic::{AtomicBool, Ordering};

/// Runs the registered native rules synchronously for one file.
#[derive(Default)]
pub struct NativeScanner {
    rules: Vec<Box<dyn NativeRule>>,
}

impl NativeScanner {
    pub fn new(rules: Vec<Box<dyn NativeRule>>) -> Self {
        Self { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn scan_file(&self, file: &RuleFile<'_>, next_finding_id: &mut usize) -> NativeScanOutcome {
        self.scan_file_bounded(
            file,
            next_finding_id,
            ScanLimits::default(),
            &AtomicBool::new(false),
        )
    }

    pub fn scan_file_bounded(
        &self,
        file: &RuleFile<'_>,
        next_finding_id: &mut usize,
        limits: ScanLimits,
        cancellation: &AtomicBool,
    ) -> NativeScanOutcome {
        let mut outcome = NativeScanOutcome::default();
        for rule in &self.rules {
            if cancellation.load(Ordering::Relaxed) {
                outcome.cancelled = true;
                break;
            }
            if !rule.applies_to(file) {
                continue;
            }
            if outcome.issues.len() >= limits.max_issues {
                outcome.limit_reached = true;
                break;
            }
            let metadata = rule.metadata();
            let mut matches = RuleMatches {
                matches: Vec::new(),
                capacity: limits.max_findings.saturating_sub(outcome.findings.len()),
                cancellation,
                limit_reached: false,
            };
            let result = rule.evaluate(file, &mut matches);
            outcome.limit_reached |= matches.limit_reached;
            outcome.cancelled |= cancellation.load(Ordering::Relaxed);
            for (match_index, rule_match) in matches.matches.into_iter().enumerate() {
                *next_finding_id += 1;
                outcome.findings.push(normalize_match(
                    &metadata,
                    file.relative_path(),
                    &rule_match,
                    match_index,
                    *next_finding_id,
                ));
            }
            if let Err(error) = result {
                match error {
                    RuleError::Cancelled => outcome.cancelled = true,
                    RuleError::LimitReached => outcome.limit_reached = true,
                    RuleError::Failed { code, message } => outcome.issues.push(
                        normalize_rule_error(&metadata, file.relative_path(), code, message),
                    ),
                }
            }
            if outcome.cancelled || outcome.limit_reached {
                break;
            }
        }
        outcome
    }

    pub fn default_scanner() -> Self {
        Self {
            rules: vec![
                Box::new(PrivateKeyRule),
                Box::new(AwsAccessKeyRule),
                Box::new(GenericSecretRule),
            ],
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct NativeScanOutcome {
    pub limit_reached: bool,
    pub cancelled: bool,
    pub findings: Vec<Finding>,
    pub issues: Vec<ScanIssue>,
}

#[cfg(test)]
mod tests {
    use super::{
        NativeRule, NativeScanner, RuleError, RuleFile, RuleMatch, RuleMatches, RuleMetadata,
    };
    use crate::scanner::models::{IssueStage, Severity};

    struct FirstRule;

    #[test]
    fn diagnostic_codes_cannot_impersonate_cancellation_or_limits() {
        struct Failure(&'static str);
        impl NativeRule for Failure {
            fn metadata(&self) -> RuleMetadata {
                FirstRule.metadata()
            }
            fn applies_to(&self, _: &RuleFile<'_>) -> bool {
                true
            }
            fn evaluate(&self, _: &RuleFile<'_>, _: &mut RuleMatches<'_>) -> Result<(), RuleError> {
                Err(RuleError::new(self.0, "Synthetic rule failure."))
            }
        }
        for code in ["cancelled", "result_limit"] {
            let scanner = NativeScanner::new(vec![Box::new(Failure(code))]);
            let outcome = scanner.scan_file(&RuleFile::new("fixture.env", "synthetic"), &mut 0);
            assert!(!outcome.cancelled);
            assert!(!outcome.limit_reached);
            assert_eq!(outcome.issues.len(), 1);
            assert_eq!(outcome.issues[0].code, code);
        }
    }

    #[test]
    fn cancelled_evaluation_does_not_run_rules() {
        let outcome = NativeScanner::default_scanner().scan_file_bounded(
            &RuleFile::new("one.env", "password=fixture-only"),
            &mut 0,
            Default::default(),
            &super::AtomicBool::new(true),
        );
        assert!(outcome.cancelled);
        assert!(outcome.findings.is_empty());
        assert!(outcome.issues.is_empty());
    }

    #[test]
    fn bounds_matches_before_normalizing_a_match_heavy_file() {
        let content = "password=fixture-only\n".repeat(20_000);
        let scanner = NativeScanner::default_scanner();
        let outcome = scanner.scan_file_bounded(
            &RuleFile::new("large.env", &content),
            &mut 0,
            super::ScanLimits {
                max_findings: 3,
                ..Default::default()
            },
            &super::AtomicBool::new(false),
        );
        assert_eq!(outcome.findings.len(), 3);
        assert!(outcome.limit_reached);
        assert!(!outcome.cancelled);
        assert!(!serde_json::to_string(&outcome.findings)
            .unwrap()
            .contains("fixture-only"));
    }

    #[test]
    fn exactly_full_match_budget_can_finish_without_truncation() {
        let outcome = NativeScanner::default_scanner().scan_file_bounded(
            &RuleFile::new("one.env", "password=fixture-only"),
            &mut 0,
            super::ScanLimits {
                max_findings: 1,
                ..Default::default()
            },
            &super::AtomicBool::new(false),
        );
        assert_eq!(outcome.findings.len(), 1);
        assert!(!outcome.limit_reached);
    }

    impl NativeRule for FirstRule {
        fn metadata(&self) -> RuleMetadata {
            RuleMetadata {
                id: "test.first",
                name: "First test rule",
                description: "Reports a safe test finding.",
                severity: Severity::Medium,
                tags: &["test"],
                remediation: Some("Remove the test condition."),
            }
        }

        fn applies_to(&self, file: &RuleFile<'_>) -> bool {
            file.relative_path().ends_with(".env")
        }

        fn evaluate(
            &self,
            file: &RuleFile<'_>,
            matches: &mut RuleMatches<'_>,
        ) -> Result<(), RuleError> {
            if file.content().contains("test-secret-value") {
                matches.push(RuleMatch::new(Some(2), Some(1), Some(2), Some(18)))
            } else {
                Ok(())
            }
        }
    }

    struct SecondRule;

    impl NativeRule for SecondRule {
        fn metadata(&self) -> RuleMetadata {
            RuleMetadata {
                id: "test.second",
                name: "Second test rule",
                description: "Reports another safe test finding.",
                severity: Severity::High,
                tags: &["test", "second"],
                remediation: None,
            }
        }

        fn applies_to(&self, _: &RuleFile<'_>) -> bool {
            true
        }

        fn evaluate(
            &self,
            _: &RuleFile<'_>,
            matches: &mut RuleMatches<'_>,
        ) -> Result<(), RuleError> {
            matches.push(RuleMatch::new(Some(1), Some(1), None, None))
        }
    }

    struct FailingRule;

    impl NativeRule for FailingRule {
        fn metadata(&self) -> RuleMetadata {
            RuleMetadata {
                id: "test.failure",
                name: "Failing test rule",
                description: "Fails safely.",
                severity: Severity::Low,
                tags: &[],
                remediation: None,
            }
        }

        fn applies_to(&self, _: &RuleFile<'_>) -> bool {
            true
        }

        fn evaluate(&self, _: &RuleFile<'_>, _: &mut RuleMatches<'_>) -> Result<(), RuleError> {
            Err(RuleError::new("test_rule_failed", "The test rule failed."))
        }
    }

    #[test]
    fn runs_multiple_applicable_rules_for_one_file() {
        let scanner = NativeScanner::new(vec![Box::new(FirstRule), Box::new(SecondRule)]);
        let file = RuleFile::new("config/.env", "name=test-secret-value");

        let mut seq = 0;
        let outcome = scanner.scan_file(&file, &mut seq);

        assert_eq!(outcome.findings.len(), 2);
        assert!(outcome.issues.is_empty());
        assert_eq!(outcome.findings[0].scanner_id, "native");
        assert_eq!(outcome.findings[0].location.relative_path, "config/.env");
        assert_eq!(outcome.findings[0].location.start_line, Some(2));
        assert_eq!(outcome.findings[1].rule_id, "test.second");
    }

    #[test]
    fn normalized_findings_do_not_expose_matched_content() {
        let scanner = NativeScanner::new(vec![Box::new(FirstRule)]);
        let file = RuleFile::new("config/.env", "name=test-secret-value");

        let mut seq = 0;
        let outcome = scanner.scan_file(&file, &mut seq);
        let serialized = serde_json::to_string(&outcome.findings).unwrap();

        assert_eq!(outcome.findings.len(), 1);
        assert!(!serialized.contains("test-secret-value"));
        assert!(!serialized.contains("name="));
    }

    #[test]
    fn normalizes_rule_failures_as_scan_issues() {
        let scanner = NativeScanner::new(vec![Box::new(FailingRule)]);
        let file = RuleFile::new("config/.env", "name=test-secret-value");

        let mut seq = 0;
        let outcome = scanner.scan_file(&file, &mut seq);

        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.issues.len(), 1);
        assert_eq!(outcome.issues[0].stage, IssueStage::Native);
        assert_eq!(outcome.issues[0].code, "test_rule_failed");
        assert!(!outcome.issues[0].message.contains("test-secret-value"));
    }
}
