//! Adapter execution is disabled for the native-only preview.
use super::models::{Finding, IssueStage, ScanIssue};
use super::report::issue;
use std::path::Path;

pub fn run_gitleaks(_: &Path, _: &Path) -> (Vec<Finding>, Vec<ScanIssue>) {
    (
        Vec::new(),
        vec![issue(
            IssueStage::Gitleaks,
            "adapter_disabled",
            "Gitleaks is disabled in this native-only release.",
        )],
    )
}

// Retain parser regression fixtures for the future adapter redesign. These
// parsers are not compiled into the application or reachable through IPC.
#[cfg(test)]
mod normalization {
    use super::*;
    use crate::scanner::models::{FindingLocation, Severity};
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct GitleaksMatch {
        #[serde(rename = "RuleID")]
        rule_id: Option<String>,
        #[serde(rename = "Description")]
        description: Option<String>,
        #[serde(rename = "File")]
        file: Option<String>,
        #[serde(rename = "StartLine")]
        start_line: Option<u64>,
        #[serde(rename = "EndLine")]
        end_line: Option<u64>,
        #[serde(rename = "StartColumn")]
        start_column: Option<u64>,
        #[serde(rename = "EndColumn")]
        end_column: Option<u64>,

        #[serde(rename = "Fingerprint")]
        fingerprint: Option<String>,
    }

    fn parse_report(success: bool, report: &[u8]) -> (Vec<Finding>, Vec<ScanIssue>) {
        let mut findings = Vec::new();
        let mut issues = Vec::new();
        if !success {
            issues.push(issue(
                IssueStage::Gitleaks,
                "process_failed",
                "Gitleaks did not finish successfully.",
            ));
        }
        let Ok(matches) = serde_json::from_slice::<Vec<GitleaksMatch>>(report) else {
            issues.push(issue(
                IssueStage::Gitleaks,
                "invalid_report",
                "Gitleaks returned no readable, valid report.",
            ));
            return (findings, issues);
        };

        for (match_index, rule_match) in matches.into_iter().enumerate() {
            findings.push(Finding {
                finding_id: format!("gitleaks-{match_index}"),
                scanner_id: "gitleaks".to_string(),
                rule_id: rule_match.rule_id.unwrap_or_else(|| "unknown".to_string()),
                title: "Gitleaks Finding".to_string(),
                description: rule_match
                    .description
                    .unwrap_or_else(|| "Secret detected".to_string()),
                severity: Severity::High,
                location: FindingLocation {
                    relative_path: rule_match.file.unwrap_or_else(|| "unknown".to_string()),
                    start_line: rule_match.start_line,
                    start_column: rule_match.start_column,
                    end_line: rule_match.end_line,
                    end_column: rule_match.end_column,
                },
                tags: vec!["secret".to_string()],
                remediation: None,
                fingerprint: rule_match.fingerprint.unwrap_or_default(),
            });
        }
        (findings, issues)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn empty_is_only_clean_with_positive_evidence() {
            let valid = br#"[]"#;
            assert!(parse_report(true, valid).1.is_empty());
            assert!(!parse_report(false, valid).1.is_empty());
            assert!(!parse_report(true, b"").1.is_empty());
            assert!(!parse_report(true, b"broken").1.is_empty());
        }
    }
}
