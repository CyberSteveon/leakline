use regex::Regex;
use std::sync::OnceLock;

use super::models::{Finding, FindingLocation, IssueSeverity, IssueStage, ScanIssue, Severity};

const NATIVE_SCANNER_ID: &str = "native";

/// Metadata shared by every finding produced by a native rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub severity: Severity,
    pub tags: &'static [&'static str],
    pub remediation: Option<&'static str>,
}

/// A bounded, in-memory text view supplied by the native file reader.
///
/// Rules receive no absolute path and cannot return this content through the
/// rule interface. Implementations must not log or retain `content`.
pub struct RuleFile<'a> {
    relative_path: &'a str,
    content: &'a str,
}

impl<'a> RuleFile<'a> {
    pub fn new(relative_path: &'a str, content: &'a str) -> Self {
        Self {
            relative_path,
            content,
        }
    }

    pub fn relative_path(&self) -> &str {
        self.relative_path
    }

    pub fn content(&self) -> &str {
        self.content
    }
}

/// A location-only rule match. It intentionally has no field for matched text,
/// source lines, or any other secret-bearing evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    start_line: Option<u64>,
    start_column: Option<u64>,
    end_line: Option<u64>,
    end_column: Option<u64>,
}

impl RuleMatch {
    pub fn new(
        start_line: Option<u64>,
        start_column: Option<u64>,
        end_line: Option<u64>,
        end_column: Option<u64>,
    ) -> Self {
        Self {
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }

    fn location(&self, relative_path: &str) -> FindingLocation {
        FindingLocation {
            relative_path: relative_path.to_owned(),
            start_line: self.start_line,
            start_column: self.start_column,
            end_line: self.end_line,
            end_column: self.end_column,
        }
    }
}

/// A safe, user-facing rule execution error. Rule implementations must use
/// generic messages and may not put file contents or matched values here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    pub code: &'static str,
    pub message: &'static str,
}

impl RuleError {
    pub fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

/// Local, synchronous content rule contract.
///
/// `applies_to` selects a file by its relative path. `evaluate` can inspect the
/// bounded file text and emits only location-only matches. The scanner performs
/// all finding normalization so rule code has no direct path to expose secrets
/// through the application result model.
pub trait NativeRule: Send + Sync {
    fn metadata(&self) -> RuleMetadata;

    fn applies_to(&self, file: &RuleFile<'_>) -> bool;

    fn evaluate(&self, file: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError>;
}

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
        let mut outcome = NativeScanOutcome::default();

        for rule in &self.rules {
            if !rule.applies_to(file) {
                continue;
            }

            let metadata = rule.metadata();
            match rule.evaluate(file) {
                Ok(matches) => {
                    for (match_index, rule_match) in matches.into_iter().enumerate() {
                        *next_finding_id += 1;
                        outcome.findings.push(normalize_match(
                            &metadata,
                            file.relative_path(),
                            &rule_match,
                            match_index,
                            *next_finding_id,
                        ));
                    }
                }
                Err(error) => outcome.issues.push(normalize_rule_error(
                    &metadata,
                    file.relative_path(),
                    error,
                )),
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

pub struct PrivateKeyRule;
impl NativeRule for PrivateKeyRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "crypto.private_key",
            name: "Private Key",
            description: "Identifies a private key block.",
            severity: Severity::Critical,
            tags: &["crypto", "key"],
            remediation: Some("Revoke the key and remove it from the repository."),
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(&self, file: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| {
            Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
                .expect("valid private key marker pattern")
        });
        Ok(find_locations(file, pattern))
    }
}

pub struct AwsAccessKeyRule;
impl NativeRule for AwsAccessKeyRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "aws.access_key",
            name: "AWS Access Key",
            description: "Identifies an AWS access key.",
            severity: Severity::High,
            tags: &["aws", "cloud"],
            remediation: Some("Revoke the access key in AWS IAM."),
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(&self, file: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| {
            Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").expect("valid AWS identifier pattern")
        });
        Ok(find_locations(file, pattern))
    }
}

pub struct GenericSecretRule;
impl NativeRule for GenericSecretRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "generic.secret",
            name: "Generic Secret Assignment",
            description: "Identifies assignments to variables like password or api_key.",
            severity: Severity::Medium,
            tags: &["generic"],
            remediation: None,
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(&self, file: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| Regex::new(
            r#"(?i)(?:^|[^a-z0-9_])["']?(password|passwd|api_key|secret|token)["']?\s*[:=]\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;#}]+))"#
        ).expect("valid assignment pattern"));
        let mut matches = Vec::new();
        for (line_index, line) in file.content().lines().enumerate() {
            if line.trim_start().starts_with(['#', ';']) || line.trim_start().starts_with("//") {
                continue;
            }
            for captures in pattern.captures_iter(line) {
                let value = (2..=4)
                    .find_map(|index| captures.get(index))
                    .expect("value capture");
                let text = value.as_str().trim();
                if text.is_empty()
                    || matches!(
                        text.to_ascii_lowercase().as_str(),
                        "true" | "false" | "null" | "none" | "changeme" | "example" | "placeholder"
                    )
                    || text.starts_with('$')
                    || (text.starts_with('<') && text.ends_with('>'))
                {
                    continue;
                }
                matches.push(line_location(line, line_index, value.start(), value.end()));
            }
        }
        Ok(matches)
    }
}

// Columns are one-based Unicode scalar positions; end columns are exclusive.
fn line_location(line: &str, line_index: usize, start: usize, end: usize) -> RuleMatch {
    RuleMatch::new(
        Some(line_index as u64 + 1),
        Some(line[..start].chars().count() as u64 + 1),
        Some(line_index as u64 + 1),
        Some(line[..end].chars().count() as u64 + 1),
    )
}

fn find_locations(file: &RuleFile<'_>, pattern: &Regex) -> Vec<RuleMatch> {
    file.content()
        .lines()
        .enumerate()
        .flat_map(|(line_index, line)| {
            pattern
                .find_iter(line)
                .map(move |matched| line_location(line, line_index, matched.start(), matched.end()))
        })
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct NativeScanOutcome {
    pub findings: Vec<Finding>,
    pub issues: Vec<ScanIssue>,
}

fn normalize_match(
    metadata: &RuleMetadata,
    relative_path: &str,
    rule_match: &RuleMatch,
    match_index: usize,
    finding_sequence: usize,
) -> Finding {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let location = rule_match.location(relative_path);

    let mut hasher = DefaultHasher::new();
    NATIVE_SCANNER_ID.hash(&mut hasher);
    metadata.id.hash(&mut hasher);
    relative_path.hash(&mut hasher);
    location.start_line.unwrap_or_default().hash(&mut hasher);
    location.start_column.unwrap_or_default().hash(&mut hasher);
    location.end_line.unwrap_or_default().hash(&mut hasher);
    location.end_column.unwrap_or_default().hash(&mut hasher);
    match_index.hash(&mut hasher);

    let fingerprint = format!("{:x}", hasher.finish());

    Finding {
        finding_id: format!("native-{}", finding_sequence),
        scanner_id: NATIVE_SCANNER_ID.to_owned(),
        rule_id: metadata.id.to_owned(),
        title: metadata.name.to_owned(),
        description: metadata.description.to_owned(),
        severity: metadata.severity,
        location,
        tags: metadata.tags.iter().map(|tag| (*tag).to_owned()).collect(),
        remediation: metadata.remediation.map(str::to_owned),
        fingerprint,
    }
}

fn normalize_rule_error(
    metadata: &RuleMetadata,
    relative_path: &str,
    error: RuleError,
) -> ScanIssue {
    ScanIssue {
        issue_id: format!("native:{}:{}", metadata.id, relative_path),
        stage: IssueStage::Native,
        code: error.code.to_owned(),
        severity: IssueSeverity::Error,
        message: error.message.to_owned(),
        relative_path: Some(relative_path.to_owned()),
        scanner_id: Some(NATIVE_SCANNER_ID.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{NativeRule, NativeScanner, RuleError, RuleFile, RuleMatch, RuleMetadata};
    use crate::scanner::models::{IssueStage, Severity};

    struct FirstRule;

    #[test]
    fn aws_tokens_require_valid_boundaries_and_report_every_match() {
        let scanner = NativeScanner::default_scanner();
        let file = RuleFile::new("config.txt", "é AKIA0123456789ABCDEF ASIA0123456789ABCDEF\nAKIA is prose, not a token\nAKIA0123456789ABCDEFG");
        let outcome = scanner.scan_file(&file, &mut 0);
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].location.start_column, Some(3));
        assert_eq!(outcome.findings[0].location.end_column, Some(23));
    }

    #[test]
    fn assignment_values_are_independent_and_placeholders_are_skipped() {
        let scanner = NativeScanner::default_scanner();
        let content = "password = 'fixture-only'; enabled=true\n{\"api_key\": \"fixture-only\"}\nsecret=false\npassword=\npassword=${PASSWORD}\n# password=example\nsecret='<placeholder>'";
        let outcome = scanner.scan_file(&RuleFile::new("config.txt", content), &mut 0);
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings[0].location.start_line, Some(1));
        assert_eq!(outcome.findings[1].location.start_line, Some(2));
        assert!(!serde_json::to_string(&outcome.findings)
            .unwrap()
            .contains("fixture-only"));
    }

    #[test]
    fn private_markers_use_known_key_labels() {
        let scanner = NativeScanner::default_scanner();
        let file = RuleFile::new("key.pem", "-----BEGIN UNKNOWN PRIVATE KEY-----\n-----BEGIN PUBLIC KEY-----\n-----BEGIN OPENSSH PRIVATE KEY-----");
        let outcome = scanner.scan_file(&file, &mut 0);
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].location.start_line, Some(3));
    }

    #[test]
    fn default_rules_ignore_enterprise_keywords_without_secrets() {
        let scanner = NativeScanner::default_scanner();
        let content = "ldap://directory.example\nsamaccountname\ndomain admins\n\
            sms_sitesystemtositeserverconnection\nsmsadminui.log\n\
            jco.client.passwd\nashost=example\nsysnr=00";
        let file = RuleFile::new("scripts/inventory.ps1", content);
        let mut sequence = 0;

        let outcome = scanner.scan_file(&file, &mut sequence);

        assert!(outcome.findings.is_empty());
        assert!(outcome.issues.is_empty());
    }

    #[test]
    fn default_rules_still_detect_secrets_in_local_scripts() {
        let scanner = NativeScanner::default_scanner();
        let content = "-----BEGIN PRIVATE KEY-----\nAKIA0123456789ABCDEF\npassword=fixture-only";
        let file = RuleFile::new("scripts/configure.ps1", content);
        let mut sequence = 0;

        let outcome = scanner.scan_file(&file, &mut sequence);
        let rule_ids: Vec<_> = outcome
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();

        assert_eq!(
            rule_ids,
            ["crypto.private_key", "aws.access_key", "generic.secret"]
        );
        assert!(outcome.issues.is_empty());
        let serialized = serde_json::to_string(&outcome.findings).unwrap();
        assert!(!serialized.contains("AKIA0123456789ABCDEF"));
        assert!(!serialized.contains("fixture-only"));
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

        fn evaluate(&self, file: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
            if file.content().contains("test-secret-value") {
                Ok(vec![RuleMatch::new(Some(2), Some(1), Some(2), Some(18))])
            } else {
                Ok(Vec::new())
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

        fn evaluate(&self, _: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
            Ok(vec![RuleMatch::new(Some(1), Some(1), None, None)])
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

        fn evaluate(&self, _: &RuleFile<'_>) -> Result<Vec<RuleMatch>, RuleError> {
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
