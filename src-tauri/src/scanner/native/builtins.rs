//! Built-in detections. Adding a rule does not change execution or normalization.
use super::super::models::Severity;
use super::{NativeRule, RuleError, RuleFile, RuleMatch, RuleMatches, RuleMetadata};
use regex::Regex;
use std::sync::OnceLock;

pub struct PrivateKeyRule;
impl NativeRule for PrivateKeyRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "crypto.private_key",
            name: "Private Key",
            description: "Identifies a private key block.",
            severity: Severity::Critical,
            tags: &["crypto", "key"],
            remediation: Some("If this is an active private key, revoke or replace it, remove it from source and history, and store the replacement outside the repository. Removing the file alone does not revoke the key."),
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(
        &self,
        file: &RuleFile<'_>,
        matches: &mut RuleMatches<'_>,
    ) -> Result<(), RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| {
            Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
                .expect("valid private key marker pattern")
        });
        find_locations(file, pattern, matches)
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
            remediation: Some("Confirm the identifier belongs to an active credential. Deactivate and rotate the access key in AWS IAM, then remove it from source and history. Leakline does not verify credential validity."),
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(
        &self,
        file: &RuleFile<'_>,
        matches: &mut RuleMatches<'_>,
    ) -> Result<(), RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| {
            Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").expect("valid AWS identifier pattern")
        });
        find_locations(file, pattern, matches)
    }
}

pub struct GenericSecretRule;
impl NativeRule for GenericSecretRule {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "generic.secret",
            name: "Generic Secret Assignment",
            description: "Identifies literal values assigned to secret-related fields; matches require review.",
            severity: Severity::Medium,
            tags: &["generic"],
            remediation: Some("Review the assignment locally to determine whether it is a real credential or a fixture. Rotate any exposed active credential and load its replacement from a secret store or environment variable."),
        }
    }
    fn applies_to(&self, _: &RuleFile<'_>) -> bool {
        true
    }
    fn evaluate(
        &self,
        file: &RuleFile<'_>,
        matches: &mut RuleMatches<'_>,
    ) -> Result<(), RuleError> {
        static PATTERN: OnceLock<Regex> = OnceLock::new();
        let pattern = PATTERN.get_or_init(|| Regex::new(
            r#"(?i)(?:^|[^a-z0-9_])["']?(password|passwd|api_key|secret|token)["']?\s*(?:(?::\s*(?:&(?:'[a-z_]+\s+)?)?[a-z_][a-z0-9_.]*(?:\[[^\]\r\n]*\])?\s*)?=|:)\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;#}]+))"#
        ).expect("valid assignment pattern"));
        for (line_index, line) in file.content().lines().enumerate() {
            matches.checkpoint()?;
            if line.trim_start().starts_with(['#', ';']) || line.trim_start().starts_with("//") {
                continue;
            }
            for captures in pattern.captures_iter(line) {
                let value = (2..=4)
                    .find_map(|index| captures.get(index))
                    .expect("value capture");
                // In source code, bare values may be references, calls, types,
                // or operators. Only configuration/shell formats admit bare literals.
                if captures.get(4).is_some() && !allows_bare_secret_values(file.relative_path()) {
                    continue;
                }
                let text = value.as_str().trim();
                if captures.get(4).is_some() && text.starts_with(['=', '>']) {
                    continue;
                }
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
                matches.push(line_location(line, line_index, value.start(), value.end()))?;
            }
        }
        Ok(())
    }
}

fn allows_bare_secret_values(relative_path: &str) -> bool {
    let path = std::path::Path::new(relative_path);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name == ".env"
        || name.starts_with(".env.")
        || matches!(
            extension.as_str(),
            "env"
                | "ini"
                | "cfg"
                | "conf"
                | "properties"
                | "yaml"
                | "yml"
                | "txt"
                | "sh"
                | "bash"
                | "zsh"
        )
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

fn find_locations(
    file: &RuleFile<'_>,
    pattern: &Regex,
    matches: &mut RuleMatches<'_>,
) -> Result<(), RuleError> {
    for (line_index, line) in file.content().lines().enumerate() {
        matches.checkpoint()?;
        for matched in pattern.find_iter(line) {
            matches.push(line_location(
                line,
                line_index,
                matched.start(),
                matched.end(),
            ))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::NativeScanner;
    use super::*;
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
    fn generic_rule_ignores_python_expressions_and_annotations() {
        let content = r#"
def auth(password: str, token: Optional[str]):
    self.password = password
    token = get_token()
    password = config.get("password")
    secret = os.environ["SECRET"]
    password: str
    return self.password == other.password
password == "fixture-only"
password => "fixture-only"
"#;
        let outcome =
            NativeScanner::default_scanner().scan_file(&RuleFile::new("auth.py", content), &mut 0);
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn generic_rule_keeps_source_literals_and_typed_assignments() {
        let content = "password = 'fixture-only'\napi_key: str = \"fixture-only\"\nconfig = {'token': 'fixture-only'}\nauth(password='fixture-only')";
        let outcome =
            NativeScanner::default_scanner().scan_file(&RuleFile::new("auth.py", content), &mut 0);
        assert_eq!(outcome.findings.len(), 4);
        assert_eq!(
            outcome
                .findings
                .iter()
                .map(|f| f.location.start_line.unwrap())
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert!(!serde_json::to_string(&outcome.findings)
            .unwrap()
            .contains("fixture-only"));
    }

    #[test]
    fn generic_rule_preserves_bare_configuration_values() {
        for path in [
            ".env",
            ".env.local",
            "settings.ini",
            "config.yaml",
            "setup.sh",
        ] {
            let outcome = NativeScanner::default_scanner().scan_file(
                &RuleFile::new(
                    path,
                    "password=fixture-only\ntoken=${TOKEN}\nsecret=placeholder",
                ),
                &mut 0,
            );
            assert_eq!(outcome.findings.len(), 1, "{path}");
        }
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
        let content = "-----BEGIN PRIVATE KEY-----\nAKIA0123456789ABCDEF\n$password='fixture-only'";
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
}
