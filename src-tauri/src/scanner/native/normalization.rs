//! The only native conversion from locations and static metadata to findings.
use super::super::models::{Finding, IssueSeverity, IssueStage, ScanIssue};
use super::{RuleMatch, RuleMetadata};
const NATIVE_SCANNER_ID: &str = "native";

pub(super) fn normalize_match(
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

pub(super) fn normalize_rule_error(
    metadata: &RuleMetadata,
    relative_path: &str,
    code: &str,
    message: &str,
) -> ScanIssue {
    ScanIssue {
        issue_id: format!("native:{}:{}", metadata.id, relative_path),
        stage: IssueStage::Native,
        code: code.to_owned(),
        severity: IssueSeverity::Error,
        message: message.to_owned(),
        relative_path: Some(relative_path.to_owned()),
        scanner_id: Some(NATIVE_SCANNER_ID.to_owned()),
    }
}
