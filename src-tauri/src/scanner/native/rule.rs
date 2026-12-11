//! Local rule contract and bounded, location-only output.
use super::super::models::{FindingLocation, Severity};
use std::sync::atomic::{AtomicBool, Ordering};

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

    pub(super) fn location(&self, relative_path: &str) -> FindingLocation {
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
pub enum RuleError {
    Cancelled,
    LimitReached,
    Failed {
        code: &'static str,
        message: &'static str,
    },
}

impl RuleError {
    /// A rule failure remains a failure regardless of its diagnostic code.
    pub fn new(code: &'static str, message: &'static str) -> Self {
        Self::Failed { code, message }
    }
}

/// Bounded location-only output. Rules check cancellation between lines and
/// propagate `push` failures immediately; no matched text is retained here.
pub struct RuleMatches<'a> {
    pub(super) matches: Vec<RuleMatch>,
    pub(super) capacity: usize,
    pub(super) limit_reached: bool,
    pub(super) cancellation: &'a AtomicBool,
}

impl RuleMatches<'_> {
    pub fn checkpoint(&self) -> Result<(), RuleError> {
        if self.cancellation.load(Ordering::Relaxed) {
            return Err(RuleError::Cancelled);
        }
        Ok(())
    }

    pub fn push(&mut self, location: RuleMatch) -> Result<(), RuleError> {
        self.checkpoint()?;
        if self.matches.len() >= self.capacity {
            self.limit_reached = true;
            return Err(RuleError::LimitReached);
        }
        self.matches.push(location);
        Ok(())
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

    fn evaluate(&self, file: &RuleFile<'_>, matches: &mut RuleMatches<'_>)
        -> Result<(), RuleError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn match_collector_checks_cancellation_and_cannot_overfill() {
        let cancellation = AtomicBool::new(false);
        let mut matches = RuleMatches {
            matches: Vec::new(),
            capacity: 1,
            limit_reached: false,
            cancellation: &cancellation,
        };
        matches
            .push(RuleMatch::new(Some(1), None, None, None))
            .unwrap();
        assert_eq!(
            matches
                .push(RuleMatch::new(Some(2), None, None, None))
                .unwrap_err(),
            RuleError::LimitReached
        );
        assert_eq!(matches.matches.len(), 1);
        assert!(matches.limit_reached);
        cancellation.store(true, Ordering::Relaxed);
        assert_eq!(matches.checkpoint().unwrap_err(), RuleError::Cancelled);
    }
}
