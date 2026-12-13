//! Development benchmark: counts only, never source content or matched values.
#[path = "detection_benchmark/repository.rs"]
mod repository;

use app_lib::scanner::models::Finding;
use app_lib::scanner::native::{NativeScanner, RuleFile};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Deserialize)]
struct Case {
    id: String,
    path: String,
    content: String,
    expected: Vec<Expected>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Expected {
    rule: String,
    line: u64,
}

#[derive(Default)]
struct Counts {
    true_positives: usize,
    false_positives: usize,
    false_negatives: usize,
}

#[derive(Default)]
struct Scorecard {
    by_rule: BTreeMap<String, Counts>,
}

impl Scorecard {
    fn score_file(&mut self, expected: &[Expected], findings: Vec<Finding>) {
        let mut unmatched = expected.to_vec();
        for finding in findings {
            let expected = Expected {
                rule: finding.rule_id.clone(),
                line: finding.location.start_line.unwrap_or_default(),
            };
            let rule_counts = self.by_rule.entry(finding.rule_id).or_default();
            if let Some(index) = unmatched.iter().position(|item| *item == expected) {
                unmatched.remove(index);
                rule_counts.true_positives += 1;
            } else {
                rule_counts.false_positives += 1;
            }
        }
        for expected in unmatched {
            self.by_rule
                .entry(expected.rule)
                .or_default()
                .false_negatives += 1;
        }
    }

    fn report(&self) -> usize {
        println!("rule,true_positives,false_positives,false_negatives,precision,recall");
        let mut regressions = 0;
        for (rule, counts) in &self.by_rule {
            regressions += counts.false_positives + counts.false_negatives;
            println!(
                "{rule},{},{},{},{},{}",
                counts.true_positives,
                counts.false_positives,
                counts.false_negatives,
                ratio(
                    counts.true_positives,
                    counts.true_positives + counts.false_positives
                ),
                ratio(
                    counts.true_positives,
                    counts.true_positives + counts.false_negatives
                ),
            );
        }
        regressions
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../tests/fixtures/benchmark/development.json"))?;
    let scanner = NativeScanner::default_scanner();
    let mut scores = Scorecard::default();
    let mut sequence = 0;
    let started = Instant::now();
    let mut bytes = 0;
    for case in &cases {
        bytes += case.content.len();
        let outcome = scanner.scan_file(&RuleFile::new(&case.path, &case.content), &mut sequence);
        if !outcome.issues.is_empty() || outcome.cancelled || outcome.limit_reached {
            return Err(format!("Rule execution failed in fixture {}", case.id).into());
        }
        scores.score_file(&case.expected, outcome.findings);
    }
    let elapsed = started.elapsed();
    println!("Development corpus: {} cases, {bytes} bytes", cases.len());
    let regressions = scores.report();
    println!("elapsed_us={}", elapsed.as_micros());
    if regressions > 0 {
        return Err(
            format!("Detection regression: {regressions} unexpected or missed matches").into(),
        );
    }
    repository::run(1)?;
    repository::run(100)
}

fn ratio(numerator: usize, denominator: usize) -> String {
    if denominator == 0 {
        "n/a".into()
    } else {
        format!("{:.4}", numerator as f64 / denominator as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn undefined_metrics_are_not_reported_as_success() {
        assert_eq!(ratio(0, 0), "n/a");
        assert_eq!(ratio(0, 2), "0.0000");
        assert_eq!(ratio(1, 2), "0.5000");
    }

    #[test]
    fn corpus_has_unique_ids_and_valid_expected_lines() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../tests/fixtures/benchmark/development.json"))
                .unwrap();
        let mut ids = HashSet::new();
        for case in cases {
            assert!(ids.insert(case.id));
            for expected in case.expected {
                assert!(expected.line > 0);
                assert!(expected.line <= case.content.lines().count() as u64);
            }
        }
    }
}
