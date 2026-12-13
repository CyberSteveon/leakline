//! Synthetic working trees exercise discovery, policy, reading and normalization.
use super::{Expected, Scorecard};
use app_lib::scanner::{
    engine::{NoopScanObserver, ScanEngine},
    limits::ScanLimits,
    models::{ScanResult, ScanStatus},
    native::NativeScanner,
    target::validate_target,
};
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const AWS: &str = "aws.access_key";
const KEY: &str = "crypto.private_key";
const SECRET: &str = "generic.secret";

struct Fixture {
    path: &'static str,
    content: &'static str,
    labels: &'static [(&'static str, u64)],
}

const FILES: &[Fixture] = &[
    Fixture {
        path: "keys.pem",
        content: "-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN PUBLIC KEY-----\n-----BEGIN EC PRIVATE KEY-----",
        labels: &[(KEY, 1), (KEY, 3)],
    },
    Fixture {
        path: "bundle.txt",
        content: "-----BEGIN CERTIFICATE-----\r\n-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n-----BEGIN OPENSSH PRIVATE KEY-----",
        labels: &[(KEY, 2), (KEY, 3)],
    },
    Fixture {
        path: "accounts.ini",
        content: "[local]\naws_access_key_id=AKIA0000000000000001\n[temporary]\naws_access_key_id=ASIA0000000000000002",
        labels: &[(AWS, 2), (AWS, 4)],
    },
    Fixture {
        path: "inventory.json",
        content: r#"["AKIA0000000000000003", "ASIA0000000000000004"]"#,
        labels: &[(AWS, 1), (AWS, 1)],
    },
    Fixture {
        path: ".env",
        content: "PASSWORD=quartz-37-local\nAPI_KEY=violet-29-local",
        labels: &[(SECRET, 1), (SECRET, 2)],
    },
    Fixture {
        path: "app.py",
        content: "import os\npassword = os.getenv('PASSWORD')\napi_key = 'violet-37-local'\npassword = 'quartz-29-local'",
        labels: &[(SECRET, 3), (SECRET, 4)],
    },
    Fixture {
        path: "auth.ts",
        content: "const password = options.password;\nconst apiKey = process.env.API_KEY;",
        labels: &[],
    },
    Fixture {
        path: "examples.md",
        content: "AKIA000000000000000\nASIA00000000000000000\n-----END PRIVATE KEY-----",
        labels: &[],
    },
];

const EXCLUDED: &[&str] = &[
    ".git/config.py",
    ".venv/auth.py",
    "node_modules/index.js",
    "image.png",
];

fn populate(root: &Path, copies: usize) -> std::io::Result<()> {
    for index in 0..copies {
        let directory = root.join(format!("project-{index}"));
        fs::create_dir(&directory)?;
        for file in FILES {
            fs::write(directory.join(file.path), file.content)?;
        }
    }
    for path in EXCLUDED {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, "-----BEGIN PRIVATE KEY-----")?;
    }
    Ok(())
}

fn score(result: ScanResult, copies: usize) -> Result<Scorecard, &'static str> {
    let coverage = result.coverage;
    let expected_files = (copies * FILES.len()) as u64;
    if result.status != ScanStatus::Completed
        || !result.issues.is_empty()
        || coverage.selected_files != expected_files
        || coverage.native_processed_files != expected_files
        || coverage.excluded_vcs_entries != 1
        || coverage.excluded_dependency_directories != 2
        || coverage.skipped_by_policy != 1
    {
        return Err("Repository scan failed or coverage differed from the fixture manifest");
    }

    let mut by_path = BTreeMap::new();
    for finding in result.findings {
        by_path
            .entry(finding.location.relative_path.clone())
            .or_insert_with(Vec::new)
            .push(finding);
    }
    let mut scores = Scorecard::default();
    for index in 0..copies {
        for file in FILES {
            let path = format!("project-{index}/{}", file.path);
            let expected: Vec<_> = file
                .labels
                .iter()
                .map(|&(rule, line)| Expected {
                    rule: rule.into(),
                    line,
                })
                .collect();
            scores.score_file(&expected, by_path.remove(&path).unwrap_or_default());
        }
    }
    if !by_path.is_empty() {
        return Err("Findings outside the expected repository scope");
    }
    Ok(scores)
}

fn scan(copies: usize) -> Result<(ScanResult, Duration), Box<dyn Error>> {
    let root = tempfile::tempdir()?;
    populate(root.path(), copies)?;
    let target = validate_target(root.path().to_str().ok_or("Invalid temporary path")?)
        .map_err(|_| "Repository target validation failed")?;
    let engine = ScanEngine::new(NativeScanner::default_scanner(), ScanLimits::default());
    let started = Instant::now();
    let result = engine.scan(1, &target, &AtomicBool::new(false), &NoopScanObserver);
    Ok((result, started.elapsed()))
}

pub(super) fn run(copies: usize) -> Result<(), Box<dyn Error>> {
    let (result, elapsed) = scan(copies)?;
    let coverage = &result.coverage;
    println!(
        "Repository: processed={} selected={} bytes={} elapsed_us={}",
        coverage.native_processed_files,
        coverage.selected_files,
        coverage.selected_bytes,
        elapsed.as_micros()
    );
    if score(result, copies)?.report() != 0 {
        return Err("Repository detection regression".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_labels_are_consumed_once_each() {
        let (mut result, _) = scan(1).unwrap();
        let duplicate = result
            .findings
            .iter()
            .find(|finding| finding.location.relative_path.ends_with("inventory.json"))
            .unwrap()
            .clone();
        result.findings.push(duplicate);
        let scores = score(result, 1).unwrap();
        let counts = &scores.by_rule[AWS];
        assert_eq!(counts.true_positives, 4);
        assert_eq!(counts.false_positives, 1);
        assert_eq!(counts.false_negatives, 0);
    }

    #[test]
    fn wrong_file_or_line_counts_as_both_missed_and_unexpected() {
        let (result, _) = scan(1).unwrap();
        for wrong_file in [true, false] {
            let mut changed = result.clone();
            let finding = changed
                .findings
                .iter_mut()
                .find(|finding| finding.rule_id == KEY)
                .unwrap();
            if wrong_file {
                finding.location.relative_path = "project-0/auth.ts".into();
            } else {
                finding.location.start_line = None;
            }
            let scores = score(changed, 1).unwrap();
            let counts = &scores.by_rule[KEY];
            assert_eq!(counts.false_positives, 1);
            assert_eq!(counts.false_negatives, 1);
        }
    }

    #[test]
    fn partial_scans_and_scope_changes_invalidate_scores() {
        let (mut result, _) = scan(1).unwrap();
        assert_eq!(score(result.clone(), 1).unwrap().report(), 0);
        result.status = ScanStatus::Partial;
        assert!(score(result.clone(), 1).is_err());
        result.status = ScanStatus::Completed;
        result.coverage.native_processed_files -= 1;
        assert!(score(result.clone(), 1).is_err());
        result.coverage.native_processed_files += 1;
        result.findings[0].location.relative_path = EXCLUDED[0].into();
        assert!(score(result, 1).is_err());
    }
}
