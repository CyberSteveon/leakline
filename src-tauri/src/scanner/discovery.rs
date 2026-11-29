use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, ReadDir};

use super::limits::ScanLimits;
use super::models::{CoverageSummary, IssueSeverity, IssueStage, ScanIssue};
use super::policy::{is_allowed_extension, is_allowed_filename};
use super::target::relative_path_display;

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub absolute_path: PathBuf,
    pub relative_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Default)]
pub struct DiscoveryOutcome {
    pub files: Vec<DiscoveredFile>,
    pub coverage: CoverageSummary,
    pub issues: Vec<ScanIssue>,
    pub cancelled: bool,
}

struct DirectoryFrame {
    directory: Dir,
    entries: ReadDir,
    relative_path: PathBuf,
}

pub fn discover(
    root: &Path,
    limits: ScanLimits,
    cancellation: &AtomicBool,
    on_progress: impl FnMut(&CoverageSummary),
) -> DiscoveryOutcome {
    match std::fs::canonicalize(root).and_then(|path| super::reader::open_root(&path)) {
        Ok(directory) => discover_open_root(root, &directory, limits, cancellation, on_progress),
        Err(_) => {
            let mut outcome = DiscoveryOutcome::default();
            traversal_issue(&mut outcome, &mut 0, None);
            outcome
        }
    }
}

pub fn discover_open_root(
    root: &Path,
    directory: &Dir,
    limits: ScanLimits,
    cancellation: &AtomicBool,
    mut on_progress: impl FnMut(&CoverageSummary),
) -> DiscoveryOutcome {
    let mut outcome = DiscoveryOutcome::default();
    let mut issue_sequence = 0_u64;
    // Both discovery and reads are anchored to the validated capability, never
    // to a newly resolved root pathname. Keep only a bounded depth of handles.
    let initial = directory.try_clone().and_then(|directory| {
        let entries = directory.entries()?;
        Ok(DirectoryFrame {
            directory,
            entries,
            relative_path: PathBuf::new(),
        })
    });
    let mut stack = match initial {
        Ok(frame) => vec![frame],
        Err(_) => {
            traversal_issue(&mut outcome, &mut issue_sequence, None);
            return outcome;
        }
    };
    while !stack.is_empty() {
        if outcome.issues.len() >= limits.max_issues {
            outcome.coverage.resource_limit_reached = true;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "issue_limit",
                IssueSeverity::Error,
                "Discovery stopped at the issue limit; coverage is incomplete.",
                None,
            );
            break;
        }
        if cancellation.load(Ordering::Relaxed) {
            outcome.cancelled = true;
            break;
        }

        let frame = stack.last_mut().expect("nonempty traversal stack");
        let Some(entry_result) = frame.entries.next() else {
            stack.pop();
            continue;
        };
        outcome.coverage.inspected_entries += 1;
        if outcome.coverage.inspected_entries > limits.max_discovery_entries {
            outcome.coverage.resource_limit_reached = true;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "discovery_entry_limit",
                IssueSeverity::Error,
                "Discovery stopped at the entry limit; coverage is incomplete.",
                None,
            );
            break;
        }
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(_) => {
                traversal_issue(
                    &mut outcome,
                    &mut issue_sequence,
                    Some(relative_path_display(Path::new(""), &frame.relative_path)),
                );
                continue;
            }
        };
        let relative = frame.relative_path.join(entry.file_name());
        let path = root.join(&relative);
        let relative_path = relative_path_display(root, &path);
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => {
                traversal_issue(&mut outcome, &mut issue_sequence, Some(relative_path));
                continue;
            }
        };

        if file_type.is_symlink() {
            outcome.coverage.skipped_symlinks += 1;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "symlink_skipped",
                IssueSeverity::Warning,
                "Leakline does not follow symbolic links.",
                Some(relative_path),
            );
            continue;
        }

        if is_vcs_metadata(&path) {
            outcome.coverage.excluded_vcs_entries += 1;
            continue;
        }

        // Keep installed dependencies outside the default repository scope.
        // The explicitly selected root is never excluded by its own name.
        if file_type.is_dir()
            && matches!(
                entry.file_name().to_str(),
                Some(".venv" | "venv" | "node_modules")
            )
        {
            outcome.coverage.excluded_dependency_directories += 1;
            report_progress(&mut on_progress, &outcome.coverage);
            continue;
        }

        if file_type.is_dir() {
            if stack.len() >= limits.max_directory_depth {
                outcome.coverage.resource_limit_reached = true;
                push_issue(
                    &mut outcome.issues,
                    &mut issue_sequence,
                    IssueStage::Discovery,
                    "directory_depth_limit",
                    IssueSeverity::Error,
                    "Directory depth limit reached; coverage is incomplete.",
                    Some(relative_path),
                );
                continue;
            }
            let child = stack
                .last()
                .expect("parent frame")
                .directory
                .open_dir_nofollow(entry.file_name())
                .and_then(|directory| {
                    let entries = directory.entries()?;
                    Ok(DirectoryFrame {
                        directory,
                        entries,
                        relative_path: relative,
                    })
                });
            match child {
                Ok(frame) => stack.push(frame),
                Err(_) => traversal_issue(&mut outcome, &mut issue_sequence, Some(relative_path)),
            }
            continue;
        }
        if !file_type.is_file() {
            outcome.coverage.unsupported_entries += 1;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "unsupported_entry",
                IssueSeverity::Warning,
                "Only regular files and directories are supported; this entry was not scanned.",
                Some(relative_path),
            );
            continue;
        }

        outcome.coverage.discovered_files += 1;

        if !is_allowed_extension(path.extension()) && !is_allowed_filename(path.file_name()) {
            outcome.coverage.skipped_by_policy += 1;
            report_progress(&mut on_progress, &outcome.coverage);
            continue;
        }

        outcome.coverage.eligible_files += 1;
        if outcome.coverage.eligible_files > limits.max_candidate_files {
            outcome.coverage.candidate_limit_reached = true;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "candidate_limit_reached",
                IssueSeverity::Error,
                "Leakline stopped discovery because the candidate file limit was reached.",
                Some(relative_path),
            );
            break;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                outcome.coverage.unreadable_files += 1;
                push_issue(
                    &mut outcome.issues,
                    &mut issue_sequence,
                    IssueStage::Discovery,
                    "metadata_unavailable",
                    IssueSeverity::Error,
                    "Leakline could not read file metadata.",
                    Some(relative_path),
                );
                continue;
            }
        };

        let size_bytes = metadata.len();
        if size_bytes > limits.max_file_size_bytes {
            outcome.coverage.skipped_oversized += 1;
            push_issue(
                &mut outcome.issues,
                &mut issue_sequence,
                IssueStage::Discovery,
                "file_too_large",
                IssueSeverity::Warning,
                "Leakline skipped a candidate file because it exceeds the configured size limit.",
                Some(relative_path),
            );
            continue;
        }

        outcome.coverage.selected_files += 1;
        outcome.coverage.selected_bytes += size_bytes;
        outcome.files.push(DiscoveredFile {
            absolute_path: path.to_path_buf(),
            relative_path,
            size_bytes,
        });
        report_progress(&mut on_progress, &outcome.coverage);
    }

    outcome
}

fn traversal_issue(
    outcome: &mut DiscoveryOutcome,
    sequence: &mut u64,
    relative_path: Option<String>,
) {
    outcome.coverage.traversal_errors += 1;
    push_issue(
        &mut outcome.issues,
        sequence,
        IssueStage::Discovery,
        "traversal_error",
        IssueSeverity::Error,
        "Leakline could not traverse a path in the selected target.",
        relative_path,
    );
}

fn report_progress(on_progress: &mut impl FnMut(&CoverageSummary), coverage: &CoverageSummary) {
    if coverage.discovered_files == 1 || coverage.discovered_files.is_multiple_of(250) {
        on_progress(coverage);
    }
}

fn is_vcs_metadata(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(".git" | ".hg" | ".svn")
    )
}

fn push_issue(
    issues: &mut Vec<ScanIssue>,
    issue_sequence: &mut u64,
    stage: IssueStage,
    code: &str,
    severity: IssueSeverity,
    message: &str,
    relative_path: Option<String>,
) {
    *issue_sequence += 1;
    issues.push(ScanIssue {
        issue_id: format!("discovery-{}", issue_sequence),
        stage,
        code: code.to_owned(),
        severity,
        message: message.to_owned(),
        relative_path,
        scanner_id: None,
    });
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::discover;
    use crate::scanner::limits::ScanLimits;

    static NEXT_FIXTURE_ID: AtomicUsize = AtomicUsize::new(0);

    fn fixture_path(name: &str) -> PathBuf {
        let id = NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "leakline-discovery-test-{}-{}-{}",
            std::process::id(),
            name,
            id
        ))
    }

    #[cfg(unix)]
    #[test]
    fn discovery_remains_anchored_when_root_path_is_replaced() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("repo");
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("id_ed25519"),
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
        let canonical = fs::canonicalize(&root).unwrap();
        let directory = crate::scanner::reader::open_root(&canonical).unwrap();
        fs::rename(&root, fixture.path().join("original")).unwrap();
        fs::create_dir(&root).unwrap();
        fs::write(root.join("replacement.py"), "print('clean')").unwrap();
        let outcome = super::discover_open_root(
            &canonical,
            &directory,
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        );
        assert_eq!(outcome.files.len(), 1);
        assert_eq!(outcome.files[0].relative_path, "id_ed25519");
        assert!(outcome.issues.is_empty());
        let mut content = String::new();
        use std::io::Read;
        crate::scanner::reader::open_file(&directory, std::path::Path::new("id_ed25519"))
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert!(content.contains("OPENSSH PRIVATE KEY"));
    }

    #[cfg(unix)]
    #[test]
    fn reports_socket_entries_without_opening_them() {
        let fixture = tempfile::tempdir().unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(fixture.path().join("agent.sock")).unwrap();
        let outcome = discover(
            fixture.path(),
            ScanLimits::default(),
            &AtomicBool::new(false),
            |_| {},
        );
        assert_eq!(outcome.coverage.unsupported_entries, 1);
        assert_eq!(outcome.coverage.selected_files, 0);
        assert!(outcome
            .issues
            .iter()
            .any(|issue| issue.code == "unsupported_entry"));
    }

    #[test]
    fn bounds_directory_depth_and_total_entries() {
        let fixture = tempfile::tempdir().unwrap();
        fs::create_dir_all(fixture.path().join("a/b/c")).unwrap();
        let cancellation = AtomicBool::new(false);
        for (limits, code) in [
            (
                ScanLimits {
                    max_directory_depth: 2,
                    ..Default::default()
                },
                "directory_depth_limit",
            ),
            (
                ScanLimits {
                    max_discovery_entries: 1,
                    ..Default::default()
                },
                "discovery_entry_limit",
            ),
        ] {
            let outcome = discover(fixture.path(), limits, &cancellation, |_| {});
            assert!(outcome.coverage.resource_limit_reached);
            assert!(outcome.issues.iter().any(|issue| issue.code == code));
        }
    }

    #[test]
    fn records_vcs_exclusions_and_oversized_candidates() {
        let root = fixture_path("coverage");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "should not be discovered").unwrap();
        fs::write(root.join("eligible.rs"), "fn main() {}").unwrap();
        fs::write(root.join("ignored.bin"), "not a candidate").unwrap();
        fs::write(root.join("large.env"), "0123456789").unwrap();

        let cancellation = AtomicBool::new(false);
        let outcome = discover(
            &root,
            ScanLimits {
                max_file_size_bytes: 8,
                max_candidate_files: 100,
                ..ScanLimits::default()
            },
            &cancellation,
            |_| {},
        );

        assert_eq!(outcome.coverage.selected_files, 0);
        assert_eq!(outcome.coverage.excluded_vcs_entries, 1);
        assert_eq!(outcome.coverage.skipped_by_policy, 1);
        assert_eq!(outcome.coverage.skipped_oversized, 2);
        assert!(outcome
            .issues
            .iter()
            .any(|issue| issue.code == "file_too_large"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dependency_exclusions_are_counted_and_explicit_targets_still_scan() {
        let root = fixture_path("dependencies");
        for directory in [".venv", "venv", "node_modules"] {
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::write(
                root.join(directory).join("config.py"),
                "password = 'fixture-only'",
            )
            .unwrap();
        }
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/app.py"), "password = 'fixture-only'").unwrap();
        fs::write(root.join(".env"), "password=fixture-only").unwrap();
        let cancellation = AtomicBool::new(false);
        let outcome = discover(&root, ScanLimits::default(), &cancellation, |_| {});
        assert_eq!(outcome.coverage.excluded_dependency_directories, 3);
        assert_eq!(outcome.coverage.selected_files, 2);
        assert!(outcome.issues.is_empty());
        let explicit = discover(
            &root.join(".venv"),
            ScanLimits::default(),
            &cancellation,
            |_| {},
        );
        assert_eq!(explicit.coverage.selected_files, 1);
        assert_eq!(explicit.coverage.excluded_dependency_directories, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_candidate_limit_as_partial_coverage() {
        let root = fixture_path("limit");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("one.rs"), "one").unwrap();
        fs::write(root.join("two.rs"), "two").unwrap();

        let cancellation = AtomicBool::new(false);
        let outcome = discover(
            &root,
            ScanLimits {
                max_file_size_bytes: 100,
                max_candidate_files: 1,
                ..ScanLimits::default()
            },
            &cancellation,
            |_| {},
        );

        assert!(outcome.coverage.candidate_limit_reached);
        assert_eq!(outcome.coverage.selected_files, 1);
        assert!(outcome
            .issues
            .iter()
            .any(|issue| issue.code == "candidate_limit_reached"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reports_symlinks_without_following_them() {
        use std::os::unix::fs::symlink;

        let root = fixture_path("symlink");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("real.rs"), "real").unwrap();
        symlink(root.join("real.rs"), root.join("linked.rs")).unwrap();

        let cancellation = AtomicBool::new(false);
        let outcome = discover(&root, ScanLimits::default(), &cancellation, |_| {});

        assert_eq!(outcome.coverage.selected_files, 1);
        assert_eq!(outcome.coverage.skipped_symlinks, 1);
        assert!(outcome
            .issues
            .iter()
            .any(|issue| issue.code == "symlink_skipped"));
        fs::remove_dir_all(root).unwrap();
    }
}
