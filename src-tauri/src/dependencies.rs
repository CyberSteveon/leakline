use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

#[derive(Serialize, Deserialize, Default)]
pub struct DependencyStatus {
    pub gitleaks_installed: bool,
    pub semgrep_installed: bool,
}

#[cfg(target_os = "macos")]
const OS_NAME: &str = "darwin";
#[cfg(target_os = "linux")]
const OS_NAME: &str = "linux";
#[cfg(target_os = "windows")]
const OS_NAME: &str = "windows";

#[cfg(target_arch = "x86_64")]
const ARCH_NAME: &str = "x64";
#[cfg(target_arch = "aarch64")]
const ARCH_NAME: &str = "arm64";

// Note: actual versions might need to be adjusted or made configurable.
const GITLEAKS_VERSION: &str = "8.18.2";
// Semgrep binaries on GitHub are currently under semgrep-core or semgrep.
const SEMGREP_VERSION: &str = "1.85.0";

fn get_app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    app.path().app_data_dir().map_err(|e| e.to_string())
}

pub fn get_status(app: &AppHandle) -> Result<DependencyStatus, String> {
    let data_dir = get_app_data_dir(app)?;
    let gitleaks_path = data_dir.join(if cfg!(windows) {
        "gitleaks.exe"
    } else {
        "gitleaks"
    });
    let semgrep_path = data_dir.join(if cfg!(windows) {
        "semgrep.exe"
    } else {
        "semgrep"
    });

    Ok(DependencyStatus {
        gitleaks_installed: executable_available(&gitleaks_path),
        semgrep_installed: executable_available(&semgrep_path),
    })
}

/// A file's existence alone is not evidence that it is an executable scanner.
/// Probe without retaining tool output, and reap unsuccessful or stalled children.
fn executable_available(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(mut child) = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn install(app: &AppHandle) -> Result<(), String> {
    let data_dir = get_app_data_dir(app)?;
    if !data_dir.exists() {
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    }

    install_gitleaks(&data_dir)?;
    install_semgrep(&data_dir)?;

    Ok(())
}

fn install_gitleaks(data_dir: &Path) -> Result<(), String> {
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let url = format!(
        "https://github.com/gitleaks/gitleaks/releases/download/v{}/gitleaks_{}_{}_{}.{}",
        GITLEAKS_VERSION, GITLEAKS_VERSION, OS_NAME, ARCH_NAME, ext
    );

    let archive_path = data_dir.join(format!("gitleaks.{}", ext));
    download_file(&url, &archive_path)?;

    if ext == "zip" {
        extract_zip(&archive_path, data_dir)?;
    } else {
        extract_tar_gz(&archive_path, data_dir)?;
    }

    // Ensure executable permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bin_path = data_dir.join("gitleaks");
        if let Ok(mut perms) = fs::metadata(&bin_path).map(|m| m.permissions()) {
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&bin_path, perms);
        }
    }

    let _ = fs::remove_file(archive_path);
    let binary = data_dir.join(if cfg!(windows) {
        "gitleaks.exe"
    } else {
        "gitleaks"
    });
    if !executable_available(&binary) {
        return Err("Gitleaks was downloaded but could not run successfully.".into());
    }
    Ok(())
}

fn install_semgrep(data_dir: &Path) -> Result<(), String> {
    // Release availability varies by platform. Download/extraction failures must
    // remain errors; never create a placeholder executable.
    let os_str = if cfg!(target_os = "macos") {
        "macos"
    } else {
        OS_NAME
    };
    let arch_str = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "arm64"
    };
    let ext = "zip";

    let url = format!(
        "https://github.com/semgrep/semgrep/releases/download/v{}/semgrep-v{}-{}-{}.{}",
        SEMGREP_VERSION, SEMGREP_VERSION, os_str, arch_str, ext
    );

    let archive_path = data_dir.join(format!("semgrep.{}", ext));

    download_file(&url, &archive_path)?;
    extract_zip(&archive_path, data_dir)?;
    let bin_path = data_dir.join(if cfg!(windows) {
        "semgrep.exe"
    } else {
        "semgrep"
    });
    if !bin_path.is_file() {
        return Err("Semgrep archive did not contain the expected executable.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755))
            .map_err(|error| error.to_string())?;
    }
    fs::remove_file(archive_path).map_err(|error| error.to_string())?;
    if !executable_available(&bin_path) {
        return Err("Semgrep was downloaded but could not run successfully.".into());
    }

    Ok(())
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    let response = reqwest::blocking::get(url).map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "Failed to download {}: HTTP {}",
            url,
            response.status()
        ));
    }

    let mut file = fs::File::create(dest).map_err(|e| e.to_string())?;
    let content = response.bytes().map_err(|e| e.to_string())?;
    io::copy(&mut content.as_ref(), &mut file).map_err(|e| e.to_string())?;
    Ok(())
}

fn extract_zip(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = fs::File::open(archive_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    archive.extract(dest_dir).map_err(|e| e.to_string())?;
    Ok(())
}

fn extract_tar_gz(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = fs::File::open(archive_path).map_err(|e| e.to_string())?;
    let tar = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(tar);
    archive.unpack(dest_dir).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn uninstall(app: &AppHandle, tool_name: &str) -> Result<(), String> {
    let data_dir = get_app_data_dir(app)?;
    let bin_name = match tool_name {
        "gitleaks" => {
            if cfg!(windows) {
                "gitleaks.exe"
            } else {
                "gitleaks"
            }
        }
        "semgrep" => {
            if cfg!(windows) {
                "semgrep.exe"
            } else {
                "semgrep"
            }
        }
        _ => return Err(format!("Unknown tool: {}", tool_name)),
    };
    let bin_path = data_dir.join(bin_name);
    if bin_path.exists() {
        fs::remove_file(bin_path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_directory_and_placeholder_are_not_installed() {
        let root = tempfile::tempdir().unwrap();
        assert!(!executable_available(root.path()));
        let binary = root.path().join("scanner");
        assert!(!executable_available(&binary));
        fs::write(&binary, b"dummy").unwrap();
        assert!(!executable_available(&binary));
    }

    #[test]
    fn corrupt_archive_returns_failure_without_creating_a_scanner() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("invalid.zip");
        fs::write(&archive, b"invalid archive").unwrap();
        assert!(extract_zip(&archive, root.path()).is_err());
        assert!(!root.path().join("semgrep").exists());
        assert!(!root.path().join("semgrep.exe").exists());
    }
}
