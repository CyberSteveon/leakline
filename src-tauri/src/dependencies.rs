//! Compatibility commands for the native-only preview. Never probe or download
//! executables: even running `--version` executes code on the user's machine.
use serde::Serialize;
use std::{fs, path::PathBuf};
use tauri::{AppHandle, Manager};

#[derive(Serialize, Default)]
pub struct DependencyStatus {
    pub gitleaks_installed: bool,
    pub semgrep_installed: bool,
    pub enabled: bool,
}

fn get_app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map_err(|_| "Application data directory unavailable.".into())
}

pub fn get_status(_: &AppHandle) -> Result<DependencyStatus, String> {
    Ok(DependencyStatus::default())
}

pub fn install(_: &AppHandle) -> Result<(), String> {
    Err("External scanner installation is disabled in this native-only release.".into())
}

// Keep explicit removal available for files installed by older versions.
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
