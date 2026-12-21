//! Cross-platform atomic self-updater with pre-swap canary verification,
//! same-directory staged candidate replacement, and automatic rollback.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::manifest::DefaultManifestEngine;
use crate::models::{ReleaseManifest, TargetTriple, UpdatePlan, UpdateResult};
use crate::traits::{ReleaseVerifier, UpdateManager};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Atomic self-update engine providing resilient binary replacement with automatic rollback.
#[derive(Debug, Default, Clone, Copy)]
pub struct AtomicUpdateEngine;

impl AtomicUpdateEngine {
    /// Checks whether the binary is running in a managed package manager or container environment.
    pub fn check_managed_environment(exe_path: &Path) -> Result<(), DistError> {
        if Path::new("/.dockerenv").exists() {
            return Err(DistError::ManagedEnvironment(
                "Aegix is running inside a container environment (/.dockerenv detected); self-update disabled in immutable containers"
                    .to_string(),
            ));
        }

        let path_str = exe_path.to_string_lossy();
        if path_str.starts_with("/usr/bin")
            || path_str.starts_with("/usr/local/bin") && path_str.contains("brew")
            || path_str.starts_with("/opt/homebrew")
        {
            tracing::warn!(
                "Executable appears to be installed via system package manager: {}",
                path_str
            );
        }

        Ok(())
    }

    #[cfg(unix)]
    pub fn set_executable_permissions(path: &Path) -> Result<(), DistError> {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub fn set_executable_permissions(_path: &Path) -> Result<(), DistError> {
        Ok(())
    }

    /// Executes canary smoke test on candidate binary prior to swapping active binary.
    pub fn verify_canary(candidate_path: &Path) -> Result<(), DistError> {
        Self::set_executable_permissions(candidate_path)?;

        let output = Command::new(candidate_path)
            .arg("--version")
            .output()
            .map_err(|e| DistError::SelfTestFailed {
                exit_code: None,
                stderr: format!("Failed to spawn canary process: {}", e),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(DistError::SelfTestFailed {
                exit_code: output.status.code(),
                stderr,
            });
        }

        Ok(())
    }

    /// Removes a file if it exists, treating "not found" as success.
    fn remove_if_exists(path: &Path) -> Result<(), DistError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(DistError::Io(error)),
        }
    }

    /// Replaces `to` with `from` using same-directory rename semantics.
    ///
    /// On Unix `rename` replaces the destination atomically. On Windows the
    /// destination is renamed aside first, restored if the swap fails, and
    /// removed only after the new file is in place. Callers keep both paths in
    /// the same directory, never across devices.
    fn replace_file(from: &Path, to: &Path) -> Result<(), DistError> {
        aegix_core::safe_fs::replace_file(from, to).map_err(DistError::Io)
    }

    /// Copies the verified staged binary next to the active binary and flushes
    /// it to disk. Keeping the final renames on one volume means EXDEV cannot
    /// strike between the stages. The extension is preserved because Windows
    /// executes by file type and tooling expects `aegix.exe` to keep its suffix.
    fn stage_candidate(plan: &UpdatePlan) -> Result<PathBuf, DistError> {
        let parent_dir = plan
            .active_binary_path
            .parent()
            .ok_or_else(|| DistError::NotFound(plan.active_binary_path.clone()))?;
        let extension = plan
            .active_binary_path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let candidate_name = if extension.is_empty() {
            format!(".aegix.new.{}", std::process::id())
        } else {
            format!(".aegix.new.{}.{}", std::process::id(), extension)
        };
        let candidate = parent_dir.join(candidate_name);

        Self::remove_if_exists(&candidate)?;
        fs::copy(&plan.staged_binary_path, &candidate)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&candidate)?
            .sync_all()?;
        Self::set_executable_permissions(&candidate)?;
        Ok(candidate)
    }

    /// Safely performs atomic replacement of active binary with cross-device link mitigation.
    #[cfg_attr(windows, allow(dead_code))]
    fn execute_atomic_swap(plan: &UpdatePlan) -> Result<(), DistError> {
        Self::set_executable_permissions(&plan.staged_binary_path)?;

        // Copy the verified staged binary next to the active binary first. The
        // final renames then stay on one volume, so EXDEV cannot strike between
        // the stages, and the copy can be flushed before anything is swapped.
        let candidate = Self::stage_candidate(plan)?;

        // Phase 1: Rename active executable away to backup location. The stale
        // backup (for example from a crashed previous run) is discarded first
        // because Windows will not rename over an existing file.
        let had_active = plan.active_binary_path.exists();
        if had_active {
            Self::remove_if_exists(&plan.backup_binary_path)?;
            if let Err(error) = fs::rename(&plan.active_binary_path, &plan.backup_binary_path) {
                let _ = Self::remove_if_exists(&candidate);
                return Err(DistError::Io(error));
            }
        }

        // Phase 2: Move the staged candidate into the active path
        if let Err(error) = fs::rename(&candidate, &plan.active_binary_path) {
            let _ = Self::remove_if_exists(&candidate);
            // Rollback active from backup immediately on swap failure
            if had_active && plan.backup_binary_path.exists() {
                let _ = Self::replace_file(&plan.backup_binary_path, &plan.active_binary_path);
            }
            return Err(DistError::Io(error));
        }

        // The staged source is consumed on success, matching the old rename
        // behaviour. Failure to delete it must not undo a healthy update.
        let _ = fs::remove_file(&plan.staged_binary_path);
        Ok(())
    }

    /// Schedules a detached PowerShell helper that replaces the active binary
    /// after this process exits, because Windows keeps a running executable
    /// image locked. The helper verifies the new binary, rolls back on failure,
    /// and writes its outcome to a log beside the executable.
    #[cfg(windows)]
    fn schedule_deferred_update(plan: &UpdatePlan, parent_pid: u32) -> Result<PathBuf, DistError> {
        let candidate = Self::stage_candidate(plan)?;
        let parent_dir = plan
            .active_binary_path
            .parent()
            .ok_or_else(|| DistError::NotFound(plan.active_binary_path.clone()))?;
        let log_path = parent_dir.join(format!(".aegix-update.{}.log", std::process::id()));
        let script_path = std::env::temp_dir().join(format!(
            "aegix-update-{}-{}.ps1",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));

        // The helper is a normal PowerShell script; paths arrive through the
        // environment so quoting never has to survive another shell layer.
        fs::write(
            &script_path,
            r#"$ErrorActionPreference = 'Stop'
$parentPid = [int]$env:AEGIX_UPDATE_PARENT_PID
$active = $env:AEGIX_UPDATE_ACTIVE
$candidate = $env:AEGIX_UPDATE_CANDIDATE
$backup = $env:AEGIX_UPDATE_BACKUP
$staged = $env:AEGIX_UPDATE_STAGED
$log = $env:AEGIX_UPDATE_LOG

function Write-UpdateLog([string]$message) {
    try { Add-Content -LiteralPath $log -Value "$(Get-Date -Format o) $message" } catch {}
}

try {
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $parentPid -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 200
    }
    if (Get-Process -Id $parentPid -ErrorAction SilentlyContinue) {
        throw "timed out waiting for process $parentPid to exit"
    }
    Start-Sleep -Milliseconds 250

    $moved = $false
    for ($attempt = 0; $attempt -lt 100; $attempt++) {
        try {
            if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force }
            Move-Item -LiteralPath $active -Destination $backup -Force
            $moved = $true
            break
        } catch {
            Start-Sleep -Milliseconds 100
        }
    }
    if (-not $moved) { throw 'could not move the active binary aside' }

    try {
        Move-Item -LiteralPath $candidate -Destination $active -Force
        & $active --version | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "new binary failed --version with exit code $LASTEXITCODE"
        }
        Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        Write-UpdateLog 'update applied successfully'
    } catch {
        if (Test-Path -LiteralPath $active) {
            Remove-Item -LiteralPath $active -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $backup) {
            Move-Item -LiteralPath $backup -Destination $active -Force
        }
        throw
    }
} catch {
    Write-UpdateLog "update failed: $($_.Exception.Message)"
} finally {
    Remove-Item -LiteralPath $env:AEGIX_UPDATE_SCRIPT -Force -ErrorAction SilentlyContinue
}
"#,
        )?;

        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script_path)
            .env("AEGIX_UPDATE_PARENT_PID", parent_pid.to_string())
            .env("AEGIX_UPDATE_ACTIVE", &plan.active_binary_path)
            .env("AEGIX_UPDATE_CANDIDATE", &candidate)
            .env("AEGIX_UPDATE_BACKUP", &plan.backup_binary_path)
            .env("AEGIX_UPDATE_STAGED", &plan.staged_binary_path)
            .env("AEGIX_UPDATE_LOG", &log_path)
            .env("AEGIX_UPDATE_SCRIPT", &script_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command.spawn()?;
        Ok(log_path)
    }
}

impl UpdateManager for AtomicUpdateEngine {
    fn plan_update(
        &self,
        current_version: &str,
        manifest: &ReleaseManifest,
        target_triple: TargetTriple,
        staged_binary: &Path,
    ) -> Result<UpdatePlan, DistError> {
        let verifier = DefaultManifestEngine;
        verifier.check_version_monotonicity(current_version, &manifest.platform_version)?;

        let asset = manifest
            .assets
            .iter()
            .find(|a| a.target_triple == target_triple)
            .ok_or_else(|| DistError::UnsupportedTarget(target_triple.to_string()))?;

        // Pre-validate staged binary digest
        verifier.verify_checksum(staged_binary, &asset.sha256)?;

        let active_binary_path = std::env::current_exe()?;
        Self::check_managed_environment(&active_binary_path)?;

        // Windows keeps a running executable image locked: it cannot be renamed
        // or deleted by the process that is executing it. Fail clearly instead
        // of letting the swap fail halfway with a sharing violation.
        #[cfg(windows)]
        {
            let _ = active_binary_path;
            Err(DistError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "self-update cannot replace the running aegix.exe in place on Windows; close Aegix and run install.ps1 or replace the binary from outside the process",
            )))
        }

        #[cfg(not(windows))]
        {
            let parent_dir = active_binary_path
                .parent()
                .ok_or_else(|| DistError::NotFound(active_binary_path.clone()))?;

            let pid = std::process::id();
            let backup_binary_path = parent_dir.join(format!(".aegix.bak.{}", pid));

            Ok(UpdatePlan {
                current_version: current_version.to_string(),
                target_version: manifest.platform_version.clone(),
                target_triple,
                staged_binary_path: staged_binary.to_path_buf(),
                active_binary_path,
                backup_binary_path,
                expected_sha256: asset.sha256.clone(),
            })
        }
    }

    fn apply_atomic_update(&self, plan: &UpdatePlan) -> Result<UpdateResult, DistError> {
        // Pre-swap Canary Verification: smoke test the staged binary before touching active
        Self::verify_canary(&plan.staged_binary_path)?;

        #[cfg(windows)]
        {
            // Windows keeps a running executable image locked, so the swap is
            // delegated to a detached helper that waits for this process to
            // exit. The staged binary is copied into the active directory now
            // so the later rename cannot cross volumes.
            let log_path = Self::schedule_deferred_update(plan, std::process::id())?;
            Ok(UpdateResult {
                previous_version: plan.current_version.clone(),
                updated_version: plan.target_version.clone(),
                active_path: plan.active_binary_path.clone(),
                success: true,
                message: format!(
                    "Update to v{} scheduled; it will be applied after Aegix exits. See {}",
                    plan.target_version,
                    log_path.display()
                ),
            })
        }

        #[cfg(not(windows))]
        {
            // Execute atomic replacement
            Self::execute_atomic_swap(plan)?;

            // Post-swap smoke test on the active binary path
            let post_swap_status = Command::new(&plan.active_binary_path)
                .arg("--version")
                .output();

            let healthy = match post_swap_status {
                Ok(out) => out.status.success(),
                Err(_) => false,
            };

            if !healthy {
                // Trigger automatic rollback!
                if let Err(rollback_err) = self.rollback_update(plan) {
                    return Err(DistError::RollbackFailed {
                        primary_error: "Post-swap verification failed".into(),
                        rollback_error: rollback_err.to_string(),
                    });
                }
                return Err(DistError::SelfTestFailed {
                    exit_code: None,
                    stderr: "Active binary failed post-update health check; automatically reverted to backup"
                        .into(),
                });
            }

            // Clean up backup on successful execution
            if plan.backup_binary_path.exists() {
                let _ = fs::remove_file(&plan.backup_binary_path);
            }

            Ok(UpdateResult {
                previous_version: plan.current_version.clone(),
                updated_version: plan.target_version.clone(),
                active_path: plan.active_binary_path.clone(),
                success: true,
                message: format!("Successfully updated Aegix to v{}", plan.target_version),
            })
        }
    }

    fn rollback_update(&self, plan: &UpdatePlan) -> Result<(), DistError> {
        if plan.backup_binary_path.exists() {
            Self::replace_file(&plan.backup_binary_path, &plan.active_binary_path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_canary_failure_on_non_executable() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_canary_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let invalid_binary = temp_dir.join("broken.bin");
        std::fs::write(&invalid_binary, b"this is not an executable elf/pe file").unwrap();

        let res = AtomicUpdateEngine::verify_canary(&invalid_binary);
        assert!(res.is_err());
        assert!(matches!(res.unwrap_err(), DistError::SelfTestFailed { .. }));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_deferred_update_applies_after_parent_exits() {
        use std::time::{Duration, Instant};

        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_deferred_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("aegix_active.cmd");
        let staged_path = temp_dir.join("aegix_staged.cmd");
        let backup_path = temp_dir.join("aegix_backup.cmd");
        let old_content = b"@echo off\r\nrem old\r\nexit /b 0\r\n";
        let new_content = b"@echo off\r\nrem new\r\nexit /b 0\r\n";
        std::fs::write(&active_path, old_content).unwrap();
        std::fs::write(&staged_path, new_content).unwrap();

        let mut parent = Command::new("cmd")
            .args(["/C", "ping -n 3 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn parent placeholder");
        let parent_pid = parent.id();

        let plan = UpdatePlan {
            current_version: "0.9.0".to_string(),
            target_version: "0.9.1".to_string(),
            target_triple: TargetTriple::X86_64PcWindowsMsvc,
            staged_binary_path: staged_path.clone(),
            active_binary_path: active_path.clone(),
            backup_binary_path: backup_path.clone(),
            expected_sha256: "dummy".to_string(),
        };

        let log_path =
            AtomicUpdateEngine::schedule_deferred_update(&plan, parent_pid).expect("schedule");
        assert_eq!(std::fs::read(&active_path).unwrap(), old_content);

        parent.wait().expect("wait parent");
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if std::fs::read(&active_path).unwrap_or_default() == new_content
                && log.contains("update applied successfully")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        assert_eq!(std::fs::read(&active_path).unwrap(), new_content);
        assert!(!backup_path.exists(), "backup should be removed on success");
        assert!(!staged_path.exists(), "staged binary should be consumed");
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            log.contains("update applied successfully"),
            "unexpected update log: {log}"
        );
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_plan_update_and_atomic_swap_flow() {
        let temp_dir = std::env::temp_dir().join(format!("aegix_test_swap_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let active_path = temp_dir.join("aegix_active");
        let staged_path = temp_dir.join("aegix_staged");
        let backup_path = temp_dir.join("aegix_backup");

        std::fs::write(&active_path, b"active_v0.9.0").unwrap();
        std::fs::write(&staged_path, b"staged_v0.9.1").unwrap();

        let plan = UpdatePlan {
            current_version: "0.9.0".to_string(),
            target_version: "0.9.1".to_string(),
            target_triple: TargetTriple::X86_64UnknownLinuxMusl,
            staged_binary_path: staged_path.clone(),
            active_binary_path: active_path.clone(),
            backup_binary_path: backup_path.clone(),
            expected_sha256: "dummy".to_string(),
        };

        // Test atomic swap execution directly
        AtomicUpdateEngine::execute_atomic_swap(&plan).expect("execute swap");

        assert!(active_path.exists());
        assert_eq!(std::fs::read(&active_path).unwrap(), b"staged_v0.9.1");
        assert!(!staged_path.exists());
        assert!(backup_path.exists());
        assert_eq!(std::fs::read(&backup_path).unwrap(), b"active_v0.9.0");

        // Test rollback
        let engine = AtomicUpdateEngine;
        engine.rollback_update(&plan).expect("rollback");

        assert_eq!(std::fs::read(&active_path).unwrap(), b"active_v0.9.0");
        assert!(!backup_path.exists());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_atomic_swap_replaces_stale_backup() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_stale_backup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("aegix_active");
        let staged_path = temp_dir.join("aegix_staged");
        let backup_path = temp_dir.join("aegix_backup");
        std::fs::write(&active_path, b"active").unwrap();
        std::fs::write(&staged_path, b"staged").unwrap();
        std::fs::write(&backup_path, b"stale-backup").unwrap();

        let plan = UpdatePlan {
            current_version: "0.9.0".to_string(),
            target_version: "0.9.1".to_string(),
            target_triple: TargetTriple::X86_64UnknownLinuxMusl,
            staged_binary_path: staged_path,
            active_binary_path: active_path.clone(),
            backup_binary_path: backup_path.clone(),
            expected_sha256: "dummy".to_string(),
        };

        AtomicUpdateEngine::execute_atomic_swap(&plan).expect("execute swap");

        assert_eq!(std::fs::read(&active_path).unwrap(), b"staged");
        assert_eq!(std::fs::read(&backup_path).unwrap(), b"active");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_atomic_swap_first_install_without_backup() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_first_install_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let active_path = temp_dir.join("aegix_active");
        let staged_path = temp_dir.join("aegix_staged");
        let backup_path = temp_dir.join("aegix_backup");
        std::fs::write(&staged_path, b"staged").unwrap();

        let plan = UpdatePlan {
            current_version: "0.9.0".to_string(),
            target_version: "0.9.1".to_string(),
            target_triple: TargetTriple::X86_64UnknownLinuxMusl,
            staged_binary_path: staged_path,
            active_binary_path: active_path.clone(),
            backup_binary_path: backup_path.clone(),
            expected_sha256: "dummy".to_string(),
        };

        AtomicUpdateEngine::execute_atomic_swap(&plan).expect("execute swap");

        assert_eq!(std::fs::read(&active_path).unwrap(), b"staged");
        assert!(!backup_path.exists());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
