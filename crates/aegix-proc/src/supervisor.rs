use crate::options::ProcessOptions;
use crate::output::ProcessOutput;
use aegix_core::error::{AegixError, ProcessError};
#[cfg(unix)]
use nix::sys::signal::{killpg, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
#[cfg(windows)]
use process_wrap::tokio::{CommandWrap, JobObject, KillOnDrop};
use std::process::Stdio;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// Environment variables inherited from the parent process.
///
/// Everything else is dropped so engagement keys (`AEGIX_SCOPE_KEY`), cloud
/// credentials (`AWS_*`), and other ambient secrets cannot leak into
/// third-party scanners such as nuclei or schemathesis.
#[cfg(not(windows))]
const SAFE_INHERITED_ENV: [&str; 3] = ["PATH", "HOME", "LANG"];

/// Minimal Windows environment needed to resolve executables and temporary
/// files. Credential-bearing locations such as `APPDATA` are not inherited.
#[cfg(windows)]
const SAFE_INHERITED_ENV: [&str; 12] = [
    "PATH",
    "HOME",
    "LANG",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "PROGRAMFILES",
    "PROGRAMDATA",
];

/// Execute a subprocess under strict sandboxing, timeout, and buffer boundaries.
pub async fn execute_process(options: ProcessOptions) -> Result<ProcessOutput, AegixError> {
    let start_time = Instant::now();
    let mut cmd = Command::new(&options.command);

    cmd.args(&options.args);

    if let Some(ref cwd) = options.current_dir {
        cmd.current_dir(cwd);
    }

    // Start from an empty environment, then inherit only the non-secret
    // variables a normal CLI needs to resolve binaries and certificates.
    cmd.env_clear();
    for key in SAFE_INHERITED_ENV {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }

    // Explicit per-call overrides are trusted caller input.
    for (k, v) in &options.envs {
        cmd.env(k, v);
    }

    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Reap the child even if the caller drops the future early.
    cmd.kill_on_drop(true);

    // Unix process-group isolation: ensures child and any spawned descendants
    // belong to a separate process group and cannot survive parent timeout.
    // `process_group` is a safe std API; no `pre_exec` unsafe block is needed.
    #[cfg(unix)]
    cmd.process_group(0);

    // Windows process-tree isolation: `JobObject` spawns the child suspended,
    // assigns it to a job object, then resumes it, so no descendant can be
    // created outside the job. `KillOnDrop` turns on kill-on-job-close, so
    // dropping the child (including on timeout/cancellation) terminates every
    // process in the job.
    #[cfg(windows)]
    let mut child = {
        let mut wrapped = CommandWrap::from(cmd);
        wrapped.wrap(JobObject).wrap(KillOnDrop);
        wrapped.spawn().map_err(|e| {
            AegixError::Process(ProcessError::ExecutionFailed {
                command: options.command.clone(),
                source: e,
            })
        })?
    };

    #[cfg(not(windows))]
    let mut child = cmd.spawn().map_err(|e| {
        AegixError::Process(ProcessError::ExecutionFailed {
            command: options.command.clone(),
            source: e,
        })
    })?;

    // A pid must fit in a positive i32 before it can be used with killpg.
    #[cfg(unix)]
    let child_pid = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 0)
        .map(Pid::from_raw);

    #[cfg(windows)]
    let mut stdout_pipe = child.stdout().take();
    #[cfg(windows)]
    let mut stderr_pipe = child.stderr().take();
    #[cfg(not(windows))]
    let mut stdout_pipe = child.stdout.take();
    #[cfg(not(windows))]
    let mut stderr_pipe = child.stderr.take();

    let max_bytes = options.max_output_bytes;
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut truncated = false;

    let read_future = async {
        let mut out_chunk = [0u8; 4096];
        let mut err_chunk = [0u8; 4096];

        loop {
            tokio::select! {
                res = async {
                    if let Some(ref mut pipe) = stdout_pipe {
                        pipe.read(&mut out_chunk).await
                    } else {
                        Ok(0)
                    }
                }, if stdout_pipe.is_some() => {
                    match res {
                        Ok(0) => stdout_pipe = None,
                        Ok(n) => {
                            if stdout_buf.len() < max_bytes {
                                let allowed = (max_bytes - stdout_buf.len()).min(n);
                                stdout_buf.extend_from_slice(&out_chunk[..allowed]);
                                if allowed < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                        Err(_) => stdout_pipe = None,
                    }
                }
                res = async {
                    if let Some(ref mut pipe) = stderr_pipe {
                        pipe.read(&mut err_chunk).await
                    } else {
                        Ok(0)
                    }
                }, if stderr_pipe.is_some() => {
                    match res {
                        Ok(0) => stderr_pipe = None,
                        Ok(n) => {
                            if stderr_buf.len() < max_bytes {
                                let allowed = (max_bytes - stderr_buf.len()).min(n);
                                stderr_buf.extend_from_slice(&err_chunk[..allowed]);
                                if allowed < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                        }
                        Err(_) => stderr_pipe = None,
                    }
                }
            }

            if stdout_pipe.is_none() && stderr_pipe.is_none() {
                break;
            }
        }

        child.wait().await
    };

    match tokio::time::timeout(options.timeout_duration, read_future).await {
        Ok(wait_result) => {
            let status = wait_result.map_err(|e| {
                AegixError::Process(ProcessError::ExecutionFailed {
                    command: options.command.clone(),
                    source: e,
                })
            })?;

            let stdout = String::from_utf8_lossy(&stdout_buf).to_string();
            let stderr = String::from_utf8_lossy(&stderr_buf).to_string();

            Ok(ProcessOutput {
                exit_code: status.code(),
                stdout,
                stderr,
                duration: start_time.elapsed(),
                truncated,
            })
        }
        Err(_) => {
            // Timeout expired. Signal the isolated process group only while
            // the child is still unreaped, so a recycled PID can never be hit.
            #[cfg(unix)]
            if let Some(pid) = child_pid {
                let still_running = matches!(child.try_wait(), Ok(None));
                if still_running {
                    let _ = killpg(pid, Signal::SIGTERM);
                    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                    if matches!(child.try_wait(), Ok(None)) {
                        let _ = killpg(pid, Signal::SIGKILL);
                    }
                }
            }

            // On Windows this terminates the job object, reaping descendants.
            // Elsewhere it kills the direct child (process-group descendants
            // were already signalled above).
            let _ = child.start_kill();
            let _ = child.wait().await;

            Err(AegixError::Process(ProcessError::Timeout {
                command: options.command,
                duration_secs: options.timeout_duration.as_secs(),
            }))
        }
    }
}
