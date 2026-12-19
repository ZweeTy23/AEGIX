use aegix_proc::{execute_process, ProcessOptions};
use std::time::Duration;

#[cfg(not(windows))]
fn shell_options(script: &str) -> ProcessOptions {
    ProcessOptions::new("sh", vec!["-c".to_string(), script.to_string()])
}

#[cfg(windows)]
fn shell_options(script: &str) -> ProcessOptions {
    ProcessOptions::new("cmd", vec!["/C".to_string(), script.to_string()])
}

#[cfg(not(windows))]
const SHELL: &str = "sh";

#[cfg(windows)]
const SHELL: &str = "cmd";

#[tokio::test]
async fn test_successful_command_execution() {
    let output = execute_process(shell_options("echo hello aegix"))
        .await
        .expect("Execution failed");

    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("hello aegix"));
    assert!(!output.truncated);
    assert!(output.is_success());
}

#[tokio::test]
async fn test_failing_command_exit_code() {
    let output = execute_process(shell_options("exit 42"))
        .await
        .expect("Execution failed");

    assert_eq!(output.exit_code, Some(42));
    assert!(!output.is_success());
}

#[tokio::test]
async fn test_command_timeout_cancellation() {
    #[cfg(not(windows))]
    let mut options = shell_options("sleep 10");
    #[cfg(windows)]
    let mut options = shell_options("ping -n 10 127.0.0.1 >nul");
    options.timeout_duration = Duration::from_millis(300);

    let result = execute_process(options).await;
    assert!(result.is_err());
    match result {
        Err(aegix_core::AegixError::Process(aegix_core::ProcessError::Timeout {
            command, ..
        })) => {
            assert_eq!(command, SHELL);
        }
        other => panic!("Expected ProcessError::Timeout, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_bounded_output_truncation() {
    #[cfg(not(windows))]
    let mut options = shell_options("for i in $(seq 1 1000); do echo \"Aegix line $i\"; done");
    #[cfg(windows)]
    let mut options = shell_options("for /L %i in (1,1,1000) do @echo Aegix line %i");
    // Limit to 200 bytes
    options.max_output_bytes = 200;

    let output = execute_process(options).await.expect("Execution failed");
    assert!(output.truncated);
    assert!(output.stdout.len() <= 200);
}

#[tokio::test]
async fn test_environment_variables_passed_to_child() {
    #[cfg(not(windows))]
    let script = "echo $CYBER_CUSTOM_TOKEN";
    #[cfg(windows)]
    let script = "echo %CYBER_CUSTOM_TOKEN%";
    let options = shell_options(script).with_env("CYBER_CUSTOM_TOKEN", "cg_secret_payload_9988");

    let output = execute_process(options).await.expect("Execution failed");
    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("cg_secret_payload_9988"));
}

#[tokio::test]
async fn test_stderr_capture_and_separation() {
    #[cfg(not(windows))]
    let options = shell_options("echo 'to-stdout'; echo 'to-stderr' >&2");
    #[cfg(windows)]
    let options = shell_options("echo to-stdout & echo to-stderr 1>&2");

    let output = execute_process(options).await.expect("Execution failed");
    assert_eq!(output.exit_code, Some(0));
    assert!(output.stdout.contains("to-stdout"));
    assert!(output.stderr.contains("to-stderr"));
}

#[tokio::test]
async fn test_nonexistent_command_returns_execution_failed() {
    let options = ProcessOptions::new("nonexistent_binary_xyz_123", vec![]);
    let result = execute_process(options).await;
    assert!(result.is_err());
    match result {
        Err(aegix_core::AegixError::Process(aegix_core::ProcessError::ExecutionFailed {
            command,
            ..
        })) => {
            assert_eq!(command, "nonexistent_binary_xyz_123");
        }
        other => panic!("Expected ProcessError::ExecutionFailed, got: {:?}", other),
    }
}

#[tokio::test]
async fn test_parallel_supervisor_execution() {
    let mut handles = Vec::new();
    for i in 0..8 {
        let handle = tokio::spawn(async move {
            let output = execute_process(shell_options(&format!("echo task_{}", i)))
                .await
                .expect("Task failed");
            assert!(output.stdout.contains(&format!("task_{}", i)));
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.await.expect("Join failed");
    }
}

#[tokio::test]
async fn test_ambient_secrets_are_not_inherited() {
    std::env::set_var("AEGIX_H7_SECRET", "must-not-leak");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "must-not-leak-either");

    #[cfg(not(windows))]
    let options = shell_options(
        "echo \"${AEGIX_H7_SECRET:-missing}:${AWS_SECRET_ACCESS_KEY:-missing}:${PATH:+path-set}\"",
    );
    #[cfg(windows)]
    let options = shell_options(
        "(if defined AEGIX_H7_SECRET (echo leaked-aegix) else (echo missing-aegix)) & \
         (if defined AWS_SECRET_ACCESS_KEY (echo leaked-aws) else (echo missing-aws)) & \
         (if defined PATH (echo path-set) else (echo missing-path))",
    );

    let output = execute_process(options).await.expect("Execution failed");

    std::env::remove_var("AEGIX_H7_SECRET");
    std::env::remove_var("AWS_SECRET_ACCESS_KEY");

    assert_eq!(output.exit_code, Some(0));
    assert!(
        !output.stdout.contains("must-not-leak") && !output.stdout.contains("leaked-"),
        "ambient secrets leaked into subprocess: {}",
        output.stdout
    );
    #[cfg(not(windows))]
    assert!(
        output.stdout.contains("missing:missing:path-set"),
        "unexpected output: {}",
        output.stdout
    );
    #[cfg(windows)]
    {
        assert!(
            output.stdout.contains("missing-aegix"),
            "unexpected output: {}",
            output.stdout
        );
        assert!(
            output.stdout.contains("missing-aws"),
            "unexpected output: {}",
            output.stdout
        );
        assert!(
            output.stdout.contains("path-set"),
            "unexpected output: {}",
            output.stdout
        );
    }
}

#[cfg(windows)]
fn descendant_script(dir: &std::path::Path) -> String {
    let child_script = dir.join("descendant.cmd");
    std::fs::write(
        &child_script,
        "@echo off\r\n\
         ping -n 3 127.0.0.1 >nul\r\n\
         echo leaked> descendant_marker.txt\r\n",
    )
    .expect("write descendant command");
    let script = dir.join("spawn_descendant.cmd");
    std::fs::write(
        &script,
        "@echo off\r\n\
         start /B cmd /C descendant.cmd\r\n\
         ping -n 10 127.0.0.1 >nul\r\n",
    )
    .expect("write descendant script");
    "spawn_descendant.cmd".to_string()
}

#[cfg(not(windows))]
fn descendant_script(_dir: &std::path::Path) -> String {
    "(sleep 2; echo leaked > descendant_marker.txt) & sleep 10".to_string()
}

#[tokio::test]
async fn test_timeout_terminates_descendants() {
    use aegix_core::{AegixError, ProcessError};
    use std::fs;

    let dir = std::env::temp_dir().join(format!(
        "aegix-descendant-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("create test dir");
    let script = descendant_script(&dir);

    let options = shell_options(&script)
        .with_current_dir(dir.clone())
        .with_timeout(Duration::from_millis(500));

    let result = execute_process(options).await;
    assert!(
        matches!(
            result,
            Err(AegixError::Process(ProcessError::Timeout { .. }))
        ),
        "expected timeout, got: {:?}",
        result
    );

    // Wait past the point where the descendant would have written the marker.
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let marker = dir.join("descendant_marker.txt");
    assert!(
        !marker.exists(),
        "descendant process survived timeout termination and wrote {}",
        marker.display()
    );
    let _ = fs::remove_dir_all(&dir);
}
