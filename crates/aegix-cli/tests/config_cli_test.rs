//! Integration tests for configuration loading behavior at the CLI boundary.

use std::fs;
use std::process::Command;

fn unique_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "aegix_config_cli_{}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        name
    ))
}

#[test]
fn test_missing_explicit_config_fails_loudly() {
    let missing = unique_path("missing.yaml");
    let _ = fs::remove_file(&missing);

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["--config", missing.to_str().unwrap(), "scan", "."])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load configuration"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn test_malformed_explicit_config_fails_loudly() {
    let path = unique_path("malformed.yaml");
    fs::write(&path, "general: [unclosed").expect("write malformed config");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["--config", path.to_str().unwrap(), "scan", "."])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load configuration"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_file(&path);
}

#[test]
fn test_auto_discovered_alias_bomb_fails_cleanly() {
    let dir = unique_path("alias_bomb");
    fs::create_dir_all(&dir).expect("create scan dir");
    let mut document =
        String::from("a0: &a0 [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n");
    for level in 1..=8 {
        let aliases = vec![format!("*a{}", level - 1); 9].join(",");
        document.push_str(&format!("a{level}: &a{level} [{aliases}]\n"));
    }
    fs::write(dir.join("aegix.yaml"), document).expect("write alias bomb");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .current_dir(&dir)
        .args(["scan", ".", "--no-container"])
        .output()
        .expect("aegix binary should run");

    assert!(
        output.status.code().is_some(),
        "config parsing must return an error instead of aborting the process"
    );
    assert!(
        output.status.success(),
        "the scan should continue with defaults after ignoring the config: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ignoring aegix.yaml"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        stderr.contains("repetition limit exceeded") || stderr.contains("safety budget"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_sarif_output_can_be_disabled_by_config() {
    let dir = unique_path("sarif_disabled");
    fs::create_dir_all(&dir).expect("create scan dir");
    let config = dir.join("aegix.yaml");
    fs::write(&config, "reporting:\n  sarif_enabled: false\n").expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "scan",
            dir.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("disabled by reporting.sarif_enabled"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_configured_output_file_receives_machine_report() {
    let dir = unique_path("configured_output");
    fs::create_dir_all(&dir).expect("create scan dir");
    let out = dir.join("report.sarif");
    let config = dir.join("aegix.yaml");
    let out_yaml_path = out.display().to_string().replace('\\', "/");
    fs::write(
        &config,
        format!(
            "reporting:\n  sarif_enabled: true\n  output_file: \"{}\"\n",
            out_yaml_path
        ),
    )
    .expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "scan",
            dir.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .output()
        .expect("aegix binary should run");

    assert!(
        output.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).trim().is_empty(),
        "machine output should go to the file, not stdout"
    );
    let report = fs::read_to_string(&out).expect("report file should exist");
    assert!(report.contains("Aegix Scanner"));
    assert!(report.contains("\"version\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_explicit_output_with_terminal_format_fails() {
    let dir = unique_path("terminal_output");
    fs::create_dir_all(&dir).expect("create scan dir");
    let out = dir.join("report.txt");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ])
        .output()
        .expect("aegix binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--output requires a machine-readable"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}
