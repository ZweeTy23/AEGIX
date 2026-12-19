//! Integration tests for aegix dist and aegix update commands.

#![deny(unsafe_code)]

use aegix_dist::{
    ArchivePackager, DefaultManifestEngine, DeterministicTarGzPackager, ManifestBuilder,
    PackageGenerator, PackageMetadata, ReleaseVerifier, TargetTriple,
};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;

/// Parse a `.tar.gz` produced by `aegix dist build` without depending on an
/// external `tar` binary, so the test runs on Windows as well as Unix.
fn read_tar_gz_entries(path: &Path) -> Vec<(String, Vec<u8>)> {
    let file = File::open(path).expect("open archive");
    let mut decoder = flate2::read::GzDecoder::new(file);
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).expect("decompress archive");

    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|&byte| byte == 0) {
            break;
        }

        let name_end = header[..100]
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]).into_owned();
        let size_field = std::str::from_utf8(&header[124..136]).expect("ustar size field");
        let size = usize::from_str_radix(size_field.trim_matches('\0').trim(), 8)
            .expect("octal ustar size");

        offset += 512;
        let end = offset
            .checked_add(size)
            .expect("archive entry size overflow");
        assert!(end <= bytes.len(), "truncated archive entry: {name}");
        entries.push((name, bytes[offset..end].to_vec()));
        offset = end + (512 - (size % 512)) % 512;
    }
    entries
}

#[test]
fn test_cli_dist_packaging_and_manifest_workflow() {
    let temp_dir = std::env::temp_dir().join(format!("aegix_cli_dist_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create test dir");

    let bin_path = temp_dir.join("aegix");
    {
        let mut f = File::create(&bin_path).expect("create bin file");
        f.write_all(b"mock aegix binary elf payload")
            .expect("write payload");
    }

    let packager = DeterministicTarGzPackager::new(TargetTriple::X86_64UnknownLinuxMusl);
    let archive_path = temp_dir.join("aegix-v0.9.0-x86_64-unknown-linux-musl.tar.gz");

    let asset = packager
        .package_tar_gz(&bin_path, &[], &archive_path)
        .expect("package archive");

    assert_eq!(asset.target_triple, TargetTriple::X86_64UnknownLinuxMusl);
    assert!(archive_path.exists());

    // Generate manifest
    let engine = DefaultManifestEngine;
    let manifest = engine.create_manifest("0.9.0", "commit123", "0.9.0", vec![asset.clone()]);
    let manifest_path = temp_dir.join("release-manifest.json");
    engine
        .write_manifest(&manifest, &manifest_path)
        .expect("write manifest");

    assert!(manifest_path.exists());

    // Verify assets
    let verified = engine
        .verify_manifest_assets(&manifest, &temp_dir)
        .expect("verify assets");
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0], asset.file_name);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_dist_build_includes_documentation_and_license() {
    let temp_dir =
        std::env::temp_dir().join(format!("aegix_cli_dist_include_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create test dir");

    let bin_path = temp_dir.join("aegix");
    std::fs::write(&bin_path, b"mock aegix binary").expect("write binary");
    let license_path = temp_dir.join("LICENSE");
    std::fs::write(&license_path, b"Apache License 2.0").expect("write license");
    let archive_path = temp_dir.join("aegix-test.tar.gz");

    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .arg("dist")
        .arg("build")
        .arg("--binary")
        .arg(&bin_path)
        .arg("--triple")
        .arg("x86_64-unknown-linux-musl")
        .arg("--output")
        .arg(&archive_path)
        .arg("--include")
        .arg(&license_path)
        .output()
        .expect("run dist build");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let entries = read_tar_gz_entries(&archive_path);
    assert!(entries.iter().any(|(name, _)| name == "aegix"));
    assert!(entries.iter().any(|(name, _)| name == "LICENSE"));
    let license = entries
        .iter()
        .find(|(name, _)| name == "LICENSE")
        .expect("LICENSE entry in archive");
    assert_eq!(license.1, b"Apache License 2.0");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_package_generator_templates() {
    let gen = aegix_dist::DefaultPackageGenerator;
    let meta = PackageMetadata {
        name: "aegix".to_string(),
        version: "0.9.0".to_string(),
        description: "Autonomous Vulnerability Intelligence Platform".to_string(),
        homepage: "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
        license: "Apache-2.0".to_string(),
        maintainer: "Shaik Yusuf John <yusufjohn252007@gmail.com>".to_string(),
        target_triple: TargetTriple::X86_64UnknownLinuxMusl,
        archive_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_string(),
        archive_url: "https://example.com/aegix.tar.gz".to_string(),
    };

    let brew = gen.generate_homebrew(&meta);
    assert!(brew.contains("class Aegix < Formula"));

    let deb = gen.generate_debian_control(&meta);
    assert!(deb.contains("Architecture: amd64"));

    let rpm = gen.generate_rpm_spec(&meta);
    assert!(rpm.contains("Name:           aegix"));

    let docker = gen.generate_hardened_dockerfile("aegix");
    assert!(docker.contains("FROM scratch"));
}
