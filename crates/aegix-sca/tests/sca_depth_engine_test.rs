use aegix_sca::engine::ScaEngine;
use aegix_sca::traits::ScaAnalyzer;
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aegix-sca-depth-{}-{name}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn go_mod_preferred_over_sibling_go_sum_to_avoid_double_counting() {
    let dir = temp_dir("go-dedupe");
    fs::write(
        dir.join("go.mod"),
        r#"module example.com/demo

go 1.23

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.17.0 // indirect
)
"#,
    )
    .unwrap();
    fs::write(
        dir.join("go.sum"),
        r#"github.com/gin-gonic/gin v1.9.0 h1:gin-hash=
github.com/gin-gonic/gin v1.9.0/go.mod h1:gin-mod-hash=
golang.org/x/net v0.17.0 h1:net-hash=
"#,
    )
    .unwrap();

    let report = ScaEngine::new().scan(&dir).await.unwrap();
    assert_eq!(report.lockfiles_scanned.len(), 1);
    assert_eq!(report.lockfiles_scanned[0].file_name().unwrap(), "go.mod");
    assert_eq!(report.total_packages, 2);
    assert_eq!(report.direct_dependencies, 1);
    assert_eq!(report.transitive_dependencies, 1);

    let gin = report
        .packages
        .iter()
        .find(|p| p.name == "github.com/gin-gonic/gin")
        .unwrap();
    assert_eq!(gin.checksum.as_deref(), Some("h1:gin-hash="));
    assert_eq!(gin.line, Some(6));

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn standalone_go_sum_is_scanned_when_no_go_mod_exists() {
    let dir = temp_dir("go-sum-only");
    fs::write(
        dir.join("go.sum"),
        "github.com/gin-gonic/gin v1.9.0 h1:gin-hash=\n",
    )
    .unwrap();

    let report = ScaEngine::new().scan(&dir).await.unwrap();
    assert_eq!(report.lockfiles_scanned.len(), 1);
    assert_eq!(report.total_packages, 1);
    assert_eq!(report.direct_dependencies, 0);
    assert_eq!(report.transitive_dependencies, 1);

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn sarif_regions_use_package_line_hints_instead_of_line_one() {
    let dir = temp_dir("line-hints");
    fs::write(
        dir.join("requirements.txt"),
        "# header\n\nrequests==2.30.0\n",
    )
    .unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&dir).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].package.line, Some(3));

    let sarif = engine.to_sarif_log(&report);
    let region = sarif.runs[0].results[0].locations[0]
        .physical_location
        .as_ref()
        .unwrap()
        .region
        .as_ref()
        .unwrap();
    assert_eq!(region.start_line, 3);
    assert_eq!(region.end_line, Some(3));

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["findings"][0]["package"]["line"], 3);

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn new_lockfile_formats_are_discovered_and_attributed() {
    let dir = temp_dir("formats");
    let service = dir.join("service");
    fs::create_dir_all(&service).unwrap();
    fs::write(
        service.join("Pipfile"),
        "[packages]\nrequests = \"==2.30.0\"\n",
    )
    .unwrap();
    fs::write(
        service.join("Pipfile.lock"),
        r#"{
  "default": {
    "requests": { "version": "==2.30.0", "hashes": [] }
  },
  "develop": {}
}"#,
    )
    .unwrap();

    let report = ScaEngine::new().scan(&dir).await.unwrap();
    assert_eq!(report.lockfiles_scanned.len(), 1);
    assert_eq!(report.total_packages, 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].package.name, "requests");
    assert_eq!(report.findings[0].package.line, Some(3));

    fs::remove_dir_all(&dir).unwrap();
}
