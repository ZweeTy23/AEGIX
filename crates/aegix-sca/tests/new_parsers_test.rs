use aegix_sca::models::Ecosystem;
use aegix_sca::parsers::{
    GoModParser, GoSumParser, PipfileLockParser, PoetryLockParser, UvLockParser,
};
use aegix_sca::traits::LockfileParser;
use std::fs;
use std::path::{Path, PathBuf};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aegix-sca-parser-{}-{name}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn poetry_lock_uses_pyproject_for_direct_dependencies_checksums_and_lines() {
    let dir = temp_dir("poetry");
    let lock_path = dir.join("poetry.lock");
    fs::write(
        dir.join("pyproject.toml"),
        r#"
[tool.poetry]
name = "demo"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.11"
Requests = "^2.30.0"

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
"#,
    )
    .unwrap();

    let lock = r#"[[package]]
name = "requests"
version = "2.30.0"
description = "HTTP library"
optional = false
python-versions = ">=3.7"
files = [
    {file = "requests-2.30.0.tar.gz", hash = "sha256:requests-hash"},
]

[package.dependencies]
certifi = ">=2017.4.17"
urllib3 = {version = ">=1.21.1,<3", optional = true}

[[package]]
name = "urllib3"
version = "2.0.6"
description = "HTTP client"
optional = false
python-versions = ">=3.7"
files = []

[[package]]
name = "pytest"
version = "8.0.0"
description = "Testing"
optional = false
python-versions = ">=3.8"
files = [
    {file = "pytest-8.0.0.tar.gz", hash = "sha256:pytest-hash"},
]

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "demo"
"#;
    fs::write(&lock_path, lock).unwrap();

    let parser = PoetryLockParser::new();
    assert!(parser.can_parse(Path::new("poetry.lock")));
    assert!(parser.can_parse(Path::new("service/poetry.lock")));
    assert!(!parser.can_parse(Path::new("uv.lock")));

    let packages = parser.parse(&lock_path, lock).unwrap();
    assert_eq!(packages.len(), 3);

    let requests = packages.iter().find(|p| p.name == "requests").unwrap();
    assert_eq!(requests.ecosystem, Ecosystem::PyPi);
    assert_eq!(requests.version, "2.30.0");
    assert!(requests.is_direct);
    assert_eq!(requests.checksum.as_deref(), Some("sha256:requests-hash"));
    assert_eq!(
        requests.dependencies,
        vec!["certifi".to_string(), "urllib3".to_string()]
    );
    assert!(requests.line.is_some());
    assert_eq!(requests.line, Some(2));

    let urllib3 = packages.iter().find(|p| p.name == "urllib3").unwrap();
    assert!(!urllib3.is_direct);
    assert!(urllib3.line.is_some());

    let pytest = packages.iter().find(|p| p.name == "pytest").unwrap();
    assert!(pytest.is_direct);
    assert_eq!(pytest.checksum.as_deref(), Some("sha256:pytest-hash"));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn poetry_lock_without_pyproject_marks_graph_roots_direct() {
    let lock = r#"[[package]]
name = "requests"
version = "2.30.0"

[package.dependencies]
urllib3 = ">=1.21"

[[package]]
name = "urllib3"
version = "2.0.6"
"#;
    let parser = PoetryLockParser::new();
    let packages = parser.parse(Path::new("poetry.lock"), lock).unwrap();
    let requests = packages.iter().find(|p| p.name == "requests").unwrap();
    let urllib3 = packages.iter().find(|p| p.name == "urllib3").unwrap();
    assert!(requests.is_direct);
    assert!(!urllib3.is_direct);
}

#[test]
fn poetry_lock_rejects_invalid_toml() {
    let parser = PoetryLockParser::new();
    let error = parser
        .parse(Path::new("poetry.lock"), "[[package]\nname = bad")
        .unwrap_err();
    assert!(error.to_string().contains("Failed to parse"));
}

#[test]
fn uv_lock_tracks_workspace_direct_dependencies_checksums_and_lines() {
    let lock = r#"version = 1
requires-python = ">=3.11"

[[package]]
name = "demo"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.30.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "urllib3" },
]
sdist = { url = "https://files.pythonhosted.org/requests.tar.gz", hash = "sha256:uv-requests" }
wheels = [
    { url = "https://files.pythonhosted.org/requests.whl", hash = "sha256:uv-requests-whl" },
]

[[package]]
name = "urllib3"
version = "2.0.6"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/urllib3.tar.gz", hash = "sha256:uv-urllib3" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/pytest.tar.gz", hash = "sha256:uv-pytest" }
"#;
    let parser = UvLockParser::new();
    assert!(parser.can_parse(Path::new("uv.lock")));
    let packages = parser.parse(Path::new("uv.lock"), lock).unwrap();
    assert_eq!(packages.len(), 3);
    assert!(packages.iter().all(|p| p.name != "demo"));

    let requests = packages.iter().find(|p| p.name == "requests").unwrap();
    assert!(requests.is_direct);
    assert_eq!(requests.ecosystem, Ecosystem::PyPi);
    assert_eq!(requests.checksum.as_deref(), Some("sha256:uv-requests"));
    assert_eq!(requests.dependencies, vec!["urllib3".to_string()]);
    assert_eq!(requests.line, Some(18));

    let urllib3 = packages.iter().find(|p| p.name == "urllib3").unwrap();
    assert!(!urllib3.is_direct);

    let pytest = packages.iter().find(|p| p.name == "pytest").unwrap();
    assert!(pytest.is_direct);
}

#[test]
fn uv_lock_without_local_package_uses_graph_roots() {
    let lock = r#"version = 1

[[package]]
name = "requests"
version = "2.30.0"
dependencies = [{ name = "urllib3" }]

[[package]]
name = "urllib3"
version = "2.0.6"
"#;
    let packages = UvLockParser::new()
        .parse(Path::new("uv.lock"), lock)
        .unwrap();
    let requests = packages.iter().find(|p| p.name == "requests").unwrap();
    let urllib3 = packages.iter().find(|p| p.name == "urllib3").unwrap();
    assert!(requests.is_direct);
    assert!(!urllib3.is_direct);
}

#[test]
fn uv_lock_rejects_missing_non_local_version() {
    let lock = r#"version = 1

[[package]]
name = "requests"
source = { registry = "https://pypi.org/simple" }
"#;
    let error = UvLockParser::new()
        .parse(Path::new("uv.lock"), lock)
        .unwrap_err();
    assert!(error.to_string().contains("missing a version"));
}

#[test]
fn pipfile_lock_uses_sibling_pipfile_for_direct_classification() {
    let dir = temp_dir("pipfile");
    let lock_path = dir.join("Pipfile.lock");
    fs::write(
        dir.join("Pipfile"),
        r#"
[packages]
requests = "*"

[dev-packages]
pytest = "*"
"#,
    )
    .unwrap();

    let lock = r#"{
  "_meta": { "hash": { "sha256": "demo" } },
  "default": {
    "requests": {
      "version": "==2.30.0",
      "hashes": ["sha256:pipfile-requests"]
    },
    "urllib3": {
      "version": "==2.0.6",
      "hashes": ["sha256:pipfile-urllib3"]
    },
    "unpinned": {
      "version": "*"
    }
  },
  "develop": {
    "pytest": {
      "version": "==8.0.0",
      "hashes": ["sha256:pipfile-pytest"]
    }
  }
}"#;
    fs::write(&lock_path, lock).unwrap();

    let parser = PipfileLockParser::new();
    assert!(parser.can_parse(Path::new("Pipfile.lock")));
    let packages = parser.parse(&lock_path, lock).unwrap();
    assert_eq!(packages.len(), 3);

    let requests = packages.iter().find(|p| p.name == "requests").unwrap();
    assert_eq!(requests.version, "2.30.0");
    assert!(requests.is_direct);
    assert_eq!(
        requests.checksum.as_deref(),
        Some("sha256:pipfile-requests")
    );
    assert_eq!(requests.line, Some(4));

    let urllib3 = packages.iter().find(|p| p.name == "urllib3").unwrap();
    assert!(!urllib3.is_direct);

    let pytest = packages.iter().find(|p| p.name == "pytest").unwrap();
    assert!(pytest.is_direct);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn pipfile_lock_without_pipfile_is_conservative_and_rejects_bad_json() {
    let lock = r#"{
  "default": {
    "requests": { "version": "==2.30.0", "hashes": [] }
  },
  "develop": {}
}"#;
    let parser = PipfileLockParser::new();
    let packages = parser.parse(Path::new("Pipfile.lock"), lock).unwrap();
    assert_eq!(packages.len(), 1);
    assert!(!packages[0].is_direct);
    assert!(packages[0].checksum.is_none());

    let error = parser.parse(Path::new("Pipfile.lock"), "{bad").unwrap_err();
    assert!(error.to_string().contains("Failed to parse"));
}

#[test]
fn go_mod_parses_direct_indirect_checksums_and_lines() {
    let dir = temp_dir("gomod");
    let mod_path = dir.join("go.mod");
    fs::write(
        &mod_path,
        r#"module example.com/demo

go 1.23

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.17.0 // indirect
	github.com/!azure/azure-sdk-for-go v68.0.0+incompatible
)

require github.com/sirupsen/logrus v1.9.3 // indirect
"#,
    )
    .unwrap();
    fs::write(
        dir.join("go.sum"),
        r#"github.com/gin-gonic/gin v1.9.0 h1:gin-hash=
github.com/gin-gonic/gin v1.9.0/go.mod h1:gin-mod-hash=
golang.org/x/net v0.17.0 h1:net-hash=
github.com/!azure/azure-sdk-for-go v68.0.0+incompatible h1:azure-hash=
github.com/sirupsen/logrus v1.9.3 h1:logrus-hash=
github.com/gin-gonic/gin v1.9.0 h1:duplicate-ignored=
"#,
    )
    .unwrap();

    let parser = GoModParser::new();
    assert!(parser.can_parse(Path::new("go.mod")));
    assert!(parser.can_parse(Path::new("service/go.mod")));
    assert!(!parser.can_parse(Path::new("go.sum")));

    let content = fs::read_to_string(&mod_path).unwrap();
    let packages = parser.parse(&mod_path, &content).unwrap();
    assert_eq!(packages.len(), 4);

    let gin = packages
        .iter()
        .find(|p| p.name == "github.com/gin-gonic/gin")
        .unwrap();
    assert_eq!(gin.ecosystem, Ecosystem::Go);
    assert_eq!(gin.version, "v1.9.0");
    assert!(gin.is_direct);
    assert_eq!(gin.checksum.as_deref(), Some("h1:gin-hash="));
    assert_eq!(gin.line, Some(6));
    assert_eq!(gin.purl, "pkg:golang/github.com/gin-gonic/gin@v1.9.0");

    let net = packages
        .iter()
        .find(|p| p.name == "golang.org/x/net")
        .unwrap();
    assert!(!net.is_direct);
    assert_eq!(net.checksum.as_deref(), Some("h1:net-hash="));

    let azure = packages
        .iter()
        .find(|p| p.name == "github.com/Azure/azure-sdk-for-go")
        .unwrap();
    assert!(azure.is_direct);
    assert_eq!(azure.checksum.as_deref(), Some("h1:azure-hash="));

    let logrus = packages
        .iter()
        .find(|p| p.name == "github.com/sirupsen/logrus")
        .unwrap();
    assert!(!logrus.is_direct);
    assert_eq!(logrus.checksum.as_deref(), Some("h1:logrus-hash="));

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn go_sum_standalone_skips_go_mod_hashes_and_unescapes_names() {
    let content = r#"github.com/gin-gonic/gin v1.9.0 h1:gin-hash=
github.com/gin-gonic/gin v1.9.0/go.mod h1:gin-mod-hash=
github.com/!azure/azure-sdk-for-go v68.0.0+incompatible h1:azure-hash=
github.com/gin-gonic/gin v1.9.0 h1:duplicate-ignored=
"#;
    let parser = GoSumParser::new();
    assert!(parser.can_parse(Path::new("go.sum")));
    let packages = parser.parse(Path::new("go.sum"), content).unwrap();
    assert_eq!(packages.len(), 2);
    let gin = packages
        .iter()
        .find(|p| p.name == "github.com/gin-gonic/gin")
        .unwrap();
    assert_eq!(gin.version, "v1.9.0");
    assert_eq!(gin.checksum.as_deref(), Some("h1:gin-hash="));
    assert!(!gin.is_direct);
    assert_eq!(gin.line, Some(1));
    let azure = packages
        .iter()
        .find(|p| p.name == "github.com/Azure/azure-sdk-for-go")
        .unwrap();
    assert_eq!(azure.line, Some(3));
}

#[test]
fn go_mod_without_require_block_returns_empty_packages() {
    let content = "module example.com/demo\n\ngo 1.23\n";
    let packages = GoModParser::new()
        .parse(Path::new("go.mod"), content)
        .unwrap();
    assert!(packages.is_empty());
}
