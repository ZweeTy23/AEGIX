# Your First Detection Rule

This guide walks through adding a detection rule to Aegix end to end: write the rule, add a known-bad and a known-good fixture, wire both into the test matrix, and run the checks CI runs. All paths are relative to the repository root.

Rules are currently defined in Rust, not in YAML files. Two engines have a built-in rule catalog you can extend:

| Engine | Crate | Rule type | Catalog | Rule ID format |
| :--- | :--- | :--- | :--- | :--- |
| SAST | `crates/aegix-sast` | `SastRule` | `crates/aegix-sast/src/rules/builtin.rs` (`default_rules()`) | `CG-<AREA>-NNN`, e.g. `CG-SQLI-001` |
| Secrets | `crates/aegix-secret` | `SecretRule` | `crates/aegix-secret/src/rules.rs` (`default_rules()`) | `CG-SEC-<PROVIDER>-NNN`, e.g. `CG-SEC-AWS-001` |

Other domains (container, IaC, DAST headers, cloud, and so on) have their own crates under `crates/`. Read the crate's existing rules and tests first and follow the same shape.

## Before you start

- Install Rust 1.85 or newer with `clippy` and `rustfmt` (see [CONTRIBUTING.md](../CONTRIBUTING.md#2-local-development-setup)).
- Read the rule requirements in [CONTRIBUTING.md section 4](../CONTRIBUTING.md#4-adding-detection-rules--paired-fixtures): every new rule needs a known-bad and a known-good case.
- Patterns must be linear-time (the `regex` crate). Backreferences and look-around are not available. Each pattern is compiled with a 1 MiB automaton size limit, so a pattern that is too large fails at startup.
- Never put real credentials or working exploit payloads in a fixture. Use synthetic values.

## Part 1: A SAST rule

### 1. Pick the metadata

A `SastRule` carries these fields (`crates/aegix-sast/src/rules/rule.rs`):

| Field | What to put there |
| :--- | :--- |
| `id` | Unique ID, `CG-<AREA>-NNN`. Check `builtin.rs` so you do not reuse one. |
| `name` | Short human-readable name. |
| `severity` | `SarifLevel::Error`, `Warning` or `Note`. |
| `pattern` | Regular expression, passed to `SastRule::new` as a `&str`. |
| `message` | What was found and how to fix it. Keep it actionable. |
| `help_uri` | Link to the CWE page, e.g. `https://cwe.mitre.org/data/definitions/327.html`. |
| `cwe` | CWE identifier, e.g. `CWE-327`. |
| `confidence` | `Confidence::High` by default. Call `.with_confidence(Confidence::Medium)` (or `Low`) for noisier patterns. |

Use `High` confidence only when a match is almost always a real problem. A pattern that also matches harmless code (for example `../` in a path) should be `Medium` or lower.

### 2. Add the rule

Append a `SastRule::new(...)` entry to the `vec![]` in `default_rules()`:

```rust
SastRule::new(
    "CG-EXAM-001",
    "Example: Use of eval on dynamic input",
    SarifLevel::Warning,
    r#"(?i)\beval\s*\(\s*[^)'"]"#,
    "eval() called with a non-literal argument. Avoid evaluating dynamic strings.",
    "https://cwe.mitre.org/data/definitions/95.html",
    "CWE-95",
).expect("Valid EXAM rule regex").with_confidence(Confidence::Medium),
```

`CG-EXAM-001` is a placeholder. Replace it with an ID for your real rule.

Things to know about how the engine applies the pattern (`NativeRuleEngine::scan_file_content` in `crates/aegix-sast/src/engine.rs`):

- Matching is line by line. A pattern cannot span two lines.
- Every match on a line is reported, with 1-based start and end columns.
- Only files with a supported extension are scanned. The defaults are `rs`, `py`, `js`, `ts`, `jsx`, `tsx`, `go`, `java`, `c`, `cpp`, `h`, `hpp`, `php`, `rb`, `sh` and `bash` (`crates/aegix-sast/src/context.rs`). A fixture with another extension is silently skipped.
- Each finding gets a deterministic fingerprint computed from the rule ID and the file location, so the same finding at the same place keeps the same fingerprint between runs. You do not set it yourself.
- Users can suppress a finding on a line with `// aegix:ignore <RULE_ID> [reason]` (or `#` for Python, Bash, Ruby (`.rb`), shell (`.sh`) and YAML). Your rule needs no extra code for this.

### 3. Add the paired fixtures

Fixtures live in `tests/fixtures/rule-matrix/sast/`:

- `known-bad/<name>.<ext>`: a minimal snippet that must trigger your rule and no other rule.
- `known-good/<name>.<ext>`: a realistic safe snippet. The whole `known-good/` directory must produce zero findings from every rule, so make sure the file does not trip any existing rule either.

For example `known-bad/broken_crypto.py` is:

```python
import hashlib

def fingerprint(password):
    return hashlib.md5(password.encode()).hexdigest()
```

and `known-good/sha256_hashing.py` shows the safe equivalent.

### 4. Register the known-bad fixture in the test

Add one `(file, rule_id)` pair to the `cases` array in `crates/aegix-sast/tests/fixture_matrix_test.rs`:

```rust
let cases = [
    ("sqli.py", "CG-SQLI-001"),
    // ...
    ("your_fixture.py", "CG-EXAM-001"),
];
```

`sast_known_bad_fixtures_trigger_exactly_their_rule` asserts that each file produces exactly that one rule ID. `sast_known_good_fixtures_produce_no_findings` scans the whole `known-good/` directory, so a new file there is picked up without a code change.

If the rule has edge cases (a pattern that must not match, a suppression comment), add unit tests in `crates/aegix-sast/tests/native_rules_test.rs`.

## Part 2: A secret rule

### 1. Add the rule

Append a `SecretRule` to the `vec![]` in `default_rules()` in `crates/aegix-secret/src/rules.rs`. The fields are:

| Field | What to put there |
| :--- | :--- |
| `id` | `CG-SEC-<PROVIDER>-NNN`. |
| `provider` | Provider name, e.g. `AWS`. |
| `description` | One sentence on what leaks. |
| `pattern` | Built with the local `compile(...)` helper, which applies the same 1 MiB automaton limit. |
| `min_entropy` | `Some(x)` to ignore low-randomness matches (Shannon entropy of the matched text), or `None`. |
| `severity` | A `SarifLevel`. |

```rust
SecretRule {
    id: "CG-SEC-EXAMPLE-001".to_string(),
    provider: "Example".to_string(),
    description: "Identifies exposed Example API tokens".to_string(),
    pattern: compile(r"\b(exmp_[a-zA-Z0-9]{32})\b"),
    min_entropy: Some(3.5),
    severity: SarifLevel::Error,
},
```

The engine takes the text of capture group 1 as the secret when your pattern has one, and the whole match otherwise (`crates/aegix-secret/src/engine.rs`). Put parentheses around the token itself, not the surrounding key name. The entropy check runs on that text, and the finding shows it masked.

### 2. Add the paired fixtures

Fixtures live in `tests/fixtures/rule-matrix/secrets/`:

- `known-bad/<name>`: a synthetic token such as `EXAMPLE_TOKEN=exmp_...`. It must trigger only your rule.
- `known-good/`: a realistic file that mentions the provider without leaking a value (a placeholder, or a value read from the environment). The directory must produce zero findings.

### 3. Register the fixture and the rule

- Add `("<file>", "CG-SEC-EXAMPLE-001")` to the `cases` array in `crates/aegix-secret/tests/fixture_matrix_test.rs`.
- Add the ID to the catalog test `test_default_rules_catalog` in `crates/aegix-secret/tests/rules_test.rs`, and add a focused test for your pattern next to `test_aws_access_key_rule`.

## Part 3: Run the checks

Run the same commands CI runs (`.github/workflows/dco_and_lint.yml`):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p aegix-cli
./target/release/aegix scan . --format terminal
```

If `cargo fmt` reports differences, run `cargo fmt --all` and commit the result. To try your rule by hand, scan your fixture:

```bash
./target/release/aegix scan tests/fixtures/rule-matrix/sast/known-bad/<your-fixture>
```

## Part 4: Commit and open the PR

Sign off every commit (DCO) and use a Conventional Commits prefix:

```bash
git commit -s -m "feat(sast): add CG-EXAM-001 eval detection rule"
```

In the PR, fill in the template, link the issue, and say what you ran. If your pattern has known false positives, list them in the PR description and set `confidence` accordingly.
