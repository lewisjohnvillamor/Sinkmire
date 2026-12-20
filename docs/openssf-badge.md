# OpenSSF Best Practices badge: answers for the passing level

Draft answers for the form at <https://www.bestpractices.dev> (sign in with GitHub, add `https://github.com/lewisjohnvillamor/sinkmire`). Criterion names are the short IDs shown in the form. Check each one against the form's current wording before submitting; the list of criteria changes over time.

Before you start:

- Publish a release (so version tags exist on GitHub).
- Turn on **Settings → Security → Private vulnerability reporting** in the repository; `SECURITY.md` points reporters to it.
- Two answers are yours alone to give: `know_secure_design` and `know_common_errors` ask what the primary developer knows.

## Basics

| Criterion | Answer | Justification to paste |
|---|---|---|
| description_good | Met | The README opens with what Sinkmire is and the problem it solves. |
| interact | Met | README (install, operation), CONTRIBUTING.md (bugs, changes), SECURITY.md. |
| contribution | Met | CONTRIBUTING.md explains the pull-request process. |
| contribution_requirements | Met | CONTRIBUTING.md, "Rules for code". |
| floss_license | Met | Apache-2.0. |
| floss_license_osi | Met | Apache-2.0 is OSI-approved. |
| license_location | Met | `LICENSE` in the repository root. |
| documentation_basics | Met | README.md and docs/coolify.md. |
| documentation_interface | Met | The commands are listed by `sinkmire help`; every setting is documented in `deploy/config.example.toml`; admin endpoints are in the README under "Operating it". |
| sites_https | Met | Hosted on GitHub over HTTPS. |
| discussion | Met | GitHub Issues. |
| english | Met | Documentation and issue tracker are in English. |
| maintained | Met | Actively developed. |

## Change control

| Criterion | Answer | Justification |
|---|---|---|
| repo_public | Met | Public Git repository on GitHub. |
| repo_track | Met | Git records what changed, who and when. |
| repo_interim | Met | Development happens on `main` between releases. |
| repo_distributed | Met | Git. |
| version_unique | Met | Each release has a unique version in `Cargo.toml`. |
| version_semver | Met | Semantic Versioning, stated in CHANGELOG.md. |
| version_tags | Met | Releases are tagged `vX.Y.Z`. (True once the first release is published.) |
| release_notes | Met | CHANGELOG.md. |
| release_notes_vulns | N/A | No publicly known vulnerabilities have been fixed yet. |

## Reporting

| Criterion | Answer | Justification |
|---|---|---|
| report_process | Met | GitHub Issues, described in CONTRIBUTING.md. |
| report_tracker | Met | GitHub Issues. |
| report_responses | Met | No bug reports have gone unanswered (new project). |
| enhancement_responses | Met | Same. |
| report_archive | Met | GitHub Issues is public and searchable. |
| vulnerability_report_process | Met | SECURITY.md. |
| vulnerability_report_private | Met | GitHub private vulnerability reporting (requires the setting above). |
| vulnerability_report_response | N/A | No vulnerability reports received in the last 6 months. |

## Quality

| Criterion | Answer | Justification |
|---|---|---|
| build | Met | `cargo build --release`. |
| build_common_tools | Met | Cargo. |
| build_floss_tools | Met | Rust toolchain only. |
| test | Met | `cargo test --release` (unit tests in each module). |
| test_invocation | Met | Standard `cargo test`. |
| test_most | Unmet | Unit tests cover the cryptography, encodings, config parser, canary keys and detection rules. The network path (forwarding, decoys, tarpit) is exercised by manual end-to-end runs, not yet by automated tests. |
| test_continuous_integration | Met | GitHub Actions runs build, tests and clippy on every push and pull request (`.github/workflows/ci.yml`). |
| test_policy | Met | CONTRIBUTING.md: "New behaviour comes with tests." |
| tests_are_added | Met | Version 0.5.0 added tests with its new config options (see `src/config.rs`). |
| tests_documented_added | Met | CONTRIBUTING.md. |
| warnings | Met | `cargo clippy -- -D warnings` in CI. |
| warnings_fixed | Met | CI fails on any warning. |
| warnings_strict | Met | All warnings are treated as errors. |

## Security

| Criterion | Answer | Justification |
|---|---|---|
| know_secure_design | (yours) | State your own background in secure design. |
| know_common_errors | (yours) | State your own knowledge of common vulnerability classes and how the project counters them (e.g. request-smuggling: ambiguous framing is refused; bounded resources; no secrets in logs). |
| crypto_published | Met | Only HMAC-SHA256 (RFC 2104, FIPS 180-4). |
| crypto_call | Unmet (SHOULD) | Sinkmire has no dependencies by design, so SHA-256 and HMAC are implemented in `src/util.rs` and checked against the FIPS 180-4 and RFC 4231 test vectors in the test suite. They are used only to watermark fake decoy keys, derive session identifiers and sign a short-lived bypass header. They do not protect user data, passwords or network traffic. TLS is left to the fronting proxy and, for alerts, to the system's curl. |
| crypto_floss | Met | All cryptographic code is in this Apache-2.0 repository. |
| crypto_keylength | Met | The secret is 256 bits from the OS; the config loader rejects secrets shorter than 32 characters. |
| crypto_working | Met | No broken algorithms (no MD5, SHA-1, RC4, DES). |
| crypto_weaknesses | Met | HMAC-SHA256 has no known serious weaknesses. |
| crypto_pfs | N/A | No key agreement is performed. |
| crypto_password_storage | N/A | Sinkmire stores no user passwords. |
| crypto_random | Met | Secrets come from `/dev/urandom`. The non-cryptographic generator is used only for fake decoy content and timing jitter. |
| delivery_mitm | Met | Source and release binaries are delivered over HTTPS from GitHub. |
| delivery_unsigned | Met | The installer fetches the checksum file over HTTPS and verifies the binary's SHA-256 before installing. |
| vulnerabilities_fixed_60_days | Met | No known unpatched vulnerabilities. |
| vulnerabilities_critical_fixed | Met | None reported. |
| no_leaked_credentials | Met | The example config contains placeholders only. The keys in decoys are generated at run time and are not valid for any service. |

## Analysis

| Criterion | Answer | Justification |
|---|---|---|
| static_analysis | Met | Clippy (and the Rust compiler's own checks) in CI. |
| static_analysis_common_vulnerabilities | Met | The code is safe Rust with no `unsafe` blocks, which rules out memory-safety bug classes; clippy covers common correctness errors. |
| static_analysis_fixed | Met | CI fails on findings. |
| static_analysis_often | Met | On every push and pull request. |
| dynamic_analysis | Unmet (SUGGESTED) | No fuzzing yet. Planned for the HTTP head parser and the config parser. |
| dynamic_analysis_unsafe | N/A | Written in a memory-safe language with no `unsafe` code. |
| dynamic_analysis_enable_assertions | Unmet (SUGGESTED) | Follows from the above. |
| dynamic_analysis_fixed | N/A | No dynamic-analysis findings yet. |
