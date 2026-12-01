# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Strict `ImagesLock` parser (`internal/lock`): HIP-0019 draft format as emitted
  by AppCo. Unknown fields, malformed refs and bad digest shapes fail loudly so
  upstream schema drift is noticed, not absorbed.
- Hauler manifest builder and emitter (`internal/manifest`) plus the
  `imagelock2hauler` CLI (stdin lock → stdout manifest). Digest pinning is the
  default; tag-based refs exist only behind `--pin=tag`.
- Manual E2E verifier `imagelock2hauler-e2e` and the verification harness
  (`internal/harness`): fetch a live AppCo lock, convert it, and record
  reproducible evidence that the Hauler flow preserves integrity and
  authenticity guarantees.
- CI on every PR: test battery (required status check), commitlint enforcement
  of the Conventional Commits format, zizmor GitHub Actions security scan.
- GitHub issue and pull request templates, `CONTRIBUTING.md`, `AGENTS.md` agent
  instructions and the MIT `LICENSE`.
- `AUTH.md` describing how to obtain and handle AppCo registry credentials.

### Fixed

- Committed the missing test fixtures (`testdata/fluent-bit.images-lock.yaml`
  and its tampered variant).

### Changed

- `go` module directive updated to Go 1.27.0.
- Dependency `go.yaml.in/yaml/v4` updated to v4.0.0.
