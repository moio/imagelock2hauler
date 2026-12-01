# Contributing

Thanks for considering a contribution to `imagelock2hauler`. This guide covers running the test suite, submitting a pull request, and what reviewers expect.

## Running tests

The automated test suite (the battery) is a plain Go test run — it needs no credentials, no network, no external binaries, and finishes in seconds:

```bash
go test ./... -count=1 -cover
```

There is only one test suite; it lives beside the code it tests:

| Location | What it covers |
|---|---|
| `internal/lock/lock_test.go` | parsing and strict validation of `ImagesLock` files |
| `internal/manifest/manifest_test.go` | Hauler manifest generation and annotations |

Below 75% statement coverage in either package means tests were skipped or weakened — do not pad with low-value tests; extend existing ones through the public API.

## Writing tests

- Same package, same framework (standard Go testing), file next to the code (`foo_test.go` in the package directory).
- Test through the package's public entry points: `Parse` for `lock`, `Build`/`Emit` for `manifest`.
- Test fixtures live in `testdata/` at the repo root (`fluent-bit.images-lock.yaml` and its tampered variant). Regenerate them from a live AppCo lock only if the schema genuinely changed; schema drift must be noticed, not absorbed.

## Build

```bash
go build ./cmd/imagelock2hauler       # main CLI (stdin lock, stdout manifest)
go build ./cmd/imagelock2hauler-e2e   # manual e2e verifier, recorded evidence — not automated
```

The E2E verifier needs AppCo registry credentials (`APPCO_USER` / `APPCO_TOKEN`) —
see [AUTH.md](AUTH.md).

## Generated code

There is no generated code. If that changes, add the regeneration command here.

## Commit conventions

Commit messages follow the [Conventional Commits](https://www.conventionalcommits.org/) format and are validated by the `Commitlint` CI job on every pull request. Examples: `feat: add X`, `fix(scope): correct Y`, `docs: update README`.

## Pull request process

1. Open a PR against `main` using the PR template (what the change does and why, `fixes <issue>`, reviewer notes).
2. CI must pass. Required: the `test-battery` job on every PR to `main` (bot PRs included).
3. New code needs tests through its real usage path; the battery exercises direct dependencies, so a bump that breaks behavior fails.
4. Labels: `enhancement`, `bug`, or `documentation`.
