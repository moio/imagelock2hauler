# AGENTS.md

## Setup
- Build: `go build ./cmd/imagelock2hauler` (main CLI; stdin `ImagesLock`, stdout Hauler manifest)
- Build e2e verifier (manual evidence runs, never automated): `go build ./cmd/imagelock2hauler-e2e`

## Test & lint
- Battery: `go test ./... -count=1 -cover` — under 10s, fully hermetic, `internal/lock` and `internal/manifest` both ≥75% statement coverage. Run after every dependency change.
- No linter or formatter tooling is configured; `gofmt` is the convention.

## Conventions
- Never weaken strict parsing. Unknown `ImagesLock` fields, malformed refs, bad digest shape, and wrong `apiVersion`/`kind` must fail loudly — lenient paths (`--allow-unknown`, `--ignore-errors`) were explicitly rejected so schema drift is noticed, not absorbed.
- Digest pinning is the default and the invariant; tag-based refs only exist behind `--pin=tag` (integrity-degrading, discouraged).
- Commit messages follow the Conventional Commits format, enforced by the `commitlint` CI job on every PR (`commitlint.config.js`). Example: `feat: add X` or `fix(scope): correct Y`.
