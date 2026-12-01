# AppCo registry credentials (AUTH.md)

The E2E verifier (`imagelock2hauler-e2e`) and the verification harness
(`internal/harness`) talk to the SUSE Application Collection registry
(`dp.apps.rancher.io`), so they need pull credentials for that registry.

## What you need

Two environment variables, both supplied by the operator — never committed:

| Variable      | Contents                                    |
|---------------|---------------------------------------------|
| `APPCO_USER`  | Service-account username, e.g. `sa-123456`  |
| `APPCO_TOKEN` | The matching service-account token          |

## How to obtain them

1. Log in to the [Application Collection portal](https://apps.rancher.io).
2. Open **Service accounts** and create a service account.
3. Give it the least privilege it needs: **read-only pull** for
   `dp.apps.rancher.io` images (no write, no registry admin).
4. Copy the generated username and token into the two variables above.

## How they are used

```bash
export APPCO_USER=…
export APPCO_TOKEN=…

go build ./cmd/imagelock2hauler-e2e
./imagelock2hauler-e2e --lock <images-lock-url> --workdir /tmp/e2e
```

The harness reads them into `Config.User` / `Config.Token`
(`internal/harness/harness.go`) and passes them to `crane auth login` and
`hauler login`. They are never written to disk; the recorded evidence keeps
command argv only, so tokens never leak into `EVIDENCE.md` or
`evidence.json`.

## Security notes

- Environment variables only — no config files, no shell history, no commits.
- The automated test battery is hermetic and **never** needs these
  credentials; CI runs without them.
- If a token leaks, revoke the service account in the portal and create a new
  one.
