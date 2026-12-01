package harness

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"imagelock2hauler/internal/lock"
)

const fixtureLock = "../../testdata/fluent-bit.images-lock.yaml"

// digest constants taken from the fixture so the assertions are explicit.
const (
	amd64ConfigmapDigest = "sha256:5440865792e84541a53b0924a9c747c11ae319f4bd25ce8143a6c0e446f2e81f"
	amd64FluentbitDigest = "sha256:5053161ed6eb0f5817eff621dbb8dd5d158764d2aaeb8026452de39b3676cf13"
	configmapRepo        = "dp.apps.rancher.io/containers/configmap-reload"
	fluentbitRepo        = "dp.apps.rancher.io/containers/fluent-bit"
)

func mustParse(t *testing.T, path string) *lock.Lock {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	l, err := lock.Parse(data)
	if err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	return l
}

func newHarnessWithLock(t *testing.T) *harness {
	t.Helper()
	return &harness{l: mustParse(t, fixtureLock), platforms: DefaultPlatforms}
}

func TestExpectedDigestsAndSelected(t *testing.T) {
	h := newHarnessWithLock(t)
	got := h.expectedDigests()
	want := map[string]string{
		amd64ConfigmapDigest: configmapRepo,
		amd64FluentbitDigest: fluentbitRepo,
	}
	if len(got) != len(want) {
		t.Fatalf("expectedDigests: got %d entries, want %d: %v", len(got), len(want), got)
	}
	for dg, repo := range want {
		if got[dg] != repo {
			t.Errorf("expectedDigests[%s] = %q, want %q", dg, got[dg], repo)
		}
	}
	for _, arm64 := range []string{"sha256:86dccfbede35e5870caf9ec0e0bd12473aaefb7fd6e82148622e8af6ca2d253e",
		"sha256:e7cd0a6c1aae2e22f0aa6ff400fd0323d0c26b82e1753c58ac833c4a0b8f7496"} {
		if _, ok := got[arm64]; ok {
			t.Errorf("expectedDigests contains non-selected arch digest %s", arm64)
		}
	}
	if !h.selected("linux/amd64") {
		t.Error("selected(linux/amd64) = false, want true")
	}
	for _, arch := range []string{"linux/arm64", "", "windows/amd64"} {
		if h.selected(arch) {
			t.Errorf("selected(%q) = true, want false", arch)
		}
	}
}

func TestStepRecording(t *testing.T) {
	h := &harness{cfg: Config{Lock: "x", Workdir: t.TempDir()}}
	h.begin("3-reference-flow")
	h.ok("fine")
	h.begin("4-hauler-sync")
	h.fail("bad")
	if h.cur.OK {
		t.Error("failed step reported OK")
	}
	if err := h.cur.err(); err == nil || !strings.Contains(err.Error(), "4-hauler-sync") || !strings.Contains(err.Error(), "bad") {
		t.Errorf("Step.err() = %v, want failure mentioning step name and detail", err)
	}
	if exit, _ := h.cmd("note", "false"); exit != 1 {
		t.Fatalf("cmd(false) exit = %d, want 1", exit)
	}
	if len(h.cur.Cmds) != 1 || h.cur.Cmds[0].Cmd != "false" || h.cur.Cmds[0].Exit != 1 || h.cur.Cmds[0].Note != "note" {
		t.Fatalf("cmd record = %+v, want argv/exit/note recorded", h.cur.Cmds)
	}
	h.begin("7-verdict")
	h.ok("done")
	if failed := h.failedSteps(); len(failed) != 1 || failed[0] != "4-hauler-sync" {
		t.Errorf("failedSteps = %v, want [4-hauler-sync]", failed)
	}
	if h.stepOK("4-hauler-sync") || !h.stepOK("3-reference-flow") || h.stepOK("nonexistent") {
		t.Error("stepOK results wrong")
	}
	lines := h.checklist()
	if len(lines) != 4 {
		t.Fatalf("checklist has %d lines, want 4", len(lines))
	}
	if lines[0] != "[ ] digest set in haul == lock digest set for the selected platforms, none extra (integrity)" {
		t.Errorf("checklist[0] = %q", lines[0])
	}
	if lines[1] != "[ ] cosign verification at sync time with SUSE pubkey + tlog (authenticity)" {
		t.Errorf("checklist[1] = %q (step 4 failed → want [ ])", lines[1])
	}
}

func TestChildEnv(t *testing.T) {
	h := &harness{shimDir: "/shim", dockerCfg: "/dc", sigstoreRoot: "/tuf"}
	env := h.childEnv()
	for _, want := range []string{"DOCKER_CONFIG=/dc", "TUF_ROOT=/tuf", "COSIGN_PASSWORD="} {
		if !containsEnv(env, want) {
			t.Errorf("childEnv missing %s", want)
		}
	}
	if !containsEnv(env, "PATH=/shim:"+os.Getenv("PATH")) {
		t.Error("childEnv PATH does not prepend the shim dir")
	}
}

func containsEnv(env []string, want string) bool {
	for _, e := range env {
		if e == want {
			return true
		}
	}
	return false
}

func TestReadSourceLocal(t *testing.T) {
	data, err := readSource(fixtureLock)
	if err != nil {
		t.Fatalf("readSource(fixture): %v", err)
	}
	if !strings.Contains(string(data), "kind: ImagesLock") {
		t.Error("readSource returned wrong bytes")
	}
	if _, err := readSource("no-such-file.yaml"); err == nil {
		t.Error("readSource(missing) = nil error, want error")
	}
	// https:// prefix branch, failing fast against a closed local port.
	if _, err := readSource("https://127.0.0.1:1/nothing"); err == nil {
		t.Error("readSource(unreachable https) = nil error, want error")
	}
}

func TestDownload(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pubkey-bytes"))
	}))
	defer ok.Close()
	dest := filepath.Join(t.TempDir(), "ap-pubkey.pem")
	if err := download(ok.URL, dest); err != nil {
		t.Fatalf("download(200): %v", err)
	}
	if b, err := os.ReadFile(dest); err != nil || string(b) != "pubkey-bytes" {
		t.Errorf("downloaded file = %q (%v), want pubkey-bytes", b, err)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer failing.Close()
	if err := download(failing.URL, filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("download(404) = %v, want HTTP 404 error", err)
	}
}

func TestWriteKeychainShim(t *testing.T) {
	dir := t.TempDir()
	if err := writeKeychainShim(dir); err != nil {
		t.Fatalf("writeKeychainShim: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "docker-credential-osxkeychain"))
	if err != nil {
		t.Fatalf("shim file: %v", err)
	}
	if !strings.Contains(string(b), "credentials not found in native keychain") {
		t.Error("shim does not emit the docker no-credentials answer")
	}
	if err := writeKeychainShim(filepath.Join(dir, "missing", "sub")); err == nil {
		t.Error("writeKeychainShim(bad dir) = nil error, want error")
	}
}

func TestPlatformOfAndFindArtifact(t *testing.T) {
	arts := []storeArtifact{
		{Reference: "ref", Type: "image", Platform: "linux/amd64", Digest: "sha256:a"},
		{Reference: "sha256:a.att", Type: "atts", Digest: "sha256:b"},
		{Reference: "unrelated", Type: "sigs", Digest: "sha256:c"},
	}
	if got := platformOf(arts, "sha256:a"); got != "linux/amd64" {
		t.Errorf("platformOf = %q, want linux/amd64", got)
	}
	if got := platformOf(arts, "sha256:z"); got != "" {
		t.Errorf("platformOf(miss) = %q, want empty", got)
	}
	if got := findArtifact(arts, "sha256:a", "atts"); got != "sha256:b" {
		t.Errorf("findArtifact = %q, want sha256:b", got)
	}
	for _, tc := range []struct{ dg, kind string }{
		{"sha256:a", "sigs"}, // kind exists but reference doesn't match
		{"sha256:z", "atts"},
	} {
		if got := findArtifact(arts, tc.dg, tc.kind); got != "" {
			t.Errorf("findArtifact(%s, %s) = %q, want empty", tc.dg, tc.kind, got)
		}
	}
}

func TestCmdStdin(t *testing.T) {
	h := &harness{}
	h.begin("2-convert")
	exit, out := h.cmdStdin("echo", []byte("lock-bytes"), "sh", "-c", "cat; echo oops >&2")
	if exit != 0 {
		t.Fatalf("cmdStdin exit = %d, want 0", exit)
	}
	if out != "lock-bytes" {
		t.Errorf("cmdStdin stdout = %q, want lock-bytes", out)
	}
	if n := len(h.cur.Cmds); n != 1 {
		t.Fatalf("cmdStdin recorded %d records, want 1", n)
	}
	rec := h.cur.Cmds[0]
	if !strings.Contains(rec.Cmd, "sh -c") || !strings.Contains(rec.Note, "oops") {
		t.Errorf("record = %+v, want argv and stderr captured in note", rec)
	}
	h.begin("6-negative")
	exit, _ = h.cmdStdin("fail", nil, "false")
	if exit != 1 {
		t.Errorf("cmdStdin(false) exit = %d, want 1", exit)
	}
}

func TestWriteEvidence(t *testing.T) {
	dir := t.TempDir()
	h := &harness{cfg: Config{Lock: "fixture", Workdir: dir}, platforms: DefaultPlatforms, lockSHA: "deadbeef"}
	h.begin("3-reference-flow")
	h.ok("verified")
	mdPath := h.writeEvidence()
	if mdPath != filepath.Join(dir, "EVIDENCE.md") {
		t.Fatalf("writeEvidence path = %s", mdPath)
	}
	md, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("EVIDENCE.md: %v", err)
	}
	for _, want := range []string{"# E2E Evidence — imagelock2hauler", "Lock: `fixture`", "sha256(lock): `deadbeef`", "### 3-reference-flow — PASS"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("EVIDENCE.md missing %q", want)
		}
	}
	jb, err := os.ReadFile(filepath.Join(dir, "evidence.json"))
	if err != nil {
		t.Fatalf("evidence.json: %v", err)
	}
	var steps []Step
	if err := json.Unmarshal(jb, &steps); err != nil {
		t.Fatalf("parsing evidence.json: %v", err)
	}
	if len(steps) != 1 || steps[0].Name != "3-reference-flow" || !steps[0].OK {
		t.Errorf("evidence.json steps = %+v", steps)
	}
}

// TestFetchLockAndConvert exercises the offline steps end-to-end, including
// the library/CLI byte-parity assertion inside convert. It builds the real
// converter CLI with the local toolchain; nothing touches the network.
func TestFetchLockAndConvert(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "imagelock2hauler")
	build := exec.Command("go", "build", "-o", bin, "imagelock2hauler/cmd/imagelock2hauler")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building converter CLI: %v\n%s", err, out)
	}
	h := &harness{cfg: Config{
		Lock:       fixtureLock,
		Workdir:    t.TempDir(),
		ConvertBin: bin,
	}, platforms: DefaultPlatforms}
	h.begin("1-fetch-lock")
	if err := h.fetchLock(); err != nil {
		t.Fatalf("fetchLock: %v", err)
	}
	if h.l == nil || h.lockSHA == "" || len(h.lockBytes) == 0 {
		t.Fatal("fetchLock left harness state empty")
	}
	h.begin("2-convert")
	if err := h.convert(); err != nil {
		t.Fatalf("convert: %v", err)
	}
	converted, err := os.ReadFile(h.manifestPath)
	if err != nil {
		t.Fatalf("converted.yaml: %v", err)
	}
	if !strings.Contains(string(converted), "sha256:") {
		t.Error("converted manifest is not digest-pinned")
	}
}
