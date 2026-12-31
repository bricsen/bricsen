package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func verifyExamples(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"verify",
		"-policy", filepath.Join(root, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(root, "examples", "bricsen.lock"),
		"-index", filepath.Join(root, "index"),
		"-today", "2027-01-15"}, extra...)
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

// The example project passes cleanly when its example attestation is read.
// This fails when the policy, the manifest or the attestation changes without
// the digests in examples/bricsen.lock: run "bricsen digest" on the changed file.
func TestExamplesHoldWithTheirAttestation(t *testing.T) {
	code, out, errs := verifyExamples(t, "-unsigned-attestations", filepath.Join(root, "examples", "attestations"))
	if code != 0 || !strings.Contains(out, "0 failure(s), 0 warning(s)") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "Nothing proves who wrote them") {
		t.Errorf("the unsigned warning is missing:\n%s", errs)
	}
}

// Without attestations nothing backs the claims, and the example policy only warns.
func TestExamplesWarnWithoutAttestations(t *testing.T) {
	code, out, errs := verifyExamples(t)
	if code != 0 || strings.Count(out, "WARN [claim-weakened]") != 2 || !strings.Contains(out, "WARN [below-minimum]") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

func TestTheLockfileNamesTheAttestationByDigest(t *testing.T) {
	var out, errs bytes.Buffer
	path := filepath.Join(root, "examples", "attestations", "pruvo-json.re-runner.yaml")
	if code := run([]string{"digest", path}, &out, &errs); code != 0 {
		t.Fatal(errs.String())
	}
	digest := strings.Fields(out.String())[0]
	lock, err := os.ReadFile(filepath.Join(root, "examples", "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lock), digest) {
		t.Errorf("examples/bricsen.lock does not name %s", digest)
	}
}

func TestVerifyFailsUnderTrustedOnly(t *testing.T) {
	dir := t.TempDir()
	policy, err := os.ReadFile(filepath.Join(root, "examples", "bricsen.policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	strict := filepath.Join(dir, "bricsen.policy.yaml")
	if err := os.WriteFile(strict, bytes.Replace(policy, []byte("trust: trusted-preferred"), []byte("trust: trusted-only"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", strict,
		"-lock", filepath.Join(root, "examples", "bricsen.lock"),
		"-index", filepath.Join(root, "index"), "-today", "2027-01-15"}, &out, &errs)
	// The policy file changed, so the lockfile is stale, and nothing backs the claims.
	if code != 1 || !strings.Contains(out.String(), "FAIL [policy-changed]") || !strings.Contains(out.String(), "FAIL [claim-weakened]") {
		t.Errorf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}

func TestBadInputIsAUsageError(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bricsen.policy.yaml")
	if err := os.WriteFile(bad, []byte("schema: bricsen/policy/v0\ntrust: sometimes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no command":          {},
		"unknown command":     {"frobnicate"},
		"no index":            {"verify"},
		"a bad date":          {"verify", "-index", filepath.Join(root, "index"), "-today", "soon"},
		"a policy off schema": {"verify", "-index", filepath.Join(root, "index"), "-policy", bad},
		"a missing lockfile": {"verify", "-index", filepath.Join(root, "index"),
			"-policy", filepath.Join(root, "examples", "bricsen.policy.yaml"), "-lock", filepath.Join(dir, "none")},
	} {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs); code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", name, code, errs.String())
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

// A result that could not be written must not be reported as success.
func TestAFailedWriteIsNotSuccess(t *testing.T) {
	var errs bytes.Buffer
	if code := run([]string{"digest", filepath.Join(root, "README.md")}, brokenWriter{}, &errs); code != 2 ||
		!strings.Contains(errs.String(), "could not write") {
		t.Errorf("digest: exit %d\n%s", code, errs.String())
	}
	errs.Reset()
	args := []string{"verify", "-policy", filepath.Join(root, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(root, "examples", "bricsen.lock"), "-index", filepath.Join(root, "index")}
	if code := run(args, brokenWriter{}, &errs); code != 2 {
		t.Errorf("verify: exit %d\n%s", code, errs.String())
	}
}

func TestAskingForHelpIsNotAnError(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"verify", "-h"}, &out, &errs); code != 0 || !strings.Contains(errs.String(), "-index") {
		t.Errorf("exit %d\n%s", code, errs.String())
	}
	if code := run([]string{"verify", "-no-such-flag"}, &out, &errs); code != 2 {
		t.Errorf("an unknown flag: exit %d", code)
	}
}

// Go stops reading flags at the first plain argument, so one stray word would
// silently drop every flag after it, such as the policy to check against.
func TestAStrayArgumentIsRefused(t *testing.T) {
	code, out, errs := verifyExamples(t, "stray", "-policy", "/nonexistent.yaml")
	if code != 2 || out != "" || !strings.Contains(errs, `unexpected argument "stray"`) {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

func TestAMissingIndexIsAUsageError(t *testing.T) {
	var out, errs bytes.Buffer
	args := []string{"verify", "-policy", filepath.Join(root, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(root, "examples", "bricsen.lock"), "-index", filepath.Join(t.TempDir(), "nowhere")}
	if code := run(args, &out, &errs); code != 2 || out.Len() != 0 {
		t.Errorf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}
