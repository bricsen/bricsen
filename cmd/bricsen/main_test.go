package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/resolve"
	"github.com/bricsen/bricsen/internal/signed"
)

const repoRoot = "../.."

// fixtures holds a frozen index of one block, with a policy, a lockfile and
// an attestation that go with it. The tests work on these and not on the
// repository's own index and examples, which change as blocks are added.
const fixtures = repoRoot + "/internal/testdata"

func verifyExamples(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"verify",
		"-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(fixtures, "examples", "bricsen.lock"),
		"-index", filepath.Join(fixtures, "index"),
		"-today", "2027-01-15"}, extra...)
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

// The example project passes cleanly when its example attestation is read.
// This fails when the policy, the manifest or the attestation changes without
// the digests in examples/bricsen.lock: run "bricsen digest" on the changed file.
func TestExamplesHoldWithTheirAttestation(t *testing.T) {
	code, out, errs := verifyExamples(t, "-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations"))
	// The one warning: the example manifest was written by hand, so no
	// build signed it, and the example policy only warns of that.
	if code != 0 || !strings.Contains(out, "0 failure(s), 1 new warning(s), 0 known warning(s)") || !strings.Contains(out, "WARN [origin-not-shown]") {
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
	path := filepath.Join(fixtures, "examples", "attestations", "pruvo-json.re-runner.yaml")
	if code := run([]string{"digest", path}, &out, &errs); code != 0 {
		t.Fatal(errs.String())
	}
	digest := strings.Fields(out.String())[0]
	lock, err := os.ReadFile(filepath.Join(fixtures, "examples", "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lock), digest) {
		t.Errorf("examples/bricsen.lock does not name %s", digest)
	}
}

func TestVerifyFailsUnderTrustedOnly(t *testing.T) {
	dir := t.TempDir()
	policy, err := os.ReadFile(filepath.Join(fixtures, "examples", "bricsen.policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	strict := filepath.Join(dir, "bricsen.policy.yaml")
	if err := os.WriteFile(strict, bytes.Replace(policy, []byte("trust: trusted-preferred"), []byte("trust: trusted-only"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", strict,
		"-lock", filepath.Join(fixtures, "examples", "bricsen.lock"),
		"-index", filepath.Join(fixtures, "index"), "-today", "2027-01-15"}, &out, &errs)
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
		"a bad date":          {"verify", "-index", filepath.Join(fixtures, "index"), "-today", "soon"},
		"a policy off schema": {"verify", "-index", filepath.Join(fixtures, "index"), "-policy", bad},
		"a missing lockfile": {"verify", "-index", filepath.Join(fixtures, "index"),
			"-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"), "-lock", filepath.Join(dir, "none")},
	} {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs); code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", name, code, errs.String())
		}
	}
}

// trustedRoot writes the trusted root of a throwaway Sigstore to a file.
func trustedRoot(t *testing.T, dir string) string {
	t.Helper()
	sigstore, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, sigstore.FulcioCertificateAuthorities(),
		sigstore.CTLogs(), sigstore.TimestampingAuthorities(), sigstore.RekorLogs())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "trusted_root.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// A bundle that does not verify is reported and never counts: the result is
// the same as with no attestations at all.
func TestABadBundleIsIgnoredAndReported(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "forged.sigstore.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := verifyExamples(t, "-attestations", dir, "-trusted-root", trustedRoot(t, dir))
	if code != 0 || strings.Count(out, "WARN [claim-weakened]") != 2 {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "ignored") || !strings.Contains(errs, "0 signed attestation(s) verified, 1 ignored") {
		t.Errorf("the rejection was not reported:\n%s", errs)
	}
}

func TestAMissingTrustedRootIsAUsageError(t *testing.T) {
	code, _, errs := verifyExamples(t, "-attestations", t.TempDir(), "-trusted-root", filepath.Join(t.TempDir(), "none.json"))
	if code != 2 || !strings.Contains(errs, "trusted root") {
		t.Errorf("exit %d\n%s", code, errs)
	}
}

func attestExample(extra ...string) (int, string, string) {
	args := append([]string{"attest", "-index", filepath.Join(fixtures, "index"),
		"-block", "pruvo-json@0.0.0+git.b240538", "-role", "re-runner",
		"-confirm", "json-parse-exact=proven", "-dispute", "json-termination",
		"-evidence", "ci-run=https://github.com/bricsen/bricsen/actions/runs/0",
		"-issued", "2027-01-12"}, extra...)
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

// Without -sign, attest prints the statement and says plainly that it is unsigned.
func TestAttestPrintsAnUnsignedStatement(t *testing.T) {
	code, out, errs := attestExample()
	if code != 0 || !strings.Contains(out, `"gitCommit": "b24053805dcbaaf4de8b5e6cd7c6b5ee9ab9ec8f"`) ||
		!strings.Contains(out, `"verdict": "disputed"`) {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "not signed") {
		t.Errorf("the unsigned note is missing:\n%s", errs)
	}

	path := filepath.Join(t.TempDir(), "statement.json")
	if code, out, _ := attestExample("-out", path); code != 0 || out != "" {
		t.Errorf("-out: exit %d, printed %q", code, out)
	}
	if raw, err := os.ReadFile(path); err != nil || !strings.Contains(string(raw), "in-toto.io/Statement/v1") {
		t.Errorf("-out wrote %q, %v", raw, err)
	}
}

// Signing is never a side effect: it takes -sign, a file to write, and an
// identity. With none at hand it stops before it contacts anything.
func TestAttestSignsOnlyWhenAskedAndAble(t *testing.T) {
	for _, name := range []string{"SIGSTORE_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"} {
		t.Setenv(name, "")
	}
	if code, _, errs := attestExample("-sign"); code != 2 || !strings.Contains(errs, "-out") {
		t.Errorf("-sign with no -out: exit %d\n%s", code, errs)
	}
	path := filepath.Join(t.TempDir(), "a.sigstore.json")
	code, _, errs := attestExample("-sign", "-out", path)
	if code != 2 || !strings.Contains(errs, "no identity to sign with") {
		t.Errorf("-sign with no identity: exit %d\n%s", code, errs)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a file was written although nothing was signed")
	}
}

func TestAttestBadInputIsAUsageError(t *testing.T) {
	index := filepath.Join(fixtures, "index")
	block := "pruvo-json@0.0.0+git.b240538"
	cases := map[string][]string{
		"no role":             {"attest", "-index", index, "-block", block, "-confirm", "json-parse-exact=proven"},
		"no version":          {"attest", "-index", index, "-block", "pruvo-json", "-role", "auditor", "-dispute", "json-termination"},
		"an unknown block":    {"attest", "-index", index, "-block", "nothing@1", "-role", "auditor", "-dispute", "json-termination"},
		"an unknown claim":    {"attest", "-index", index, "-block", block, "-role", "auditor", "-dispute", "json.is-fast"},
		"confirm, no level":   {"attest", "-index", index, "-block", block, "-role", "auditor", "-confirm", "json-parse-exact"},
		"nothing to say":      {"attest", "-index", index, "-block", block, "-role", "auditor"},
		"an unknown artifact": {"attest", "-index", index, "-block", block, "-role", "auditor", "-dispute", "json-termination", "-artifact", "sha256:00"},
	}
	for name, args := range cases {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs); code != 2 || out.Len() != 0 {
			t.Errorf("%s: exit %d, want 2\n%s%s", name, code, out.String(), errs.String())
		}
	}
}

func resolveExample(extra ...string) (int, string, string) {
	args := append([]string{"resolve",
		"-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"),
		"-index", filepath.Join(fixtures, "index"),
		"-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations"),
		"-today", "2027-01-15"}, extra...)
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String(), errs.String()
}

// The example lockfile records the choice that resolve makes for the same
// request, from the same snapshot, so verify can replay it.
func TestResolveGivesTheChoiceTheExampleLockfileRecords(t *testing.T) {
	code, out, errs := resolveExample("-capability", "serialization.json.parse", "-language", "rust")
	if code != 0 || !strings.Contains(out, "name: pruvo-json") || !strings.Contains(out, "version: 0.0.0+git.b240538") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	lock, err := os.ReadFile(filepath.Join(fixtures, "examples", "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(out, "index: sha256:")
	if i < 0 || !strings.Contains(string(lock), strings.TrimSpace(out[i:i+len("index: sha256:")+64])) {
		t.Errorf("the lockfile does not record this snapshot; run resolve and copy its index line.\n%s", out)
	}
	code, vout, verrs := verifyExamples(t, "-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations"))
	if code != 0 || strings.Contains(verrs, "not replayed") || strings.Contains(vout, "selection") {
		t.Errorf("verify did not replay the choice cleanly: exit %d\n%s%s", code, vout, verrs)
	}
}

func TestResolveChoosesNothingRatherThanFallBack(t *testing.T) {
	code, out, errs := resolveExample("-capability", "serialization.yaml.parse")
	if code != 1 || out != "" || !strings.Contains(errs, "Nothing was chosen") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

func TestResolveBadInputIsAUsageError(t *testing.T) {
	cases := map[string][]string{
		"no capability":            {},
		"a misspelled capability":  {"-capability", "serialization.jsno.parse"},
		"a capability twice":       {"-capability", "serialization.json.parse", "-capability", "serialization.json.parse"},
		"an unknown target":        {"-capability", "serialization.json.parse", "-target", "laptop"},
		"an unknown kind":          {"-capability", "serialization.json.parse", "-kind", "plugin"},
		"an override with no why":  {"-capability", "serialization.json.parse", "-pick", "other@1"},
		"overriding to the choice": {"-capability", "serialization.json.parse", "-pick", "pruvo-json@0.0.0+git.b240538", "-reason", "x"},
		"overriding to a stranger": {"-capability", "serialization.json.parse", "-pick", "other@1", "-reason", "x"},
	}
	for name, extra := range cases {
		if code, out, errs := resolveExample(extra...); code != 2 || out != "" {
			t.Errorf("%s: exit %d, want 2\n%s%s", name, code, out, errs)
		}
	}
}

// A lockfile that names a block the rule would not choose fails, unless it
// records the override.
func TestVerifyCatchesAChoiceTheRuleWouldNotMake(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtures, "examples", "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	// Ask for a language the block does not offer: the rule now chooses nothing.
	changed := strings.Replace(string(raw), "languages: [rust]", "languages: [go]", 1)
	if changed == string(raw) {
		t.Fatal("the example lockfile no longer asks for rust")
	}
	path := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(path, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify", "-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"), "-lock", path,
		"-index", filepath.Join(fixtures, "index"), "-today", "2027-01-15",
		"-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations")}
	var out, errs bytes.Buffer
	if code := run(args, &out, &errs); code != 1 || !strings.Contains(out.String(), "FAIL [selection-mismatch]") {
		t.Errorf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

// A result that could not be written must not be reported as success.
func TestAFailedWriteIsNotSuccess(t *testing.T) {
	var errs bytes.Buffer
	if code := run([]string{"digest", filepath.Join(repoRoot, "README.md")}, brokenWriter{}, &errs); code != 2 ||
		!strings.Contains(errs.String(), "could not write") {
		t.Errorf("digest: exit %d\n%s", code, errs.String())
	}
	errs.Reset()
	args := []string{"verify", "-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(fixtures, "examples", "bricsen.lock"), "-index", filepath.Join(fixtures, "index")}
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
	args := []string{"verify", "-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(fixtures, "examples", "bricsen.lock"), "-index", filepath.Join(t.TempDir(), "nowhere")}
	if code := run(args, &out, &errs); code != 2 || out.Len() != 0 {
		t.Errorf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}

// resolve says what the project takes on with the block, and writes into the
// entry only what the flags accept. The rest is left for verify to report.
func TestResolveShowsWhatTheCallerMustDo(t *testing.T) {
	ask := []string{"-capability", "serialization.json.parse"}
	code, out, errs := resolveExample(ask...)
	if code != 0 || !strings.Contains(errs, "hazard deep-values-overflow-on-drop (NOT accepted)") ||
		!strings.Contains(errs, "Pass a small max_depth") || strings.Contains(out, "acknowledged_limitations") {
		t.Errorf("a hazard nobody accepted: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = resolveExample(append(ask, "-acknowledge", "deep-values-overflow-on-drop")...)
	if code != 0 || !strings.Contains(errs, "hazard deep-values-overflow-on-drop (accepted)") ||
		!strings.Contains(out, "acknowledged_limitations:\n    - deep-values-overflow-on-drop") {
		t.Errorf("an accepted hazard: exit %d\n%s%s", code, out, errs)
	}
	for name, extra := range map[string][]string{
		"a hazard the block does not list":    {"-acknowledge", "repeated-names-accepted"},
		"a condition the claim does not have": {"-ensure", "json-parse-exact=input-length"},
		"a condition with no claim":           {"-ensure", "input-length"},
		"an empty claim before the condition": {"-ensure", "=input-length"},
	} {
		if code, out, errs := resolveExample(append(ask, extra...)...); code != 2 || out != "" {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}
}

// The example lockfile acknowledges the block's one hazard. Without that
// line verify says so, in the publisher's words.
func TestVerifyReportsAHazardNobodyAcknowledged(t *testing.T) {
	lock, err := os.ReadFile(filepath.Join(fixtures, "examples", "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(lock), "acknowledged_limitations: [deep-values-overflow-on-drop, repeated-names-accepted]",
		"acknowledged_limitations: [repeated-names-accepted]", 1)
	if edited == string(lock) {
		t.Fatal("the example lockfile no longer acknowledges the hazard on one line")
	}
	path := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := verifyExamples(t, "-lock", path, "-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations"))
	if code != 0 || !strings.Contains(out, "WARN [hazard-not-acknowledged]") || !strings.Contains(out, "Pass a small max_depth") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// A block whose proofs need something from the caller: resolve names it,
// records it once the project says its code ensures it, and verify accepts
// exactly the lockfile that records it.
func TestAConditionLeftToTheCallerGoesFromResolveToVerify(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join(fixtures, "index", "pruvo-json", "0.0.0+git.b240538", "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const second = "  - id: json-parse-bounded-work\n"
	edited := strings.Replace(string(manifest), "enforced: always", "enforced: caller", 1)
	edited = strings.Replace(edited, second, second+"    conditions:\n      - id: input-length\n"+
		"        text: The input is at most usize::MAX / 2 bytes long. Every Rust byte slice is.\n        enforced: caller\n", 1)
	if strings.Count(edited, "enforced: caller") != 2 {
		t.Fatal("the example manifest no longer has the claims and the condition this test edits")
	}
	dir := t.TempDir()
	block := filepath.Join(dir, "index", "pruvo-json", "0.0.0+git.b240538")
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(block, "block.yaml"), []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(fixtures, "examples", "bricsen.policy.yaml")
	resolve := func(extra ...string) (int, string, string) {
		args := append([]string{"resolve", "-policy", policy, "-index", filepath.Join(dir, "index"), "-today", "2027-01-15",
			"-capability", "serialization.json.parse", "-acknowledge", "deep-values-overflow-on-drop"}, extra...)
		var out, errs bytes.Buffer
		code := run(args, &out, &errs)
		return code, out.String(), errs.String()
	}
	verify := func(entry string) string {
		raw, err := os.ReadFile(policy)
		if err != nil {
			t.Fatal(err)
		}
		digest := doc.Digest(raw)
		lock := filepath.Join(dir, "bricsen.lock")
		text := "schema: bricsen/lock/v0\npolicy_digest: " + digest + "\nblocks:\n" + entry
		if err := os.WriteFile(lock, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		code := run([]string{"verify", "-policy", policy, "-lock", lock, "-index", filepath.Join(dir, "index"), "-today", "2027-01-15"}, &out, &errs)
		// Under this policy an open duty is a warning, so anything but 0
		// means verify refused the lockfile for another reason.
		if code != 0 {
			t.Errorf("verify exit %d\n%s%s", code, out.String(), errs.String())
		}
		return out.String() + errs.String()
	}

	code, entry, errs := resolve()
	if code != 0 || !strings.Contains(errs, "condition input-length (NOT accepted)") || strings.Contains(entry, "caller_ensures") {
		t.Fatalf("nothing ensured: exit %d\n%s%s", code, entry, errs)
	}
	if strings.Count(errs, "condition input-length") != 1 {
		t.Errorf("a condition that several claims share is printed once:\n%s", errs)
	}
	if got := verify(entry); strings.Count(got, "[condition-not-ensured]") != 1 {
		t.Errorf("verify did not report the open condition once:\n%s", got)
	}

	code, entry, errs = resolve("-ensure", "input-length")
	if code != 0 || !strings.Contains(errs, "condition input-length (accepted)") || strings.Count(entry, "caller_ensures") < 2 {
		t.Fatalf("ensured for every claim: exit %d\n%s%s", code, entry, errs)
	}
	if got := verify(entry); strings.Contains(got, "condition") || strings.Contains(got, "hazard") {
		t.Errorf("verify did not accept what resolve wrote:\n%s", got)
	}

	code, entry, errs = resolve("-ensure", "json-parse-exact=input-length")
	if code != 0 || !strings.Contains(errs, "NOT accepted for") || strings.Count(entry, "caller_ensures") != 1 {
		t.Fatalf("ensured for one claim: exit %d\n%s%s", code, entry, errs)
	}
	if got := verify(entry); strings.Count(got, "[condition-not-ensured]") != 1 || strings.Contains(got, `"json-parse-exact"`) {
		t.Errorf("verify did not report the claims left open:\n%s", got)
	}
}

// Signing makes a public log entry that cannot be taken back, so a place for
// the bundle is secured before anything is signed.
func TestAttestSecuresTheOutputBeforeSigning(t *testing.T) {
	for _, name := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"} {
		t.Setenv(name, "")
	}
	t.Setenv("SIGSTORE_ID_TOKEN", "a-token")
	dir := t.TempDir()
	for name, path := range map[string]string{"a folder that is not there": filepath.Join(dir, "missing", "a.sigstore.json"), "a folder": dir} {
		code, _, errs := attestExample("-sign", "-out", path)
		if code != 2 || !strings.Contains(errs, "nothing was signed") {
			t.Errorf("%s: exit %d\n%s", name, code, errs)
		}
	}

	path := filepath.Join(dir, "a.sigstore.json")
	keep, err := reserve(path)
	if err != nil {
		t.Fatal(err)
	}
	at, err := keep.save([]byte("bundle\n"))
	got, _ := os.ReadFile(path)
	if err != nil || at != path || string(got) != "bundle\n" {
		t.Errorf("saved at %q, %v, holding %q", at, err, got)
	}
	// A reservation that is given up leaves nothing behind.
	keep, err = reserve(filepath.Join(dir, "b.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	keep.discard()
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d files are left, and one was saved", len(left))
	}
}

// Two claims may give one condition id different wordings. Accepting the id
// alone would accept a wording nobody read against the code.
func TestAConditionWordedTwoWaysIsAcceptedClaimByClaim(t *testing.T) {
	var m doc.Manifest
	m.Claims = []doc.Claim{
		{ID: "one", Evidence: "proven", Conditions: []doc.Condition{{ID: "input", Text: "The input is UTF-8.", Enforced: "caller"}}},
		{ID: "two", Evidence: "proven", Conditions: []doc.Condition{{ID: "input", Text: "The input is under 1 MiB.", Enforced: "caller"}}},
		{ID: "three", Evidence: "proven", Conditions: []doc.Condition{{ID: "same", Text: "No other thread writes.", Enforced: "caller"}}},
		{ID: "four", Evidence: "proven", Conditions: []doc.Condition{{ID: "same", Text: "No other thread writes.", Enforced: "caller"}}},
	}
	entry := func() map[string]any {
		var relied []any
		for _, c := range m.Claims {
			relied = append(relied, map[string]any{"claim": c.ID})
		}
		return map[string]any{"relied_on": relied}
	}
	var errs strings.Builder
	if msg := takeOn(&m, entry(), nil, []string{"input"}, nil, nil, &errs); !strings.Contains(msg, "CLAIM=CONDITION") {
		t.Errorf("the id alone was taken for both wordings: %q", msg)
	}
	if msg := takeOn(&m, entry(), nil, []string{"=input"}, nil, nil, &errs); msg == "" {
		t.Error("an empty claim was taken to mean every claim")
	}
	e := entry()
	if msg := takeOn(&m, e, nil, []string{"one=input", "same"}, nil, nil, &errs); msg != "" {
		t.Fatal(msg)
	}
	var got []string
	for _, r := range e["relied_on"].([]any) {
		r := r.(map[string]any)
		got = append(got, fmt.Sprint(r["claim"], r["caller_ensures"]))
	}
	if want := []string{"one[input]", "two<nil>", "three[same]", "four[same]"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// The snapshot is made from what the loaders read, not from a second look
// at the folders: every file offered counts, a rejected bundle included, and
// a signed entry with no bytes behind it does not.
func TestTheSnapshotCountsWhatWasLoaded(t *testing.T) {
	att := func(source string) doc.Attestation { return doc.Attestation{Source: source} }
	var files offered
	files.addUnsigned([]doc.Attestation{att("sha256:u")})
	files.addSigned(signed.Loaded{
		Attestations: []doc.Attestation{att("sha256:s")},
		Provenance:   []doc.Provenance{{Source: "sha256:p"}},
		Rejected: []signed.Rejected{
			{Path: "bad.sigstore.json", Digest: "sha256:bad"},
			{Path: "link.sigstore.json"},
		},
	})
	want := resolve.Snapshot(nil, []string{"sha256:s", "sha256:p", "sha256:bad"}, []string{"sha256:u"})
	if got := snapshotOf(nil, files); got != want {
		t.Errorf("snapshot = %s, want %s", got, want)
	}
}

// A condition left to the caller can be met by going through what another
// claim is about, when the manifest names that claim for it. The entry then
// relies on that claim too, and says when it is the weaker of the two.
func TestAConditionCanBeMetThroughAnotherClaim(t *testing.T) {
	var m doc.Manifest
	limits := []doc.Condition{{ID: "input-size", Text: "The input is under 1 MiB.", Enforced: "caller", MetBy: []string{"checked"}}}
	m.Claims = []doc.Claim{
		{ID: "exact", Subjects: []string{"parse"}, Evidence: "proven", Conditions: limits},
		{ID: "bounded", Subjects: []string{"parse"}, Evidence: "proven", Conditions: limits},
		{ID: "checked", Subjects: []string{"parse_checked"}, Evidence: "tested"},
		{ID: "unrelated", Subjects: []string{"format"}, Evidence: "tested"},
	}
	entry := func() map[string]any {
		return map[string]any{"relied_on": []any{
			map[string]any{"claim": "exact", "effective_level": "proven", "attestations": []any{}},
			map[string]any{"claim": "bounded", "effective_level": "proven", "attestations": []any{}},
		}}
	}
	rely := func(claim string) map[string]any {
		return map[string]any{"claim": claim, "effective_level": "tested", "attestations": []any{}}
	}
	var errs strings.Builder
	if msg := takeOn(&m, entry(), nil, nil, []string{"nowhere"}, rely, &errs); !strings.Contains(msg, "no claim by that id") {
		t.Errorf("a claim the block does not make: %q", msg)
	}
	if msg := takeOn(&m, entry(), nil, nil, []string{"unrelated"}, rely, &errs); !strings.Contains(msg, "does not name that claim") {
		t.Errorf("a claim that meets nothing: %q", msg)
	}

	errs.Reset()
	if msg := takeOn(&m, entry(), nil, nil, nil, rely, &errs); msg != "" {
		t.Fatal(msg)
	}
	if !strings.Contains(errs.String(), "NOT accepted") || !strings.Contains(errs.String(), "go through parse_checked and pass -through checked") {
		t.Errorf("the way through is not offered:\n%s", errs.String())
	}

	errs.Reset()
	e := entry()
	if msg := takeOn(&m, e, nil, nil, []string{"checked"}, rely, &errs); msg != "" {
		t.Fatal(msg)
	}
	var got []string
	for _, r := range e["relied_on"].([]any) {
		r := r.(map[string]any)
		got = append(got, fmt.Sprint(r["claim"], " ", r["effective_level"], " ", r["met_by"]))
	}
	want := []string{
		"exact proven [map[claim:checked condition:input-size]]",
		"bounded proven [map[claim:checked condition:input-size]]",
		"checked tested <nil>",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, say := range []string{"met through parse_checked", "which claim checked backs as tested", "weaker than what it protects"} {
		if !strings.Contains(errs.String(), say) {
			t.Errorf("resolve does not say %q:\n%s", say, errs.String())
		}
	}
	if strings.Contains(errs.String(), "NOT accepted") {
		t.Errorf("a condition met through a claim is shown as open:\n%s", errs.String())
	}
	// What the entry records has to be an entry verify accepts.
	lock := map[string]any{"schema": "bricsen/lock/v0", "policy_digest": "sha256:" + strings.Repeat("0", 64), "blocks": []any{map[string]any{
		"name": "x", "version": "1.0.0", "manifest_digest": "sha256:" + strings.Repeat("0", 64),
		"artifact":  map[string]any{"type": "git", "repo": "https://example.test/x", "commit": strings.Repeat("a", 40)},
		"relied_on": e["relied_on"],
	}}}
	if err := doc.Validate(doc.LockSchema, lock); err != nil {
		t.Errorf("the entry is off schema: %v", err)
	}
}

// The same condition in the same words, with a way through on one claim
// only, is still one condition to -ensure.
func TestEnsureCoversOneWordingWithDifferentWaysThrough(t *testing.T) {
	var m doc.Manifest
	limit := func(metBy ...string) []doc.Condition {
		return []doc.Condition{{ID: "input-size", Text: "The input is under 1 MiB.", Enforced: "caller", MetBy: metBy}}
	}
	m.Claims = []doc.Claim{
		{ID: "exact", Subjects: []string{"parse"}, Evidence: "proven", Conditions: limit("checked")},
		{ID: "bounded", Subjects: []string{"parse"}, Evidence: "proven", Conditions: limit()},
		{ID: "checked", Subjects: []string{"parse_checked"}, Evidence: "tested"},
	}
	e := map[string]any{"relied_on": []any{
		map[string]any{"claim": "exact", "effective_level": "proven", "attestations": []any{}},
		map[string]any{"claim": "bounded", "effective_level": "proven", "attestations": []any{}},
	}}
	var errs strings.Builder
	if msg := takeOn(&m, e, nil, []string{"input-size"}, nil, nil, &errs); msg != "" {
		t.Fatalf("-ensure by condition alone was refused: %s", msg)
	}
	for _, r := range e["relied_on"].([]any) {
		r := r.(map[string]any)
		if fmt.Sprint(r["caller_ensures"]) != "[input-size]" {
			t.Errorf("claim %v: caller_ensures is %v", r["claim"], r["caller_ensures"])
		}
	}
}

// exampleProject copies the example policy and lockfile into a new folder,
// with the Cargo.lock given, or none when it is empty.
func exampleProject(t *testing.T, cargoLock string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"bricsen.policy.yaml", "bricsen.lock"} {
		raw, err := os.ReadFile(filepath.Join(fixtures, "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if cargoLock != "" {
		if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(cargoLock), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func verifyProject(t *testing.T, dir string, extra ...string) (int, string, string) {
	t.Helper()
	return verifyExamples(t, append([]string{"-policy", filepath.Join(dir, "bricsen.policy.yaml"),
		"-lock", filepath.Join(dir, "bricsen.lock"),
		"-unsigned-attestations", filepath.Join(fixtures, "examples", "attestations")}, extra...)...)
}

// A lockfile can list a block that the project never installs. verify
// fails it, whatever the trust level: here the project builds with another
// JSON library and lists the block all the same.
func TestVerifyFailsABlockTheProjectDoesNotInstall(t *testing.T) {
	dir := exampleProject(t, "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"some-crate\",\n]\n\n"+
		"[[package]]\nname = \"some-crate\"\nversion = \"1.4.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"01\"\n")
	code, out, errs := verifyProject(t, dir)
	if code != 1 || !strings.Contains(out, "FAIL [block-not-used] pruvo-json 0.0.0+git.b240538") ||
		!strings.Contains(out, "names no package from commit b24053805dcbaaf4de8b5e6cd7c6b5ee9ab9ec8f") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// The project's folder is the lockfile's unless -project names another.
func TestVerifyReadsTheProjectNamed(t *testing.T) {
	dir := exampleProject(t, "")
	code, out, errs := verifyProject(t, dir, "-project", filepath.Join(fixtures, "examples"))
	if code != 0 || strings.Contains(out, "block-") || strings.Contains(out, "dependenc") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	if code, _, errs := verifyProject(t, dir, "-project", filepath.Join(dir, "nowhere")); code != 2 || !strings.Contains(errs, "could not read the project") {
		t.Errorf("a folder that is not there: exit %d\n%s", code, errs)
	}
}

// A project with nothing the tool reads is told so, and does not pass for checked.
func TestVerifySaysWhenItCouldNotCompare(t *testing.T) {
	code, out, errs := verifyProject(t, exampleProject(t, ""))
	if code != 0 || !strings.Contains(out, "WARN [block-use-unconfirmed] pruvo-json") || !strings.Contains(out, "WARN [dependencies-not-read] project") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// A direct dependency the lockfile leaves out warns under the example's
// policy, which is trusted-preferred.
func TestVerifyWarnsOfADependencyTheLockfileLeavesOut(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtures, "examples", "Cargo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	more := strings.Replace(string(raw), " \"some-crate\",\n", " \"some-crate\",\n \"unlisted\",\n", 1) +
		"\n[[package]]\nname = \"unlisted\"\nversion = \"3.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"02\"\n"
	code, out, errs := verifyProject(t, exampleProject(t, more))
	if code != 0 || !strings.Contains(out, "WARN [dependency-unlisted] unlisted 3.0.0") || strings.Contains(out, "dependency-unlisted] some-crate") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

// A block that another repository installs is marked so with a reason.
// verify then warns with that reason where it would have failed, and the
// mark does not cover a copy of the block that the project's files do name.
func TestVerifyWarnsOfABlockInstalledElsewhere(t *testing.T) {
	foreign := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"some-crate\",\n]\n\n" +
		"[[package]]\nname = \"some-crate\"\nversion = \"1.4.2\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"01\"\n"
	dir := exampleProject(t, foreign)
	lock := filepath.Join(dir, "bricsen.lock")
	for _, blank := range []string{"", "   ", "\u00a0\v"} {
		if code, _, errs := resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock,
			"-installed-elsewhere", blank); code != 2 || !strings.Contains(errs, "must say what installs the block") {
			t.Fatalf("a blank reason %q: exit %d\n%s", blank, code, errs)
		}
	}
	if code, _, errs := resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock,
		"-installed-elsewhere", "x", "-installed-here"); code != 2 || !strings.Contains(errs, "cannot go together") {
		t.Fatalf("both at once: exit %d\n%s", code, errs)
	}
	code, _, errs := resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock,
		"-installed-elsewhere", "the platform repository vendors it")
	if code != 0 || !strings.Contains(errs, "installed elsewhere") || strings.Contains(errs, "Now add the block") {
		t.Fatalf("resolve: exit %d\n%s", code, errs)
	}
	code, out, errs := verifyProject(t, dir)
	if code != 0 || !strings.Contains(out, "KNOWN [block-installed-elsewhere] pruvo-json") ||
		!strings.Contains(out, `"the platform repository vendors it"`) || strings.Contains(out, "block-not-used") {
		t.Errorf("verify: exit %d\n%s%s", code, out, errs)
	}
	// Chosen again without the flag, the block keeps the mark.
	code, _, errs = resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock)
	if raw, _ := os.ReadFile(lock); code != 0 || !strings.Contains(errs, "kept the mark") || !strings.Contains(string(raw), "installed_elsewhere") {
		t.Errorf("resolve again: exit %d\n%s", code, errs)
	}
	// The project's own files install the block: the mark is out of date.
	raw, err := os.ReadFile(filepath.Join(fixtures, "examples", "Cargo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.lock"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = verifyProject(t, dir)
	if code != 0 || !strings.Contains(out, "WARN [block-installed-here] pruvo-json") {
		t.Errorf("verify with the block installed: exit %d\n%s%s", code, out, errs)
	}
	code, _, errs = resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock, "-installed-here")
	if raw, _ := os.ReadFile(lock); code != 0 || !strings.Contains(errs, "took off the mark") || strings.Contains(string(raw), "installed_elsewhere") {
		t.Errorf("taking the mark off: exit %d\n%s", code, errs)
	}
}

// A warning that a block had when it was chosen, and has on every run, is
// recorded in its entry. verify still prints it, marked and counted apart,
// so that a warning that is new is the one a reader sees. A lockfile
// written before entries recorded this holds good, and everything in it
// counts as new.
func TestVerifyTellsKnownWarningsFromNewOnes(t *testing.T) {
	dir := exampleProject(t, "")
	lock := filepath.Join(dir, "bricsen.lock")
	code, out, errs := verifyProject(t, dir)
	if code != 0 || !strings.Contains(out, "WARN [origin-not-shown] pruvo-json") || strings.Contains(out, "KNOWN") {
		t.Fatalf("an earlier lockfile: exit %d\n%s%s", code, out, errs)
	}
	code, _, errs = resolveExample("-capability", "serialization.json.parse", "-language", "rust", "-lock", lock)
	if code != 0 || !strings.Contains(errs, "the entry records it as known: origin-not-shown") || !strings.Contains(read(t, lock), "known_warnings:") {
		t.Fatalf("resolve: exit %d\n%s\n%s", code, errs, read(t, lock))
	}
	code, out, errs = verifyProject(t, dir)
	if code != 0 || !strings.Contains(out, "KNOWN [origin-not-shown] pruvo-json") || strings.Contains(out, "WARN [origin-not-shown]") {
		t.Errorf("verify: exit %d\n%s%s", code, out, errs)
	}
	// The hazard nobody acknowledged is not known, however often it is seen.
	if !strings.Contains(out, "WARN [hazard-not-acknowledged] pruvo-json") || !strings.Contains(out, "0 failure(s), 3 new warning(s), 1 known warning(s)") ||
		strings.Index(out, "KNOWN [") > strings.Index(out, "WARN [") {
		t.Errorf("verify: exit %d\n%s%s", code, out, errs)
	}
}

func TestVersionNamesTheVersion(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"version"}, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if !strings.HasPrefix(out.String(), "bricsen "+Version+"\n") {
		t.Fatalf("got %q", out.String())
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(Version) {
		t.Fatalf("Version %q is not MAJOR.MINOR.PATCH, which the release workflow needs", Version)
	}
}

// The GitHub Action names its own index only as the one to fall back on: it
// is read when the lockfile names no registry index, as the fixture's does not.
func TestElseIndexIsReadWhenTheLockfileNamesNoRegistry(t *testing.T) {
	args := []string{"verify",
		"-policy", filepath.Join(fixtures, "examples", "bricsen.policy.yaml"),
		"-lock", filepath.Join(fixtures, "examples", "bricsen.lock"),
		"-today", "2027-01-15"}
	var out, errs bytes.Buffer
	if code := run(args, &out, &errs); code != 2 || !strings.Contains(errs.String(), "-index is required") {
		t.Fatalf("with no index at all: exit %d\n%s%s", code, out.String(), errs.String())
	}
	out.Reset()
	errs.Reset()
	code := run(append(args, "-else-index", filepath.Join(fixtures, "index")), &out, &errs)
	if code != 0 || !strings.Contains(out.String(), "1 block(s) checked") {
		t.Fatalf("with -else-index: exit %d\n%s%s", code, out.String(), errs.String())
	}
}
