package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gcr "github.com/google/go-containerregistry/pkg/registry"

	"github.com/bricsen/bricsen/internal/doc"
)

// The fixture block's own release workflow, as a certificate names it, and
// the service that issues such certificates.
const (
	pruvoBuild    = "https://github.com/thepolytheist/pruvo/.github/workflows/release.yml@refs/heads/main"
	githubActions = "https://token.actions.githubusercontent.com"
)

// said runs `bricsen attest` and writes the statement as it would be read
// unsigned: with the signer the test names. Nothing is signed.
func said(t *testing.T, dir, file, index, signer string, args ...string) {
	t.Helper()
	var out, errs bytes.Buffer
	all := append([]string{"attest", "-index", index, "-block", "pruvo-json@" + fixtureVersion}, args...)
	if code := run(all, &out, &errs); code != 0 {
		t.Fatalf("attest %v: exit %d\n%s", args, code, errs.String())
	}
	var st struct {
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || len(st.Subject) != 1 {
		t.Fatalf("attest printed %s (%v)", out.String(), err)
	}
	// JSON is YAML, so the file is written as JSON.
	raw, err := json.Marshal(map[string]any{
		"signer":    map[string]string{"identity": signer, "issuer": githubActions},
		"subject":   map[string]string{"type": "git", "repo": st.Subject[0].Name, "commit": st.Subject[0].Digest["gitCommit"]},
		"predicate": st.Predicate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A project pins a block. Its publisher then withdraws that version. The
// index the project pinned does not change, so the project learns of it as
// news, and the build stops. In an index that holds the withdrawal the
// block cannot be chosen any more, and update says so and leaves the
// lockfile alone. When the publisher restores the version, all is as before.
func TestAWithdrawnBlockFromEndToEnd(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, index, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length")
	if code, out, errs := cli("verify", "-index", index, "-lock", lock); code != 0 {
		t.Fatalf("before anything is withdrawn: exit %d\n%s%s", code, out, errs)
	}
	before := read(t, lock)

	news := t.TempDir()
	said(t, news, "withdrawn.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10",
		"-withdraw-block", "it reads past the end of its input", "-see", "https://example.com/advisory/1")
	code, out, errs := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", news)
	if code != 1 || !strings.Contains(out, "FAIL") || !strings.Contains(out, "block-withdrawn") ||
		!strings.Contains(out, "its publisher has withdrawn this block version: it reads past the end of its input See https://example.com/advisory/1") {
		t.Fatalf("after the withdrawal, as news: exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(errs, "news was read unsigned") {
		t.Errorf("unsigned news must be said out loud:\n%s", errs)
	}
	// Dated after the day that is checked, it is not yet in force.
	if _, out, _ := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", news, "-today", "2027-01-09"); strings.Contains(out, "block-withdrawn") {
		t.Fatalf("a withdrawal dated the 10th counted on the 9th:\n%s", out)
	}

	// The same statement inside the index a choice is made from.
	code, out, errs = cli("resolve", "-index", index, "-unsigned-attestations", news, "-capability", "serialization.json.parse")
	if code != 1 || !strings.Contains(out+errs, "its publisher has withdrawn it: it reads past the end of its input") {
		t.Fatalf("resolve with the withdrawal: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = cli("resolve", "-index", index, "-unsigned-attestations", news, "-capability", "serialization.json.parse",
		"-pick", "pruvo-json@"+fixtureVersion, "-reason", "we need it")
	if code == 0 || !strings.Contains(out+errs, "is not among the blocks that can be chosen") {
		t.Fatalf("an override must not bring a withdrawn block back: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = cli("update", "-index", index, "-unsigned-attestations", news, "-lock", lock)
	if code != 1 || !strings.Contains(out+errs, "has withdrawn it") {
		t.Fatalf("update with the withdrawal: exit %d\n%s%s", code, out, errs)
	}
	if read(t, lock) != before {
		t.Fatal("update changed the lockfile although it could not choose")
	}

	// A build of some other repository withdraws nothing.
	spite := t.TempDir()
	said(t, spite, "spite.yaml", index, "https://github.com/someone/else/.github/workflows/x.yml@refs/heads/main",
		"-role", "auditor", "-issued", "2027-01-10", "-withdraw-block", "we do not like it")
	if code, out, errs := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", spite); code != 0 {
		t.Fatalf("a stranger's withdrawal counted: exit %d\n%s%s", code, out, errs)
	}

	// The publisher restores the version.
	said(t, news, "restored.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-12", "-restore-block")
	if code, out, errs := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", news); code != 0 {
		t.Fatalf("after the block was restored: exit %d\n%s%s", code, out, errs)
	}
}

// A registry can word a version's manifest anew. A withdrawal signed against
// the new wording still reaches a project that pinned the old one, since the
// word is on the block version.
func TestAWithdrawalReachesAProjectThatPinnedAnEarlierWording(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, index, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length")
	reworded := indexOf(t, map[string]string{pruvoAt: callerManifest(t) + "\n# worded anew\n"})
	news := t.TempDir()
	said(t, news, "withdrawn.yaml", reworded, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10", "-withdraw-block", "it is broken")
	code, out, errs := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", news)
	if code != 1 || !strings.Contains(out, "block-withdrawn") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
}

// resolve chooses from the index it is given, which can be older than the
// registry's newest. It does not take a block that was withdrawn since, and
// does not quietly take the next one either: verify replays the choice from
// that index alone.
func TestResolveDoesNotTakeABlockWithdrawnSinceItsIndex(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	news := t.TempDir()
	said(t, news, "withdrawn.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10", "-withdraw-block", "it is broken")
	w, err := loadWorld(sources{policy: fixturePolicy(), index: index}, "2027-01-15", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	req := doc.Request{Capabilities: []string{"serialization.json.parse"}}
	if c := choose(w, req, accepting{}, io.Discard); c.err != "" || c.entry == nil {
		t.Fatalf("before the news: %q, entry %v", c.err, c.entry)
	}
	if w.news, err = doc.LoadAttestations(news); err != nil {
		t.Fatal(err)
	}
	c := choose(w, req, accepting{}, io.Discard)
	if !strings.Contains(c.err, "was withdrawn after this index was published: its publisher has withdrawn it: it is broken") || c.entry != nil {
		t.Fatalf("after the news: %q, entry %v", c.err, c.entry)
	}
}

// The server's search and describe say the same as its resolve: a block
// withdrawn since the index is shown as withdrawn, with a reason that
// stays on one line whatever its signer wrote.
func TestTheMCPToolsShowABlockWithdrawnSinceTheIndex(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	news := t.TempDir()
	said(t, news, "withdrawn.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10",
		"-withdraw-block", "it is broken\n::error::made up")
	s := servedExample(index)
	s.from.unsignedNews = news
	call := mcpSession(t, s)
	const want = "its publisher has withdrawn it: it is broken ::error::made up"
	var found searchOut
	if msg := call("search", searchArgs{Capability: "serialization.json.parse"}, &found); msg != "" {
		t.Fatal(msg)
	}
	if len(found.Blocks) != 1 || found.Blocks[0].Withdrawn != want {
		t.Errorf("search: %+v", found.Blocks)
	}
	var shown describeOut
	if msg := call("describe", describeArgs{Name: "pruvo-json"}, &shown); msg != "" {
		t.Fatal(msg)
	}
	if shown.Withdrawn != want {
		t.Errorf("describe: %q", shown.Withdrawn)
	}
	var got resolveOut
	if msg := call("resolve", resolveArgs{Capabilities: []string{"serialization.json.parse"}}, &got); !strings.Contains(msg, "was withdrawn after this index was published") {
		t.Errorf("resolve: %q", msg)
	}
}

// So it is for one claim taken back since the index: describe says so.
func TestTheMCPToolsShowAClaimTakenBackSinceTheIndex(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	level := func(s *served) claimLevel {
		t.Helper()
		var shown describeOut
		if msg := mcpSession(t, s)("describe", describeArgs{Name: "pruvo-json"}, &shown); msg != "" {
			t.Fatal(msg)
		}
		for _, l := range shown.Levels {
			if l.Claim == "json-parse-exact" {
				return l
			}
		}
		t.Fatalf("describe shows no such claim: %+v", shown.Levels)
		return claimLevel{}
	}
	s := servedExample(index)
	before := level(s)
	if before.TakenBack {
		t.Fatalf("before the news nothing is taken back: %+v", before)
	}
	news := t.TempDir()
	said(t, news, "back.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10", "-withdraw", "json-parse-exact")
	s.from.unsignedNews = news
	if after := level(s); !after.TakenBack || after.Trusted != "asserted" {
		t.Errorf("after the news: %+v", after)
	}
}

// The publisher takes one claim back. A project that relies on it is told,
// whether or not its policy trusts the publisher for anything.
func TestAClaimTakenBackByItsPublisherReachesAPinnedProject(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, index, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length")
	news := t.TempDir()
	said(t, news, "back.yaml", index, pruvoBuild, "-role", "publisher", "-issued", "2027-01-10", "-withdraw", "json-parse-exact")
	code, out, errs := cli("verify", "-index", index, "-lock", lock, "-unsigned-news", news)
	if !strings.Contains(out, "claim-withdrawn") || !strings.Contains(out, `the publisher has taken back claim "json-parse-exact"`) {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
}

func TestAttestRefusesAWordOnTheBlockThatSaysNothing(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	for _, c := range []struct {
		want string
		args []string
	}{
		{"say opposite things", []string{"-withdraw-block", "x", "-restore-block"}},
		{"needs the reason", []string{"-withdraw-block", ""}},
		{"needs the reason", []string{"-withdraw-block", "  ", "-confirm", "json-parse-exact=tested"}},
		{"say opposite things", []string{"-withdraw-block", "", "-restore-block"}},
		{"-see goes with", []string{"-see", "https://example.com/a", "-confirm", "json-parse-exact=tested"}},
		{"at least one claim, or about the block as a whole", nil},
	} {
		var out, errs bytes.Buffer
		args := append([]string{"attest", "-index", index, "-block", "pruvo-json@" + fixtureVersion, "-role", "publisher"}, c.args...)
		if code := run(args, &out, &errs); code != 2 || !strings.Contains(errs.String(), c.want) {
			t.Errorf("%v: exit %d, want 2 and %q:\n%s", c.args, code, c.want, errs.String())
		}
	}
}

// With a registry, verify looks at the newest index by itself. When the
// pinned index is the newest there is nothing to read, and when the
// registry cannot be reached the build goes on and says so.
func TestVerifyLooksForNewsInTheRegistry(t *testing.T) {
	s := httptest.NewServer(gcr.New())
	t.Cleanup(s.Close)
	t.Setenv("BRICSEN_CACHE", t.TempDir())
	trustRegistry(t, s)
	tag := "oci://" + strings.TrimPrefix(s.URL, "http://") + "/bricsen/index"
	var out, errs bytes.Buffer
	if code := run([]string{"index", "push", "-index", indexOf(t, map[string]string{pruvoAt: callerManifest(t)}), "-to", tag + ":latest"}, &out, &errs); code != 0 {
		t.Fatalf("index push: exit %d\n%s", code, errs.String())
	}
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, tag, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length")

	code, stdout, stderr := cli("verify", "-lock", lock)
	if code != 0 || strings.Contains(stdout, "news-not-checked") {
		t.Fatalf("the pinned index is the newest: exit %d\n%s%s", code, stdout, stderr)
	}
	// A bundle in the news that fails its checks is named, not passed over.
	news := t.TempDir()
	if err := os.WriteFile(filepath.Join(news, "bad.sigstore.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	trusted := filepath.Join("..", "..", "internal", "testdata", "sigstore", "trusted_root.json")
	code, stdout, stderr = cli("verify", "-lock", lock, "-news", news, "-trusted-root", trusted)
	if code != 0 || !strings.Contains(stderr, "ignored news") || !strings.Contains(stderr, "bad.sigstore.json") {
		t.Fatalf("a bad bundle as news: exit %d\n%s%s", code, stdout, stderr)
	}
	s.Close()
	code, stdout, stderr = cli("verify", "-lock", lock)
	if code != 0 || !strings.Contains(stdout, "WARN") || !strings.Contains(stdout, "news-not-checked") {
		t.Fatalf("the registry is gone and the index is cached: exit %d\n%s%s", code, stdout, stderr)
	}
	// Reading attestations from somewhere else does not turn the look for
	// news off: the index still came from the registry.
	_, stdout, stderr = cli("verify", "-lock", lock, "-unsigned-attestations", t.TempDir())
	if !strings.Contains(stdout, "news-not-checked") {
		t.Fatalf("other attestations, and the registry is gone:\n%s%s", stdout, stderr)
	}
	code, stdout, stderr = cli("verify", "-lock", lock, "-news", "off")
	if code != 0 || strings.Contains(stdout, "news-not-checked") {
		t.Fatalf("-news off: exit %d\n%s%s", code, stdout, stderr)
	}
}

// Under trusted-only verify fails a block whose origin is not shown, so
// resolve does not choose it there, with or without an override.
func TestTrustedOnlyDoesNotChooseABlockThatVerifyWouldFail(t *testing.T) {
	index := indexOf(t, map[string]string{pruvoAt: callerManifest(t)})
	backing := t.TempDir()
	said(t, backing, "proven.yaml", index, "https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main",
		"-role", "re-runner", "-issued", "2027-01-10", "-confirm", "json-parse-exact=proven")
	policy, err := os.ReadFile(fixturePolicy())
	if err != nil {
		t.Fatal(err)
	}
	strict := filepath.Join(t.TempDir(), "bricsen.policy.yaml")
	if err := os.WriteFile(strict, bytes.Replace(policy, []byte("trust: trusted-preferred"), []byte("trust: trusted-only"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	ask := []string{"-index", index, "-unsigned-attestations", backing, "-capability", "serialization.json.parse"}

	// As the policy stands the block is chosen, and the note says what is missing.
	code, out, errs := cli("resolve", ask...)
	if code != 0 || !strings.Contains(out+errs, "origin not shown") {
		t.Fatalf("under trusted-preferred: exit %d\n%s%s", code, out, errs)
	}
	// The entry says which version of the rule chose it, as a number, and
	// which signed files counted.
	kept := filepath.Join(t.TempDir(), "bricsen.lock")
	if code, out, errs := cli("resolve", append([]string{"-lock", kept}, ask...)...); code != 0 {
		t.Fatalf("resolve -lock: exit %d\n%s%s", code, out, errs)
	}
	if text := read(t, kept); !strings.Contains(text, "\n        rule: 2\n") || !strings.Contains(text, "\n        accepted: sha256:") {
		t.Errorf("the entry does not record its rule and what was accepted:\n%s", text)
	}
	if code, out, errs := cli("verify", "-index", index, "-unsigned-attestations", backing, "-lock", kept); code == 2 ||
		!strings.Contains(out, "1 block(s) checked under trusted-preferred") || strings.Contains(out+errs, "selection-") || strings.Contains(errs, "not replayed") {
		t.Errorf("verify of the entry just written: exit %d\n%s%s", code, out, errs)
	}

	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	code, out, errs = cli("resolve", append([]string{"-policy", strict, "-lock", lock}, ask...)...)
	if code != 1 || !strings.Contains(out+errs, "nothing signed shows that its files came from its publisher's repository") {
		t.Fatalf("under trusted-only: exit %d\n%s%s", code, out, errs)
	}
	if _, err := os.Stat(lock); err == nil {
		t.Error("a lockfile was written for a block that was not chosen")
	}
	code, out, errs = cli("resolve", append([]string{"-policy", strict, "-pick", "pruvo-json@" + fixtureVersion, "-reason", "we need it"}, ask...)...)
	if code == 0 || !strings.Contains(out+errs, "is not among the blocks that can be chosen") {
		t.Fatalf("an override must not bring the block back: exit %d\n%s%s", code, out, errs)
	}
}
