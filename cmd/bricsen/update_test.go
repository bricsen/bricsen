package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gcr "github.com/google/go-containerregistry/pkg/registry"

	"github.com/bricsen/bricsen/internal/doc"
)

const fixtureVersion = "0.0.0+git.b240538"

// callerManifest is the fixture's manifest with a condition left to the
// caller on its two parse claims, so that there is a condition to accept
// beside the hazard.
func callerManifest(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtures, "index", "pruvo-json", fixtureVersion, "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	const second = "  - id: json-parse-bounded-work\n"
	edited := strings.Replace(string(raw), "enforced: always", "enforced: caller", 1)
	edited = strings.Replace(edited, second, second+"    conditions:\n      - id: input-length\n"+
		"        text: The input is at most usize::MAX / 2 bytes long. Every Rust byte slice is.\n        enforced: caller\n", 1)
	if strings.Count(edited, "enforced: caller") != 2 {
		t.Fatal("the fixture manifest no longer has the claims and the condition this test edits")
	}
	return edited
}

// change replaces one piece of a manifest, and fails when it is not there.
func change(t *testing.T, manifest, old, new string) string {
	t.Helper()
	if strings.Count(manifest, old) != 1 {
		t.Fatalf("the manifest does not hold %q exactly once", old)
	}
	return strings.Replace(manifest, old, new, 1)
}

// renamed is the manifest as another block's.
func renamed(t *testing.T, manifest, name string) string {
	t.Helper()
	out := change(t, manifest, "  name: pruvo-json\n", "  name: "+name+"\n")
	return out
}

// indexOf writes an index of the given manifests, each as NAME/VERSION,
// into a new folder.
func indexOf(t *testing.T, manifests map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "index")
	for at, text := range manifests {
		folder := filepath.Join(dir, filepath.FromSlash(at))
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "block.yaml"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixturePolicy() string { return filepath.Join(fixtures, "examples", "bricsen.policy.yaml") }

// cli runs the tool on the fixture policy and returns its exit code, what
// it printed and what it noted.
func cli(command string, args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	code := run(append([]string{command, "-policy", fixturePolicy(), "-today", "2027-01-15"}, args...), &out, &errs)
	return code, out.String(), errs.String()
}

// lockJSON asks for a JSON parser and writes the lockfile.
func lockJSON(t *testing.T, lock, index string, extra ...string) {
	t.Helper()
	args := append([]string{"-index", index, "-lock", lock, "-capability", "serialization.json.parse"}, extra...)
	if code, out, errs := cli("resolve", args...); code != 0 {
		t.Fatalf("resolve: exit %d\n%s%s", code, out, errs)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const pruvoAt = "pruvo-json/" + fixtureVersion

// A block that is the very same in the newer index keeps what the project
// accepted about it. The lockfile then names the new index, and verify
// replays the choice from it with nothing left open.
func TestUpdateKeepsWhatWasAcceptedForTheSameBlock(t *testing.T) {
	manifest := callerManifest(t)
	first := indexOf(t, map[string]string{pruvoAt: manifest})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, first, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length",
		"-installed-elsewhere", "the platform repository")
	before := read(t, lock)

	// The same index changes nothing, and the file is not touched.
	code, out, errs := cli("update", "-lock", lock, "-index", first)
	if code != 0 || !strings.Contains(out, "pruvo-json "+fixtureVersion+": unchanged") || read(t, lock) != before {
		t.Fatalf("the same index: exit %d\n%s%s", code, out, errs)
	}

	// An index that gained another block is another snapshot.
	other := change(t, renamed(t, manifest, "other-toml"),
		"capabilities: [serialization.json.parse, serialization.json.ijson-check]", "capabilities: [serialization.toml.parse]")
	second := indexOf(t, map[string]string{pruvoAt: manifest, "other-toml/" + fixtureVersion: other})

	code, out, errs = cli("update", "-lock", lock, "-index", second, "-dry-run")
	if code != 0 || read(t, lock) != before || !strings.Contains(errs, "Nothing was written") {
		t.Fatalf("a dry run writes nothing: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = cli("update", "-lock", lock, "-index", second)
	if code != 0 || !strings.Contains(out, "the same block, chosen again") || !strings.Contains(out, "kept: 3 hazard(s) and condition(s)") ||
		strings.Contains(out, "NOT accepted") {
		t.Fatalf("a newer index: exit %d\n%s%s", code, out, errs)
	}
	after := read(t, lock)
	if after == before || strings.Count(after, "caller_ensures") != 2 || !strings.Contains(after, "deep-values-overflow-on-drop") ||
		!strings.Contains(after, "reason: the platform repository") {
		t.Fatalf("what was accepted is kept:\n%s", after)
	}
	code, out, errs = cli("verify", "-lock", lock, "-index", second)
	if code != 0 || strings.Contains(out, "hazard-not-acknowledged") || strings.Contains(out, "condition-not-ensured") ||
		strings.Contains(errs, "not replayed") {
		t.Fatalf("verify after the move: exit %d\n%s%s", code, out, errs)
	}
}

// A block that changed, under the same version or as a new one, is not the
// block the project accepted hazards and conditions for. Nothing is carried
// over, every one of them is listed, and verify reports them until someone
// accepts them again.
func TestUpdateCarriesNothingOverToAChangedBlock(t *testing.T) {
	manifest := callerManifest(t)
	first := indexOf(t, map[string]string{pruvoAt: manifest})
	accept := []string{"-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length"}

	cases := map[string]struct {
		index map[string]string
		head  string
	}{
		"the same version with other words": {
			map[string]string{pruvoAt: change(t, manifest, "one of 10,000 did not.", "one of 5,000 did not.")},
			"pruvo-json " + fixtureVersion + ": the block changed under the same version",
		},
		"a newer version": {
			map[string]string{pruvoAt: manifest, "pruvo-json/0.0.1": change(t, manifest, "version: "+fixtureVersion, "version: 0.0.1")},
			"pruvo-json " + fixtureVersion + " -> pruvo-json 0.0.1",
		},
	}
	for name, c := range cases {
		lock := filepath.Join(t.TempDir(), "bricsen.lock")
		lockJSON(t, lock, first, accept...)
		second := indexOf(t, c.index)
		code, out, errs := cli("update", "-lock", lock, "-index", second)
		if code != 0 || !strings.Contains(out, c.head) {
			t.Fatalf("%s: exit %d\n%s%s", name, code, out, errs)
		}
		for _, want := range []string{
			"hazard deep-values-overflow-on-drop: NOT accepted. It was accepted for the block as it was",
			"condition input-length of claim json-parse-exact: NOT accepted. It was accepted for the block as it was",
			"condition input-length of claim json-parse-bounded-work: NOT accepted.",
			"not accepted: 3.",
			"bricsen resolve -lock " + lock + " -index " + second + " -policy " + fixturePolicy() + " -today 2027-01-15 -capability serialization.json.parse",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the report lacks %q:\n%s", name, want, out)
			}
		}
		after := read(t, lock)
		if strings.Contains(after, "caller_ensures") || strings.Contains(after, "acknowledged_limitations") {
			t.Errorf("%s: an acceptance was carried over:\n%s", name, after)
		}
		code, out, errs = cli("verify", "-lock", lock, "-index", second)
		if code != 0 || !strings.Contains(out, "hazard-not-acknowledged") || !strings.Contains(out, "condition-not-ensured") {
			t.Errorf("%s: verify after the move: exit %d\n%s%s", name, code, out, errs)
		}
	}
}

// An override is a person's answer to "this block rather than that one". It
// is kept while the rule still gives that other block, and anything else
// stops the move with the lockfile as it was.
func TestUpdateKeepsAnOverrideOnlyWhileTheQuestionIsTheSame(t *testing.T) {
	manifest := callerManifest(t)
	otherAt := "zeta-json/" + fixtureVersion
	other := renamed(t, manifest, "zeta-json")
	first := indexOf(t, map[string]string{pruvoAt: manifest, otherAt: other})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, first, "-pick", "zeta-json@"+fixtureVersion, "-reason", "the team already runs it")
	before := read(t, lock)

	toml := change(t, renamed(t, manifest, "other-toml"),
		"capabilities: [serialization.json.parse, serialization.json.ijson-check]", "capabilities: [serialization.toml.parse]")
	grown := indexOf(t, map[string]string{pruvoAt: manifest, otherAt: other, "other-toml/" + fixtureVersion: toml})
	scratch := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(scratch, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := cli("update", "-lock", scratch, "-index", grown)
	after := read(t, scratch)
	if code != 0 || !strings.Contains(after, "instead_of: pruvo-json@"+fixtureVersion) || !strings.Contains(after, "the team already runs it") ||
		!strings.Contains(after, "name: zeta-json") {
		t.Fatalf("the override is kept: exit %d\n%s%s\n%s", code, out, errs, after)
	}

	stops := map[string]struct {
		index map[string]string
		says  string
	}{
		"the block taken is gone": {
			map[string]string{pruvoAt: manifest},
			"it can no longer be chosen for its request",
		},
		"the rule chooses another block now": {
			map[string]string{pruvoAt: manifest, otherAt: other,
				"pruvo-json/0.0.1": change(t, manifest, "version: "+fixtureVersion, "version: 0.0.1")},
			"the rule now chooses pruvo-json@0.0.1. The reason given was: the team already runs it",
		},
	}
	for name, c := range stops {
		code, out, errs := cli("update", "-lock", lock, "-index", indexOf(t, c.index))
		if code != 1 || !strings.Contains(out, "needs a decision") || !strings.Contains(out, c.says) || read(t, lock) != before {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}

	// The way out is to move the rest without the block and choose it by hand.
	gone := indexOf(t, map[string]string{pruvoAt: manifest})
	code, out, errs = cli("update", "-lock", lock, "-index", gone)
	if code != 1 || !strings.Contains(out, "bricsen update -lock "+lock+" -index "+gone+" -policy "+fixturePolicy()+" -today 2027-01-15 -drop zeta-json") {
		t.Fatalf("the report names the way out: exit %d\n%s%s", code, out, errs)
	}
	scratch = filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(scratch, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = cli("update", "-lock", scratch, "-index", gone, "-drop", "zeta-json")
	if code != 0 || !strings.Contains(out, "left out, as -drop says") || !strings.Contains(read(t, scratch), "blocks: []") {
		t.Fatalf("-drop: exit %d\n%s%s\n%s", code, out, errs, read(t, scratch))
	}
	lockJSON(t, scratch, gone)
	if !strings.Contains(read(t, scratch), "name: pruvo-json") {
		t.Errorf("resolve adds the block afterwards:\n%s", read(t, scratch))
	}
	if code, _, errs := cli("update", "-lock", lock, "-index", gone, "-drop", "no-such"); code != 2 || !strings.Contains(errs, "holds no block by that name") {
		t.Errorf("-drop of a block that is not there: exit %d\n%s", code, errs)
	}

	// Once the rule gives the block by itself, no override is left to record.
	alone := indexOf(t, map[string]string{otherAt: other})
	code, out, errs = cli("update", "-lock", lock, "-index", alone)
	if code != 0 || !strings.Contains(out, "the override is gone") || strings.Contains(read(t, lock), "override") {
		t.Errorf("the rule agrees now: exit %d\n%s%s", code, out, errs)
	}
}

// A request that no block answers any more stops the move, and so does a
// lockfile with no index to go to.
func TestUpdateStopsWhenItCannotChoose(t *testing.T) {
	manifest := callerManifest(t)
	first := indexOf(t, map[string]string{pruvoAt: manifest})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, first)
	before := read(t, lock)

	toml := change(t, manifest, "capabilities: [serialization.json.parse, serialization.json.ijson-check]", "capabilities: [serialization.toml.parse]")
	code, out, errs := cli("update", "-lock", lock, "-index", indexOf(t, map[string]string{pruvoAt: toml}))
	if code != 1 || !strings.Contains(out, "No block qualifies for its request any more") || read(t, lock) != before {
		t.Errorf("nothing qualifies: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = cli("update", "-lock", lock)
	if code != 2 || !strings.Contains(errs, "-index is required") {
		t.Errorf("no index named: exit %d\n%s%s", code, out, errs)
	}
}

// A lockfile written under another policy is chosen again under this one.
func TestUpdateMovesALockfileToAChangedPolicy(t *testing.T) {
	manifest := callerManifest(t)
	index := indexOf(t, map[string]string{pruvoAt: manifest})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, index, "-acknowledge", "deep-values-overflow-on-drop")

	policy := filepath.Join(t.TempDir(), "bricsen.policy.yaml")
	if err := os.WriteFile(policy, []byte(change(t, read(t, fixturePolicy()), "trust: trusted-preferred", "trust: open")), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	args := []string{"-policy", policy, "-today", "2027-01-15", "-lock", lock, "-index", index}
	if code := run(append([]string{"update"}, args...), &out, &errs); code != 0 || !strings.Contains(out.String(), "the policy changed") {
		t.Fatalf("update: exit %d\n%s%s", code, out.String(), errs.String())
	}
	if !strings.Contains(read(t, lock), "deep-values-overflow-on-drop") {
		t.Errorf("the block is the same, so its hazard stays accepted:\n%s", read(t, lock))
	}
	out.Reset()
	errs.Reset()
	if code := run(append([]string{"verify"}, args...), &out, &errs); code != 0 || strings.Contains(out.String(), "policy") {
		t.Errorf("verify under the new policy: exit %d\n%s%s", code, out.String(), errs.String())
	}
}

// With a registry, update needs no -index: it reads what the registry
// serves now under the name the lockfile's index came from. The old index
// is still there by its digest, so the report can say whether a hazard is
// worded as it was.
func TestUpdateFollowsTheRegistryAndComparesTheWording(t *testing.T) {
	s := httptest.NewServer(gcr.New())
	t.Cleanup(s.Close)
	t.Setenv("BRICSEN_CACHE", t.TempDir())
	trustRegistry(t, s)
	tag := "oci://" + strings.TrimPrefix(s.URL, "http://") + "/bricsen/index"
	push := func(manifest string) string {
		t.Helper()
		var out, errs bytes.Buffer
		if code := run([]string{"index", "push", "-index", indexOf(t, map[string]string{pruvoAt: manifest}), "-to", tag + ":latest"}, &out, &errs); code != 0 {
			t.Fatalf("index push: exit %d\n%s", code, errs.String())
		}
		return strings.TrimPrefix(strings.TrimSpace(out.String()), "oci://")
	}
	manifest := callerManifest(t)
	push(manifest)
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, tag, "-acknowledge", "deep-values-overflow-on-drop")

	reworded := change(t, manifest, "  summary: JSON (RFC 8259) parser", "  summary: A JSON (RFC 8259) parser")
	second := push(reworded)
	code, out, errs := cli("update", "-lock", lock)
	if code != 0 || !strings.Contains(out, "hazard deep-values-overflow-on-drop: NOT accepted. It was accepted for the block as it was, and that is not carried over. It is worded as before.") {
		t.Fatalf("the hazard reads the same: exit %d\n%s%s", code, out, errs)
	}
	if !strings.Contains(read(t, lock), "source: "+second) {
		t.Fatalf("the lockfile names the index it moved to, %s:\n%s", second, read(t, lock))
	}

	lockJSON(t, lock, "oci://"+second, "-acknowledge", "deep-values-overflow-on-drop")
	push(change(t, reworded, "one of 10,000 did not.", "one of 5,000 did not."))
	code, out, errs = cli("update", "-lock", lock)
	if code != 0 || !strings.Contains(out, "Its wording changed. Before: ") || !strings.Contains(out, "one of 10,000 did not.") ||
		!strings.Contains(out, "one of 5,000 did not.") {
		t.Fatalf("the hazard reads differently: exit %d\n%s%s", code, out, errs)
	}
	if code, out, errs := cli("verify", "-lock", lock); code != 0 || !strings.Contains(out, "hazard-not-acknowledged") {
		t.Errorf("verify after the move: exit %d\n%s%s", code, out, errs)
	}
}

// Under a changed policy every record is made anew, with today's date:
// verify replays a record on its own date, under the policy the lockfile
// names. An entry that cannot be chosen again must not get the new policy's
// digest written over it, and a lockfile with no blocks moves too.
func TestUpdateUnderAChangedPolicyRenewsEveryRecord(t *testing.T) {
	manifest := callerManifest(t)
	index := indexOf(t, map[string]string{pruvoAt: manifest})
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	var out, errs bytes.Buffer
	if code := run([]string{"resolve", "-policy", fixturePolicy(), "-today", "2026-06-01", "-index", index, "-lock", lock,
		"-capability", "serialization.json.parse"}, &out, &errs); code != 0 {
		t.Fatalf("resolve: exit %d\n%s", code, errs.String())
	}
	chosen := read(t, lock)

	policy := filepath.Join(t.TempDir(), "bricsen.policy.yaml")
	if err := os.WriteFile(policy, []byte(change(t, read(t, fixturePolicy()), "trust: trusted-preferred", "trust: open")), 0o644); err != nil {
		t.Fatal(err)
	}
	update := func(lock string) (int, string) {
		var out, errs bytes.Buffer
		code := run([]string{"update", "-policy", policy, "-today", "2027-01-15", "-lock", lock, "-index", index}, &out, &errs)
		return code, out.String() + errs.String()
	}
	if code, said := update(lock); code != 0 || !strings.Contains(read(t, lock), "date: \"2027-01-15\"") && !strings.Contains(read(t, lock), "date: 2027-01-15") {
		t.Fatalf("the record is made anew: exit %d\n%s\n%s", code, said, read(t, lock))
	}

	// The same entry with no record of how it was chosen.
	at, end := strings.Index(chosen, "      selection:"), strings.Index(chosen, "      version:")
	if at < 0 || end < at {
		t.Fatalf("the lockfile has no selection record to cut:\n%s", chosen)
	}
	unrecorded := chosen[:at] + chosen[end:]
	bare := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(bare, []byte(unrecorded), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, said := update(bare); code != 1 || !strings.Contains(said, "cannot be chosen again under the changed policy") || read(t, bare) != unrecorded {
		t.Errorf("an entry with no record, under a changed policy: exit %d\n%s", code, said)
	}
	if code, out, errs := cli("update", "-lock", bare, "-index", index); code != 0 || !strings.Contains(out, "left as it is") || read(t, bare) != unrecorded {
		t.Errorf("an entry with no record, under the same policy: exit %d\n%s%s", code, out, errs)
	}

	empty := filepath.Join(t.TempDir(), "bricsen.lock")
	if err := os.WriteFile(empty, []byte("schema: bricsen/lock/v0\npolicy_digest: sha256:"+strings.Repeat("0", 64)+"\nblocks: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, said := update(empty); code != 0 || !strings.Contains(read(t, empty), "blocks: []") || strings.Contains(read(t, empty), strings.Repeat("0", 64)) {
		t.Errorf("a lockfile with no blocks: exit %d\n%s\n%s", code, said, read(t, empty))
	}
}

// Going through a claim was accepted for the conditions the old entry
// records, and for no others. When the entry comes to rely on another claim
// whose condition the same claim could meet, that condition stays open, and
// the command the report suggests keeps what the entry already holds.
func TestUpdateKeepsGoingThroughAClaimOnlyWhereItWasRecorded(t *testing.T) {
	const condition = "      - id: input-length\n        text: The input is at most usize::MAX / 2 bytes long. Every Rust byte slice is.\n"
	manifest := change(t, callerManifest(t), "  - id: json-parse-bounded-work\n    conditions:\n"+condition+"        enforced: caller\n",
		"  - id: json-parse-bounded-work\n    conditions:\n"+condition+"        enforced: caller\n        met_by: [json-strict-exact]\n")
	manifest = change(t, manifest, condition+"        enforced: caller\n    trusted:", condition+"        enforced: caller\n        met_by: [json-strict-exact]\n    trusted:")
	index := indexOf(t, map[string]string{pruvoAt: manifest})
	raw, err := os.ReadFile(filepath.Join(index, filepath.FromSlash(pruvoAt), "block.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	attested := func(claims ...string) string {
		t.Helper()
		text := "signer:\n  identity: https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main\n" +
			"  issuer: https://token.actions.githubusercontent.com\n" +
			"subject:\n  type: git\n  repo: https://github.com/thepolytheist/pruvo\n  commit: b24053805dcbaaf4de8b5e6cd7c6b5ee9ab9ec8f\n" +
			"predicate:\n  manifest_digest: " + digestOf(raw) + "\n  role: re-runner\n  basis: first-hand\n  claims:\n"
		for _, id := range claims {
			text += "    - {id: " + id + ", verdict: confirmed, level: proven}\n"
		}
		text += "  issued: 2027-01-12\n  expires: 2028-01-12\n"
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "re-runner.yaml"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	lockJSON(t, lock, index, "-unsigned-attestations", attested("json-parse-exact"),
		"-acknowledge", "deep-values-overflow-on-drop", "-through", "json-strict-exact")
	if before := read(t, lock); strings.Count(before, "met_by") != 1 || strings.Contains(before, "claim: json-parse-bounded-work") {
		t.Fatalf("the entry relies on one parse claim, met through the strict one:\n%s", before)
	}

	both := attested("json-parse-exact", "json-parse-bounded-work")
	code, out, errs := cli("update", "-lock", lock, "-index", index, "-unsigned-attestations", both)
	for _, want := range []string{
		"claim json-parse-bounded-work: now relied on, as proven",
		"condition input-length of claim json-parse-bounded-work: NOT accepted. The entry did not rely on this claim before.",
		"kept: 2 hazard(s) and condition(s)",
		"not accepted: 1.",
		" -today 2027-01-15 -unsigned-attestations " + both + " -capability serialization.json.parse -acknowledge deep-values-overflow-on-drop -through json-parse-exact=input-length:json-strict-exact",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	after := read(t, lock)
	if code != 0 || strings.Count(after, "met_by") != 1 || !strings.Contains(after, "claim: json-parse-bounded-work") {
		t.Fatalf("exit %d\n%s%s\n%s", code, out, errs, after)
	}
	open := func(when string) {
		t.Helper()
		code, out, errs := cli("verify", "-lock", lock, "-index", index, "-unsigned-attestations", both)
		if code != 0 || strings.Count(out, "condition-not-ensured") != 1 || strings.Count(read(t, lock), "met_by") != 1 {
			t.Errorf("%s, verify reports the one open condition: exit %d\n%s%s\n%s", when, code, out, errs, read(t, lock))
		}
	}
	open("after the move")

	// The command the report suggests records again what the entry holds,
	// and nothing more: the open condition is not taken on by running it.
	lockJSON(t, lock, index, "-unsigned-attestations", both, "-acknowledge", "deep-values-overflow-on-drop",
		"-through", "json-parse-exact=input-length:json-strict-exact")
	open("after the suggested command")

	for name, value := range map[string]string{
		"a claim that does not meet it":   "json-parse-exact=input-length:json-no-panics",
		"a condition the claim lacks":     "json-parse-exact=no-such:json-strict-exact",
		"a claim the block does not make": "json-parse-exact=input-length:nowhere",
		"half a value":                    "json-parse-exact:json-strict-exact",
	} {
		code, _, errs := cli("resolve", "-index", index, "-unsigned-attestations", both, "-capability", "serialization.json.parse", "-through", value)
		if code != 2 || !strings.Contains(errs, "-through") {
			t.Errorf("%s: exit %d\n%s", name, code, errs)
		}
	}
	// Two claims for one condition of one claim is refused in either order,
	// so that no claim is relied on for a record that was not made.
	for _, values := range [][2]string{
		{"json-parse-exact=input-length:json-no-panics", "json-parse-exact=input-length:json-strict-exact"},
		{"json-parse-exact=input-length:json-strict-exact", "json-parse-exact=input-length:json-no-panics"},
	} {
		code, out, errs := cli("resolve", "-index", index, "-unsigned-attestations", both, "-capability", "serialization.json.parse",
			"-through", values[0], "-through", values[1])
		if code != 2 || out != "" || !strings.Contains(errs, "was already given as met through") {
			t.Errorf("%v: exit %d\n%s%s", values, code, out, errs)
		}
	}
}

// Blocks chosen from different snapshots of one registry name all move to
// what that name serves now, with no -index.
func TestUpdateFollowsOneNameAcrossSnapshots(t *testing.T) {
	s := httptest.NewServer(gcr.New())
	t.Cleanup(s.Close)
	t.Setenv("BRICSEN_CACHE", t.TempDir())
	trustRegistry(t, s)
	tag := "oci://" + strings.TrimPrefix(s.URL, "http://") + "/bricsen/index"
	push := func(manifests map[string]string) {
		t.Helper()
		var out, errs bytes.Buffer
		if code := run([]string{"index", "push", "-index", indexOf(t, manifests), "-to", tag + ":latest"}, &out, &errs); code != 0 {
			t.Fatalf("index push: exit %d\n%s", code, errs.String())
		}
	}
	manifest := callerManifest(t)
	toml := change(t, renamed(t, manifest, "other-toml"),
		"capabilities: [serialization.json.parse, serialization.json.ijson-check]", "capabilities: [serialization.toml.parse]")
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	push(map[string]string{pruvoAt: manifest})
	lockJSON(t, lock, tag)
	push(map[string]string{pruvoAt: manifest, "other-toml/" + fixtureVersion: toml})
	if code, out, errs := cli("resolve", "-index", tag, "-lock", lock, "-capability", "serialization.toml.parse"); code != 0 {
		t.Fatalf("resolve: exit %d\n%s%s", code, out, errs)
	}
	if code, _, errs := cli("verify", "-lock", lock); code != 2 || !strings.Contains(errs, "different indexes") {
		t.Fatalf("two snapshots in one lockfile: exit %d\n%s", code, errs)
	}
	if code, out, errs := cli("update", "-lock", lock); code != 0 {
		t.Fatalf("update: exit %d\n%s%s", code, out, errs)
	}
	if code, out, errs := cli("verify", "-lock", lock); code != 0 || strings.Contains(errs, "not replayed") {
		t.Errorf("verify after the move: exit %d\n%s%s", code, out, errs)
	}
}

// A value with a space or a quote in it is one word of a suggested command.
func TestSuggestedCommandsQuoteTheirValues(t *testing.T) {
	for in, want := range map[string]string{
		"bricsen.lock": "bricsen.lock", "my project/bricsen.lock": "'my project/bricsen.lock'",
		"it's": `'it'\''s'`, "": "''", "oci://host:5000/a@sha256:ab": "oci://host:5000/a@sha256:ab",
	} {
		if got := quote(in); got != want {
			t.Errorf("quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func digestOf(raw []byte) string { return doc.Digest(raw) }

// Claims that share a condition may each be met through another claim, and
// resolve then says of each way through which claim backs it.
func TestResolveReportsEachWayThroughByItsOwnClaim(t *testing.T) {
	const condition = "      - id: input-length\n        text: The input is at most usize::MAX / 2 bytes long. Every Rust byte slice is.\n        enforced: caller\n"
	const ways = "        met_by: [json-strict-exact, json-strict-bounded-work]\n"
	manifest := callerManifest(t)
	if strings.Count(manifest, condition) != 2 {
		t.Fatal("the manifest does not state the condition twice")
	}
	manifest = strings.ReplaceAll(manifest, condition, condition+ways)
	index := indexOf(t, map[string]string{pruvoAt: manifest})
	code, out, errs := cli("resolve", "-index", index, "-capability", "serialization.json.parse",
		"-through", "json-parse-exact=input-length:json-strict-exact",
		"-through", "json-parse-bounded-work=input-length:json-strict-bounded-work")
	if code != 0 || strings.Count(out, "met_by") != 2 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	for _, want := range []string{"which claim json-strict-exact backs as", "which claim json-strict-bounded-work backs as"} {
		if strings.Count(errs, want) != 1 {
			t.Errorf("resolve does not say %q once:\n%s", want, errs)
		}
	}
}
