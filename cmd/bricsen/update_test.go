package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gcr "github.com/google/go-containerregistry/pkg/registry"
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
	lockJSON(t, lock, first, "-acknowledge", "deep-values-overflow-on-drop", "-ensure", "input-length")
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
	if after == before || strings.Count(after, "caller_ensures") != 2 || !strings.Contains(after, "deep-values-overflow-on-drop") {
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
			"bricsen resolve -lock " + lock + " -index " + second + " -capability serialization.json.parse",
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
