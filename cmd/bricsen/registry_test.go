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

// These tests publish the repository's own index to a registry that lives
// only in the test's memory, and use it as a project would. Nothing leaves
// the machine.

// publish starts such a registry, pushes the published index and signed
// files to it, and returns the pinned reference with oci:// in front. The
// fetch cache is a fresh folder.
func publish(t *testing.T) (pinned string, s *httptest.Server) {
	t.Helper()
	s = httptest.NewServer(gcr.New())
	t.Cleanup(s.Close)
	t.Setenv("BRICSEN_CACHE", t.TempDir())
	trustRegistry(t, s)
	tag := "oci://" + strings.TrimPrefix(s.URL, "http://") + "/bricsen/index:latest"
	var out, errs bytes.Buffer
	if code := run([]string{"index", "push", "-index", liveIndex, "-attestations", liveSigned, "-to", tag}, &out, &errs); code != 0 {
		t.Fatalf("index push: exit %d\n%s", code, errs.String())
	}
	pinned = strings.TrimSpace(out.String())
	if !strings.HasPrefix(pinned, "oci://") || !strings.Contains(pinned, "@sha256:") {
		t.Fatalf("index push printed %q", pinned)
	}
	return pinned, s
}

func examplePolicy() string { return filepath.Join(liveExamples, "bricsen.policy.yaml") }

// resolveJSON asks for the example's JSON parser and writes the lockfile.
func resolveJSON(t *testing.T, lock string, extra ...string) string {
	t.Helper()
	var out, errs bytes.Buffer
	args := append([]string{"resolve", "-policy", examplePolicy(), "-today", "2026-12-31", "-trusted-root", sigstoreRoot,
		"-capability", "serialization.json.parse", "-language", "rust", "-lock", lock,
		"-acknowledge", "deep-values-overflow-on-drop", "-acknowledge", "repeated-names-accepted"}, extra...)
	if code := run(args, &out, &errs); code != 0 {
		t.Fatalf("resolve: exit %d\n%s", code, errs.String())
	}
	return errs.String()
}

// A block chosen from a registry index is locked with the index's digest,
// and verify then needs no -index: it fetches that very index, replays the
// choice and finds the signed files that came with it.
func TestALockfileFromARegistryIndexVerifiesByItself(t *testing.T) {
	pinned, s := publish(t)
	tag := "oci://" + strings.TrimPrefix(s.URL, "http://") + "/bricsen/index"
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", tag)

	locked, err := doc.LoadLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	sel := locked.Blocks[0].Selection
	if "oci://"+sel.Source != pinned {
		t.Fatalf("the lockfile names %q, and the index pushed is %s", sel.Source, pinned)
	}
	// The same index read from the folders gives the same snapshot, so a
	// choice does not depend on how the index reached the machine.
	example, err := doc.LoadLock(filepath.Join(liveExamples, "bricsen.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if want := example.Blocks[0].Selection.Index; sel.Index != want {
		t.Errorf("snapshot %s from the registry, %s from the folders", sel.Index, want)
	}

	// The project installs the block: its Cargo.lock, beside the lockfile,
	// takes the package from the block's commit.
	cargoLock := "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"pruvo-json\",\n]\n\n" +
		"[[package]]\nname = \"pruvo-json\"\nversion = \"0.1.1\"\n" +
		"source = \"git+https://github.com/thepolytheist/pruvo?tag=json-v0.1.1#f785bfb00e7a0486186613f2573c791399fef0a9\"\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(lock), "Cargo.lock"), []byte(cargoLock), 0o644); err != nil {
		t.Fatal(err)
	}
	verify := func() (int, string) {
		var out, errs bytes.Buffer
		code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock, "-today", "2026-12-31",
			"-trusted-root", sigstoreRoot}, &out, &errs)
		return code, out.String() + errs.String()
	}
	code, said := verify()
	if code != 0 || strings.Contains(said, "not replayed") || !strings.Contains(said, "0 failure(s), 0 new warning(s), 0 known warning(s)") ||
		!strings.Contains(said, "12 signed attestation(s) verified") {
		t.Errorf("verify: exit %d\n%s", code, said)
	}
	// A pinned index never changes, so the copy already fetched will do
	// when the registry cannot be reached.
	s.Close()
	if code, said := verify(); code != 0 {
		t.Errorf("verify with the registry gone: exit %d\n%s", code, said)
	}

	// The record names the index it was made from, and verify read that
	// index. A record that then states another snapshot was not written by
	// resolve, and would keep the choice from being replayed: it fails.
	raw, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), "index: "+sel.Index, "index: sha256:"+strings.Repeat("0", 64), 1)
	if forged == string(raw) {
		t.Fatal("the lockfile does not hold its snapshot as expected")
	}
	if err := os.WriteFile(lock, []byte(forged), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, said := verify(); code != 1 || !strings.Contains(said, "FAIL [selection-record-altered] pruvo-json 0.1.1") {
		t.Errorf("verify of a record with another snapshot: exit %d\n%s", code, said)
	}
}

// The next block is chosen from the index the lockfile already names, not
// from whatever the tag has moved to since.
func TestResolveGoesOnWithTheLockfilesIndex(t *testing.T) {
	pinned, s := publish(t)
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", pinned)
	s.Close() // only the cache can answer now
	if said := resolveJSON(t, lock); !strings.Contains(said, "index read from "+strings.TrimPrefix(pinned, "oci://")) {
		t.Errorf("resolve did not read the lockfile's index:\n%s", said)
	}
	locked, err := doc.LoadLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if got := "oci://" + locked.Blocks[0].Selection.Source; got != pinned {
		t.Errorf("the lockfile now names %s", got)
	}
}

// The lockfile names a registry index only when everything came from it.
// With other attestations, fetching the index alone would not give the
// same snapshot back.
func TestOtherAttestationsLeaveTheIndexUnnamed(t *testing.T) {
	pinned, _ := publish(t)
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", pinned, "-attestations", liveSigned)
	locked, err := doc.LoadLock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if source := locked.Blocks[0].Selection.Source; source != "" {
		t.Errorf("the lockfile names %s", source)
	}
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock}, &out, &errs)
	if code != 2 || !strings.Contains(errs.String(), "-index is required") {
		t.Errorf("verify with no index anywhere: exit %d\n%s", code, errs.String())
	}
}

func TestBlocksFromTwoIndexesNeedTheIndexNamed(t *testing.T) {
	pinned, _ := publish(t)
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", pinned)
	raw, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	// A second entry, as if chosen from another index.
	entry := string(raw[bytes.Index(raw, []byte("    - ")):])
	other := strings.Repeat("0", 64)
	digest := pinned[strings.Index(pinned, "@sha256:")+len("@sha256:"):]
	second := strings.ReplaceAll(strings.ReplaceAll(entry, digest, other), "name: pruvo-json", "name: pruvo-json-2")
	if err := os.WriteFile(lock, append(raw, second...), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock}, &out, &errs)
	if code != 2 || !strings.Contains(errs.String(), "2 different indexes") {
		t.Errorf("exit %d\n%s", code, errs.String())
	}
}

func TestIndexPushRefusesAnIndexItCannotRead(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "x", "1.0.0")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "block.yaml"), []byte("schema: nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	// The port is one nothing listens on: a push that was tried would fail
	// for another reason than the one looked for.
	code := run([]string{"index", "push", "-index", dir, "-to", "localhost:1/i:latest"}, &out, &errs)
	if code != 2 || strings.Contains(errs.String(), "could not push") {
		t.Errorf("exit %d\n%s", code, errs.String())
	}
}

// One index kept in two places, or named in two spellings, is one index.
func TestTheSameIndexInTwoPlacesIsOneIndex(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	lock := func(sources ...string) *doc.Lock {
		l := &doc.Lock{}
		for _, s := range sources {
			l.Blocks = append(l.Blocks, doc.LockedBlock{Selection: &doc.Selection{Source: s}})
		}
		return l
	}
	got, err := lockedIndex(lock("mirror.example/index@"+d, "ghcr.io/bricsen/index:v1@"+d, "ghcr.io/bricsen/index@"+d))
	if err != nil || got != "oci://ghcr.io/bricsen/index@"+d {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := lockedIndex(lock("ghcr.io/bricsen/index@"+d, "ghcr.io/bricsen/index@"+other)); err == nil {
		t.Error("two indexes were taken as one")
	}
	if got, err := lockedIndex(lock("", "")); got != "" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
}

// A check told which registry to read takes only the digest from the
// lockfile: an index kept anywhere else is looked for in that registry.
func TestIndexAtKeepsTheDigestAndNotThePlace(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	got, err := indexAt("ghcr.io/bricsen/index", "oci://evil.example/index@"+d)
	if err != nil || got != "oci://ghcr.io/bricsen/index@"+d {
		t.Errorf("got %q, %v", got, err)
	}
	got, err = indexAt("localhost:5000/index", "oci://evil.example/index:v1@"+d)
	if err != nil || got != "oci://localhost:5000/index@"+d {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "ghcr.io/bricsen/index:latest", "ghcr.io/bricsen/index@" + d, "oci://ghcr.io/bricsen/index", "a b"} {
		if got, err := indexAt(bad, "oci://evil.example/index@"+d); err == nil {
			t.Errorf("-registry %q was taken, as %q", bad, got)
		}
	}
}

// A lockfile can name any registry, and the project's own files are not a
// place to take that on trust. With -registry, the index is read only from
// the registry given: the lockfile's index is found there or the check
// does not run.
func TestRegistryFlagReadsTheLockfilesIndexOnlyFromThere(t *testing.T) {
	_, s := publish(t)
	host := strings.TrimPrefix(s.URL, "http://")
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", "oci://"+host+"/bricsen/index")
	verify := func(registry string) (int, string) {
		t.Setenv("BRICSEN_CACHE", t.TempDir())
		var out, errs bytes.Buffer
		code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock, "-today", "2026-12-31",
			"-trusted-root", sigstoreRoot, "-news", "off", "-project", liveExamples, "-registry", registry}, &out, &errs)
		return code, out.String() + errs.String()
	}
	if code, said := verify(host + "/bricsen/index"); code != 0 {
		t.Fatalf("from its own registry: exit %d\n%s", code, said)
	}
	// The same registry under another name stands for a registry that
	// does not hold this index.
	code, said := verify(host + "/someone/else")
	if code != 2 || !strings.Contains(said, "could not be fetched from "+host+"/someone/else") {
		t.Fatalf("from a registry without it: exit %d\n%s", code, said)
	}
}

// trustRegistry makes a test's own registry the one a lockfile's index is
// fetched from by default, in place of the public one, for that test.
func trustRegistry(t *testing.T, s *httptest.Server) {
	t.Helper()
	was := defaultRegistry
	defaultRegistry = strings.TrimPrefix(s.URL, "http://") + "/bricsen/index"
	t.Cleanup(func() { defaultRegistry = was })
}

// With no -registry, the public index is the one registry read: a lockfile
// that names an index kept only somewhere else is not checked.
func TestALockfileNamingAnotherRegistryIsNotTakenOnTrust(t *testing.T) {
	_, s := publish(t)
	host := strings.TrimPrefix(s.URL, "http://")
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	resolveJSON(t, lock, "-index", "oci://"+host+"/bricsen/index")
	// The default now stands for a registry that does not hold this index.
	defaultRegistry = host + "/not/the/public/index"
	t.Setenv("BRICSEN_CACHE", t.TempDir())
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock, "-today", "2026-12-31",
		"-trusted-root", sigstoreRoot, "-news", "off", "-project", liveExamples}, &out, &errs)
	if code != 2 || !strings.Contains(errs.String(), "does not get to say where its index is kept") ||
		!strings.Contains(errs.String(), "-registry REGISTRY/NAME") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}

// An index that an earlier command fetched from one registry does not
// answer, from the cache, for a check that reads another registry.
func TestTheCacheDoesNotAnswerForAnotherRegistry(t *testing.T) {
	_, s := publish(t)
	host := strings.TrimPrefix(s.URL, "http://")
	lock := filepath.Join(t.TempDir(), "bricsen.lock")
	// resolve fetches the index, which stays in the cache for what follows.
	resolveJSON(t, lock, "-index", "oci://"+host+"/bricsen/index")
	var out, errs bytes.Buffer
	code := run([]string{"verify", "-policy", examplePolicy(), "-lock", lock, "-today", "2026-12-31",
		"-trusted-root", sigstoreRoot, "-news", "off", "-project", liveExamples,
		"-registry", host + "/someone/else"}, &out, &errs)
	if code != 2 || !strings.Contains(errs.String(), "could not be fetched from "+host+"/someone/else") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errs.String())
	}
}
