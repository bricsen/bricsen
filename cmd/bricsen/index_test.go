package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

// These tests read the repository's own index, examples and provenance, as
// they are published. The rest of the tests use the frozen data in fixtures.

var (
	liveIndex    = filepath.Join(repoRoot, "index")
	liveExamples = filepath.Join(repoRoot, "examples")
	// A copy of Sigstore's public trusted root, so the check runs offline.
	// See internal/testdata/README.md.
	sigstoreRoot = filepath.Join(fixtures, "sigstore", "trusted_root.json")
)

// The example lockfile records the choice resolve makes from the published
// index and its provenance, and verify replays it without a word: the claims
// hold and the origin is shown.
func TestTheExampleLockfileHoldsAgainstTheIndex(t *testing.T) {
	var out, errs bytes.Buffer
	code := run([]string{"resolve", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"), "-index", liveIndex,
		"-unsigned-attestations", filepath.Join(liveExamples, "attestations"), "-today", "2027-01-15",
		"-attestations", filepath.Join(repoRoot, "provenance"), "-trusted-root", sigstoreRoot,
		"-capability", "serialization.json.parse", "-language", "rust"}, &out, &errs)
	if code != 0 {
		t.Fatalf("resolve: exit %d\n%s", code, errs.String())
	}
	out.Reset()
	errs.Reset()
	code = run([]string{"verify", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"), "-index", liveIndex,
		"-lock", filepath.Join(liveExamples, "bricsen.lock"),
		"-unsigned-attestations", filepath.Join(liveExamples, "attestations"), "-today", "2027-01-15",
		"-attestations", filepath.Join(repoRoot, "provenance"), "-trusted-root", sigstoreRoot}, &out, &errs)
	if code != 0 || strings.Contains(errs.String(), "not replayed") || !strings.Contains(out.String(), "0 failure(s), 0 warning(s)") {
		t.Errorf("verify: exit %d\n%s%s", code, out.String(), errs.String())
	}
}

// Each published block's release is signed by its publisher's build, as one
// statement for the manifest and the archive. The signatures are the real
// ones, checked against Sigstore's public root.
func TestEveryPublishedBlockShowsItsOrigin(t *testing.T) {
	var notes strings.Builder
	w, err := loadWorld(sources{
		policy: filepath.Join(liveExamples, "bricsen.policy.yaml"), index: liveIndex,
		signed: filepath.Join(repoRoot, "provenance"), root: sigstoreRoot,
	}, "2027-01-15", &notes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(notes.String(), "ignored") {
		t.Errorf("a provenance bundle was refused:\n%s", notes.String())
	}
	if len(w.in.Index) == 0 || len(w.in.Provenance) != len(w.in.Index) {
		t.Fatalf("%d block(s) and %d provenance statement(s)", len(w.in.Index), len(w.in.Provenance))
	}
	for i := range w.in.Index {
		m := &w.in.Index[i]
		ref := m.Block.Name + "@" + m.Block.Version
		for _, a := range m.Artifacts {
			if o := gate.OriginOf(m, a, w.in.Provenance); !o.Shown || !strings.HasPrefix(o.Builder, m.Source.Repo+"/.github/workflows/") {
				t.Errorf("%s, %s artifact: %+v", ref, a.Type, o)
			}
		}
		// Provenance says where the files came from. It backs no claim: with
		// no attestation from anyone the policy trusts, every claim is the
		// publisher's word alone.
		for _, c := range m.Claims {
			if l := gate.EffectiveLevel(&w.in, m, m.Artifacts[0], c.ID, c.Evidence); l.Any != "asserted" || l.FirstHand != "asserted" {
				t.Errorf("%s claim %s counts as %+v with no attestation", ref, c.ID, l)
			}
		}
	}
	// A statement for one block says nothing about another.
	one := []doc.Provenance{w.in.Provenance[0]}
	shown := 0
	for i := range w.in.Index {
		if gate.OriginOf(&w.in.Index[i], w.in.Index[i].Artifacts[0], one).Shown {
			shown++
		}
	}
	if shown != 1 {
		t.Errorf("one statement showed the origin of %d blocks", shown)
	}
}
