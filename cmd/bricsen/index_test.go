package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

// These tests read the repository's own index, examples and signed files, as
// they are published. The rest of the tests use the frozen data in fixtures.

var (
	liveIndex    = filepath.Join(repoRoot, "index")
	liveExamples = filepath.Join(repoRoot, "examples")
	// Each release's build provenance, and the registry's signed attestations.
	liveSigned = filepath.Join(repoRoot, "signed")
	// A copy of Sigstore's public trusted root, so the check runs offline.
	// See internal/testdata/README.md.
	sigstoreRoot = filepath.Join(fixtures, "sigstore", "trusted_root.json")
)

// The example lockfile records the choice resolve makes from the published
// index and the signed files, and verify replays it without a word: the
// claims hold, backed by the registry's signed re-run of the proofs, and the
// origin is shown. Nothing here is unsigned.
func TestTheExampleLockfileHoldsAgainstTheIndex(t *testing.T) {
	var out, errs bytes.Buffer
	code := run([]string{"resolve", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"), "-index", liveIndex,
		"-today", "2026-12-31",
		"-attestations", liveSigned, "-trusted-root", sigstoreRoot,
		"-capability", "serialization.json.parse", "-language", "rust"}, &out, &errs)
	if code != 0 {
		t.Fatalf("resolve: exit %d\n%s", code, errs.String())
	}
	out.Reset()
	errs.Reset()
	code = run([]string{"verify", "-policy", filepath.Join(liveExamples, "bricsen.policy.yaml"), "-index", liveIndex,
		"-lock", filepath.Join(liveExamples, "bricsen.lock"),
		"-today", "2026-12-31",
		"-attestations", liveSigned, "-trusted-root", sigstoreRoot}, &out, &errs)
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
		signed: liveSigned, root: sigstoreRoot,
	}, "2026-12-31", &notes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(notes.String(), "ignored") {
		t.Errorf("a signed bundle was refused:\n%s", notes.String())
	}
	if len(w.in.Index) == 0 || len(w.in.Provenance) != len(w.in.Index) {
		t.Fatalf("%d block(s) and %d provenance statement(s)", len(w.in.Index), len(w.in.Provenance))
	}
	for i := range w.in.Index {
		m := &w.in.Index[i]
		ref := m.Block.Name + "@" + m.Block.Version
		for _, a := range m.Artifacts {
			if o := gate.OriginOf(&w.in, m, a); !o.Shown || o.Described != gate.ByPublisher || !strings.HasPrefix(o.Builder, m.Source.Repo+"/.github/workflows/") {
				t.Errorf("%s, %s artifact: %+v", ref, a.Type, o)
			}
		}
	}
	// Provenance says where the files came from. It backs no claim: with no
	// attestation from anyone the policy trusts, every claim is the
	// publisher's word alone.
	bare := w.in
	bare.Attestations = nil
	for i := range bare.Index {
		m := &bare.Index[i]
		for _, c := range m.Claims {
			if l := gate.EffectiveLevel(&bare, m, m.Artifacts[0], c.ID, c.Evidence); l.Any != "asserted" || l.FirstHand != "asserted" {
				t.Errorf("%s@%s claim %s counts as %+v with no attestation", m.Block.Name, m.Block.Version, c.ID, l)
			}
		}
	}
	// A statement for one block says nothing about another.
	one := w.in
	one.Provenance = []doc.Provenance{w.in.Provenance[0]}
	shown := 0
	for i := range w.in.Index {
		if gate.OriginOf(&one, &w.in.Index[i], w.in.Index[i].Artifacts[0]).Shown {
			shown++
		}
	}
	if shown != 1 {
		t.Errorf("one statement showed the origin of %d blocks", shown)
	}
}

// The registry re-ran each published block's proofs from its released archive
// and signed what it reproduced. Under the example policy, which trusts that
// workflow, every claim a publisher marks proven counts as proven first-hand,
// and no other claim is raised.
func TestTheRegistryBacksEveryProvenClaim(t *testing.T) {
	var notes strings.Builder
	w, err := loadWorld(sources{
		policy: filepath.Join(liveExamples, "bricsen.policy.yaml"), index: liveIndex,
		signed: liveSigned, root: sigstoreRoot,
	}, "2026-12-31", &notes)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.in.Attestations) != len(w.in.Index) {
		t.Fatalf("%d block(s) and %d signed attestation(s)", len(w.in.Index), len(w.in.Attestations))
	}
	for i := range w.in.Index {
		m := &w.in.Index[i]
		proven := 0
		for _, c := range m.Claims {
			l := gate.EffectiveLevel(&w.in, m, m.Artifacts[0], c.ID, c.Evidence)
			want := "asserted"
			if c.Evidence == "proven" {
				want = "proven"
				proven++
			}
			if l.Any != want || l.FirstHand != want {
				t.Errorf("%s@%s claim %s (%s) counts as %+v, want %s", m.Block.Name, m.Block.Version, c.ID, c.Evidence, l, want)
			}
		}
		if proven == 0 {
			t.Errorf("%s@%s has no proven claim", m.Block.Name, m.Block.Version)
		}
	}
}
