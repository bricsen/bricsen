package main

import (
	"bytes"
	"os"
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

// The blocks whose manifests Bricsen wrote from public documents. Their
// projects have not signed those manifests, so the tests about publishers'
// own releases leave them out, and one test below says what holds for them.
var curated = map[string]bool{
	"aws-lc": true, "s2n-tls": true, "rustls": true,
	"spire":  true,
	"cilium": true, "nats-server": true, "coredns": true,
}

// published is the number of blocks in the index that their publishers wrote.
func published(index []doc.IndexedManifest) int {
	n := 0
	for i := range index {
		if !curated[index[i].Block.Name] {
			n++
		}
	}
	return n
}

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
	if code != 0 || strings.Contains(errs.String(), "not replayed") || !strings.Contains(out.String(), "0 failure(s), 0 new warning(s), 0 known warning(s)") {
		t.Errorf("verify: exit %d\n%s%s", code, out.String(), errs.String())
	}
}

// Each block its publisher wrote is signed by that publisher's build, as one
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
	// Cilium's own signature on its image is the one statement that is not a
	// publisher's release of a manifest.
	if n := published(w.in.Index); n == 0 || len(w.in.Provenance) != n+1 {
		t.Fatalf("%d published block(s) and %d provenance statement(s)", n, len(w.in.Provenance))
	}
	for i := range w.in.Index {
		m := &w.in.Index[i]
		if curated[m.Block.Name] {
			continue
		}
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
	for _, p := range w.in.Provenance {
		one := w.in
		one.Provenance = []doc.Provenance{p}
		shown := 0
		for i := range w.in.Index {
			if gate.OriginOf(&one, &w.in.Index[i], w.in.Index[i].Artifacts[0]).Shown {
				shown++
			}
		}
		if shown > 1 {
			t.Errorf("one statement showed the origin of %d blocks", shown)
		}
	}
}

// resigning names the descriptions that were corrected and whose new
// signature is not in signed/ yet. A statement names the exact manifest it
// is about, so the one signed for the earlier wording backs nothing here,
// and until the new one lands every claim of the block is an assertion.
// Signing happens on main, after the correction merges, so a correction and
// its signature cannot arrive in one pull request. Empty this when the
// bundle is added.
var resigning = map[string]bool{}

// The blocks Bricsen described itself. Bricsen signed, as curator, that it
// checked each description against the public documents it rests on. Under
// the example policy, which trusts that workflow for audited, fuzzed and
// tested, such a claim counts at the level the manifest states, and never as
// first-hand, since Bricsen did none of that work. A claim stated as proven
// stays an assertion: Bricsen ran no proof. No project signed its manifest,
// so only Cilium, whose build signed the image the manifest pins, has its
// origin shown, as described by a curator.
func TestABlockBricsenDescribedCountsOnlyAsItsSignatureSays(t *testing.T) {
	var notes strings.Builder
	w, err := loadWorld(sources{
		policy: filepath.Join(liveExamples, "bricsen.policy.yaml"), index: liveIndex,
		signed: liveSigned, root: sigstoreRoot,
	}, "2027-01-01", &notes)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for i := range w.in.Index {
		m := &w.in.Index[i]
		if !curated[m.Block.Name] {
			continue
		}
		seen++
		ref := m.Block.Name + "@" + m.Block.Version
		for _, a := range m.Artifacts {
			o := gate.OriginOf(&w.in, m, a)
			if m.Block.Name == "cilium" && a.Type == "oci-image" {
				if !o.Shown || o.Described != gate.ByCurator || o.Curator != "registry-describer" ||
					o.Builder != "https://github.com/cilium/cilium/.github/workflows/build-images-releases.yaml@refs/tags/v1.20.6" {
					t.Errorf("%s: origin %+v, want the project's build and Bricsen as curator", ref, o)
				}
				continue
			}
			if o.Shown {
				t.Errorf("%s, %s artifact: origin shown with no signature by the project: %+v", ref, a.Type, o)
			}
			// Whose the description is does not wait for the origin: it is
			// Bricsen's, by its signed statement, for every one of them.
			if o.Described != gate.ByCurator || o.Curator != "registry-describer" || o.DescribedStatement == "" {
				t.Errorf("%s, %s artifact: described by %q (%q), want Bricsen as curator", ref, a.Type, o.Described, o.Curator)
			}
		}
		for _, c := range m.Claims {
			want := c.Evidence
			if c.Evidence == "proven" || resigning[ref] {
				want = "asserted"
			}
			if l := gate.EffectiveLevel(&w.in, m, m.Artifacts[0], c.ID, c.Evidence); l.Any != want || l.FirstHand != "asserted" {
				t.Errorf("%s claim %s (%s) counts as %+v, want %s and nothing first-hand", ref, c.ID, c.Evidence, l, want)
			}
			if c.Evidence == "proven" && c.Whole() {
				t.Errorf("%s claim %s: a proof Bricsen has not re-run is stated for the whole block", ref, c.ID)
			}
			if c.Evidence == "audited" && gate.AuditGap(&m.Manifest, &c) == "" {
				t.Errorf("%s claim %s: no audit read for this block covered this version, and the manifest does not say so", ref, c.ID)
			}
		}
	}
	if seen != len(curated) {
		t.Errorf("%d of %d curated blocks are in the index", seen, len(curated))
	}
}

// docs/blocks.md lists every block with who described it. It is made from
// the signed files, and this fails when it is not what they give today. Make
// it again with the command at the foot of the page.
func TestTheBlocksPageIsUpToDate(t *testing.T) {
	var notes strings.Builder
	want, err := blocksPage(liveIndex, liveSigned, sigstoreRoot, &notes)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes.String())
	}
	got, err := os.ReadFile(filepath.Join(repoRoot, "docs", "blocks.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("docs/blocks.md is out of date. Run: go run ./cmd/bricsen index page -index index -attestations signed > docs/blocks.md")
	}
	// The page and the tests agree on which blocks Bricsen described.
	index, err := doc.LoadIndex(liveIndex)
	if err != nil {
		t.Fatal(err)
	}
	for i := range index {
		b := index[i].Block
		who := "Its publisher"
		if curated[b.Name] {
			who = "Bricsen"
		}
		row := "| [" + b.Name + "](../index/" + b.Name + "/" + b.Version + "/block.yaml) | " + b.Version + " | " + who + " | "
		if !strings.Contains(want, row) {
			t.Errorf("%s@%s is not listed as described by %q", b.Name, b.Version, who)
		}
	}
}

// With no signed files, the page names nobody: a manifest's own words about
// who wrote it are not read.
func TestTheBlocksPageReadsOnlyWhatIsSigned(t *testing.T) {
	var notes strings.Builder
	page, err := blocksPage(liveIndex, t.TempDir(), sigstoreRoot, &notes)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "| Bricsen |") || strings.Contains(page, "| Its publisher |") || strings.Count(page, "| Not known | nothing signed says |") == 0 {
		t.Errorf("a page with nothing signed names someone:\n%s", page)
	}
}

// rerunning names the published blocks whose proofs the registry has not yet
// re-run and signed for. A re-run is signed on main, from the index as it is
// there, so a new block and the signature on its re-run cannot arrive in one
// pull request. Until the bundle is in signed/, every claim of such a block
// is the publisher's word alone. Empty this when the bundle is added.
var rerunning = map[string]bool{}

// The registry re-ran each published block's proofs from its released archive
// and signed what it reproduced. Under the example policy, which trusts that
// workflow, every claim a publisher marks proven counts as proven first-hand,
// and no other claim is raised.
func TestTheRegistryBacksEveryProvenClaim(t *testing.T) {
	var notes strings.Builder
	w, err := loadWorld(sources{
		policy: filepath.Join(liveExamples, "bricsen.policy.yaml"), index: liveIndex,
		signed: liveSigned, root: sigstoreRoot,
	}, "2027-01-02", &notes)
	if err != nil {
		t.Fatal(err)
	}
	// One re-run per published block, and one description per curated one.
	if n := published(w.in.Index) + len(curated) - len(rerunning); len(w.in.Attestations) != n {
		t.Fatalf("%d block(s) and %d signed attestation(s)", n, len(w.in.Attestations))
	}
	for i := range w.in.Index {
		m := &w.in.Index[i]
		if curated[m.Block.Name] {
			continue
		}
		proven := 0
		waiting := rerunning[m.Block.Name+"@"+m.Block.Version]
		for _, c := range m.Claims {
			l := gate.EffectiveLevel(&w.in, m, m.Artifacts[0], c.ID, c.Evidence)
			want := "asserted"
			if c.Evidence == "proven" {
				proven++
				if !waiting {
					want = "proven"
				}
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
