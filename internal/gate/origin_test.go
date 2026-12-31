package gate

import (
	"strings"
	"testing"

	"github.com/bricsen/bricsen/internal/doc"
)

const (
	pruvo    = "https://github.com/thepolytheist/pruvo"
	actions  = "https://token.actions.githubusercontent.com"
	release  = pruvo + "/.github/workflows/release.yml@refs/heads/main"
	built    = "ad25a5ea693b2cf163e51e5ab5c67b9d77b40183"
	manifest = "sha256:manifest"
	archive  = "sha256:archive"
	claims   = "sha256:claims"
)

func released() (*doc.IndexedManifest, doc.Artifact) {
	m := &doc.IndexedManifest{Digest: manifest}
	m.Source.Repo, m.Source.Commit = pruvo, built
	return m, doc.Artifact{Type: "archive", URL: pruvo + "/releases/download/x/x.tar.gz", Digest: archive}
}

func by(identity, issuer string, files ...string) doc.Provenance {
	p := doc.Provenance{Files: files, Source: "sha256:statement"}
	p.Builder.Identity, p.Builder.Issuer = identity, issuer
	return p
}

// One statement by the publisher's release build covers the archive, the
// claims file and the manifest.
func TestOneStatementForARelease(t *testing.T) {
	m, a := released()
	o := OriginOf(m, a, []doc.Provenance{by(release, actions, archive, claims, manifest)})
	if !o.Shown || o.Builder != release || o.Statement != "sha256:statement" || o.Why != "" {
		t.Errorf("origin = %+v", o)
	}
}

func TestWhatDoesNotShowAnOrigin(t *testing.T) {
	m, a := released()
	fork := "https://github.com/someone-else/pruvo/.github/workflows/release.yml@refs/heads/main"
	longer := "https://github.com/thepolytheist/pruvo-fork/.github/workflows/release.yml@refs/heads/main"
	named := func(repo, commit string) doc.Provenance {
		p := by(release, actions, archive, manifest)
		p.Repo, p.Commit = repo, commit
		return p
	}
	for name, tc := range map[string]struct {
		ps   []doc.Provenance
		want string
	}{
		"nothing":                                 {nil, "no build provenance covers this manifest"},
		"another manifest":                        {[]doc.Provenance{by(release, actions, archive, "sha256:other")}, "no build provenance covers this manifest"},
		"a build of a fork":                       {[]doc.Provenance{by(fork, actions, archive, manifest)}, "not a build of"},
		"a repository with a longer name":         {[]doc.Provenance{by(longer, actions, archive, manifest)}, "not a build of"},
		"the repository itself, no workflow":      {[]doc.Provenance{by(pruvo, actions, archive, manifest)}, "not a build of"},
		"a person signing by hand":                {[]doc.Provenance{by("someone@example.com", "https://accounts.google.com", archive, manifest)}, "not a build of"},
		"an issuer that is not a build":           {[]doc.Provenance{by(release, "https://accounts.example.com", archive, manifest)}, "not a build of"},
		"the manifest without the archive":        {[]doc.Provenance{by(release, actions, claims, manifest)}, "not its artifact"},
		"two statements, one file each":           {[]doc.Provenance{by(release, actions, manifest), by(release, actions, archive)}, "not its artifact"},
		"a certificate naming another repository": {[]doc.Provenance{named("https://github.com/someone-else/pruvo", built)}, "not a build of"},
		"a certificate naming another commit":     {[]doc.Provenance{named(pruvo, strings.Repeat("0", 40))}, "not the commit it names"},
	} {
		o := OriginOf(m, a, tc.ps)
		if o.Shown || !strings.Contains(o.Why, tc.want) {
			t.Errorf("%s: origin = %+v, want why with %q", name, o, tc.want)
		}
	}
}

// The certificate's own word for the source repository decides, so a build
// that runs a workflow kept in another repository still counts.
func TestTheCertificateNamesTheSource(t *testing.T) {
	m, a := released()
	p := by("https://github.com/shared/workflows/.github/workflows/release.yml@refs/tags/v1", actions, archive, manifest)
	p.Repo, p.Commit = "https://github.com/ThePolytheist/Pruvo.git", built
	if o := OriginOf(m, a, []doc.Provenance{p}); !o.Shown {
		t.Errorf("origin = %+v", o)
	}
}

// A git commit is its own digest, and the manifest names it, so a statement
// that covers the manifest is enough.
func TestAGitArtifactNeedsNoCovering(t *testing.T) {
	m, _ := released()
	git := doc.Artifact{Type: "git", Repo: pruvo, Commit: built}
	if o := OriginOf(m, git, []doc.Provenance{by(release, actions, manifest)}); !o.Shown {
		t.Errorf("origin = %+v", o)
	}
}

// A statement that does not hold up must not hide one that does.
func TestAnyOneGoodStatementIsEnough(t *testing.T) {
	m, a := released()
	bad := by("https://github.com/someone-else/pruvo/.github/workflows/x.yml@refs/heads/main", actions, archive, manifest)
	bad.Source = "sha256:zzz"
	good := by(release, actions, archive, manifest)
	for _, ps := range [][]doc.Provenance{{bad, good}, {good, bad}} {
		if o := OriginOf(m, a, ps); !o.Shown || o.Statement != good.Source {
			t.Errorf("origin = %+v", o)
		}
	}
}
