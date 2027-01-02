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
	m.Claims = []doc.Claim{{ID: "main", Evidence: "audited"}, {ID: "other", Evidence: "tested"}}
	return m, doc.Artifact{Type: "archive", URL: pruvo + "/releases/download/x/x.tar.gz", Digest: archive}
}

func by(identity, issuer string, files ...string) doc.Provenance {
	p := doc.Provenance{Files: files, Source: "sha256:statement"}
	p.Builder.Identity, p.Builder.Issuer = identity, issuer
	return p
}

// originOf asks with signed statements alone and a policy that trusts nobody.
func originOf(m *doc.IndexedManifest, a doc.Artifact, ps []doc.Provenance) Origin {
	return OriginOf(&Input{Policy: &doc.Policy{}, Provenance: ps, Today: "2027-01-15"}, m, a)
}

// One statement by the publisher's release build covers the archive, the
// claims file and the manifest.
func TestOneStatementForARelease(t *testing.T) {
	m, a := released()
	o := originOf(m, a, []doc.Provenance{by(release, actions, archive, claims, manifest)})
	if !o.Shown || o.Builder != release || o.Statement != "sha256:statement" || o.Why != "" || o.Described != ByPublisher || o.Curator != "" {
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
		"nothing":                                 {nil, "no signed statement by a build of"},
		"another manifest":                        {[]doc.Provenance{by(release, actions, archive, "sha256:other")}, "signed neither by that build nor"},
		"a build of a fork":                       {[]doc.Provenance{by(fork, actions, archive, manifest)}, "not a build of"},
		"a repository with a longer name":         {[]doc.Provenance{by(longer, actions, archive, manifest)}, "not a build of"},
		"the repository itself, no workflow":      {[]doc.Provenance{by(pruvo, actions, archive, manifest)}, "not a build of"},
		"a person signing by hand":                {[]doc.Provenance{by("someone@example.com", "https://accounts.google.com", archive, manifest)}, "not a build of"},
		"an issuer that is not a build":           {[]doc.Provenance{by(release, "https://accounts.example.com", archive, manifest)}, "not a build of"},
		"the manifest without the archive":        {[]doc.Provenance{by(release, actions, claims, manifest)}, "not its artifact"},
		"two statements, one file each":           {[]doc.Provenance{by(release, actions, manifest), by(release, actions, archive)}, "signed neither by that build nor"},
		"a certificate naming another repository": {[]doc.Provenance{named("https://github.com/someone-else/pruvo", built)}, "not a build of"},
		"a certificate naming another commit":     {[]doc.Provenance{named(pruvo, strings.Repeat("0", 40))}, "not the commit it names"},
	} {
		o := originOf(m, a, tc.ps)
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
	if o := originOf(m, a, []doc.Provenance{p}); !o.Shown {
		t.Errorf("origin = %+v", o)
	}
}

// Another build service's certificate can also name a source repository,
// taken from how its own user set the build up. For a repository on GitHub
// only GitHub's build service is heard, here and for a withdrawal.
func TestAnotherBuildServiceDoesNotSpeakForARepositoryOnGitHub(t *testing.T) {
	m, a := released()
	p := by("https://ci.example/pipelines/release", "https://oidc.ci.example", archive, manifest)
	p.Repo, p.Commit = pruvo, built
	if o := originOf(m, a, []doc.Provenance{p}); o.Shown || o.Described != ByUnknown {
		t.Errorf("origin = %+v", o)
	}
	var w doc.Attestation
	w.Signer.Identity, w.Signer.Issuer, w.Signer.Repo = p.Builder.Identity, p.Builder.Issuer, pruvo
	if ByPublisherBuild(&w, m) {
		t.Error("another build service's statement counts as the publisher's")
	}
	w.Signer.Issuer = actions
	if !ByPublisherBuild(&w, m) {
		t.Error("GitHub's own certificate for the repository does not count")
	}
	// A host with no build service of its own is judged as before.
	m.Source.Repo, p.Repo = "https://git.example/pruvo", "https://git.example/pruvo"
	if o := originOf(m, a, []doc.Provenance{p}); !o.Shown {
		t.Errorf("origin = %+v", o)
	}
}

// A git commit is its own digest, and the manifest names it, so a statement
// that covers the manifest is enough.
func TestAGitArtifactNeedsNoCovering(t *testing.T) {
	m, _ := released()
	git := doc.Artifact{Type: "git", Repo: pruvo, Commit: built}
	if o := originOf(m, git, []doc.Provenance{by(release, actions, manifest)}); !o.Shown {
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
		if o := originOf(m, a, ps); !o.Shown || o.Statement != good.Source {
			t.Errorf("origin = %+v", o)
		}
	}
}

// described is an attestation in which an attestor the policy trusts says,
// as curator, that the manifest is its description of the artifact.
func described(m *doc.IndexedManifest, a doc.Artifact, signer string) doc.Attestation {
	var at doc.Attestation
	at.Signer.Identity = signer
	at.Subject = doc.Artifact{Digest: a.Digest}
	at.Source = "sha256:description-by-" + signer
	at.Predicate.ManifestDigest = m.Digest
	at.Predicate.Role, at.Predicate.Basis = "curator", "recorded"
	at.Predicate.Issued, at.Predicate.Expires = "2027-01-01", "2027-12-31"
	at.Predicate.Claims = said("main", "confirmed")
	return at
}

// said is one word on one claim, as an attestation's list of claims.
func said(claim, verdict string) []struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Level   string `json:"level"`
} {
	var at doc.Attestation
	at.Predicate.Claims = append(at.Predicate.Claims, struct {
		ID      string `json:"id"`
		Verdict string `json:"verdict"`
		Level   string `json:"level"`
	}{claim, verdict, "audited"})
	return at.Predicate.Claims
}

// A curator disowns a description by withdrawing or disputing what they
// confirmed in it, in a newer attestation and in any role. The origin is
// then not shown. Confirming again later, or still confirming another claim,
// keeps them behind it.
func TestACuratorWhoWithdrawsNoLongerStandsBehindTheDescription(t *testing.T) {
	m, a := released()
	files := []doc.Provenance{by(release, actions, archive)}
	first := described(m, a, "registry@example.test")
	later := func(issued, role, claim, verdict string) doc.Attestation {
		at := described(m, a, "registry@example.test")
		at.Source = "sha256:" + issued + role + claim + verdict
		at.Predicate.Issued, at.Predicate.Role = issued, role
		at.Predicate.Claims = said(claim, verdict)
		return at
	}
	for name, tc := range map[string]struct {
		atts  []doc.Attestation
		shown bool
	}{
		"withdrawn as curator":               {[]doc.Attestation{first, later("2027-01-05", "curator", "main", "withdrawn")}, false},
		"withdrawn, read in the other order": {[]doc.Attestation{later("2027-01-05", "curator", "main", "withdrawn"), first}, false},
		"disputed in another role":           {[]doc.Attestation{first, later("2027-01-05", "auditor", "main", "disputed")}, false},
		"a withdrawal not yet issued":        {[]doc.Attestation{first, later("2027-02-01", "curator", "main", "withdrawn")}, true},
		"withdrawn, then confirmed again":    {[]doc.Attestation{first, later("2027-01-05", "curator", "main", "withdrawn"), later("2027-01-08", "curator", "main", "confirmed")}, true},
		"one claim withdrawn, one confirmed": {[]doc.Attestation{first, later("2027-01-05", "curator", "main", "withdrawn"), later("2027-01-05", "curator", "other", "confirmed")}, true},
		"only ever a dispute":                {[]doc.Attestation{later("2027-01-05", "curator", "main", "disputed")}, false},
		"a word on no claim of the manifest": {[]doc.Attestation{later("2027-01-05", "curator", "gone", "confirmed")}, false},
	} {
		o := OriginOf(trusting(files, tc.atts...), m, a)
		if o.Shown != tc.shown || (tc.shown && o.Curator != "registry") || (!tc.shown && !strings.Contains(o.Why, "signed neither")) {
			t.Errorf("%s: origin = %+v", name, o)
		}
	}
}

// A description that arrives as news shows no origin: news never adds to a
// block's standing. A withdrawal that arrives as news still disowns a
// description the index holds.
func TestNewsGivesNoDescription(t *testing.T) {
	m, a := released()
	files := []doc.Provenance{by(release, actions, archive)}
	asAuditor := described(m, a, "registry@example.test")
	asAuditor.Predicate.Role, asAuditor.Source = "auditor", "sha256:audit"
	news := described(m, a, "registry@example.test")
	news.News = true
	if o := OriginOf(trusting(files, asAuditor, news), m, a); o.Shown {
		t.Errorf("a description found only in the news: origin = %+v", o)
	}
	gone := described(m, a, "registry@example.test")
	gone.News, gone.Source = true, "sha256:gone"
	gone.Predicate.Issued, gone.Predicate.Claims = "2027-01-05", said("main", "withdrawn")
	if o := OriginOf(trusting(files, described(m, a, "registry@example.test"), gone), m, a); o.Shown {
		t.Errorf("a description disowned in the news: origin = %+v", o)
	}
}

func trusting(ps []doc.Provenance, atts ...doc.Attestation) *Input {
	p := &doc.Policy{Attestors: []doc.Attestor{
		{ID: "registry", Identity: "registry@example.test", Levels: []string{"audited"}},
		{ID: "another", Identity: "another@example.test", Levels: []string{"tested"}},
	}}
	return &Input{Policy: p, Provenance: ps, Attestations: atts, Today: "2027-01-15"}
}

// A project that publishes no manifest of its own can still be listed: its
// build signs the files, and someone the project trusts signs the
// description. The origin is then shown, and it says whose description it is.
func TestFilesSignedByThePublisherAndDescribedBySomeoneElse(t *testing.T) {
	m, a := released()
	files := by(release, actions, archive)
	o := OriginOf(trusting([]doc.Provenance{files}, described(m, a, "registry@example.test")), m, a)
	if !o.Shown || o.Described != ByCurator || o.Curator != "registry" || o.Builder != release ||
		o.Statement != files.Source || o.CuratorStatement != "sha256:description-by-registry@example.test" {
		t.Errorf("origin = %+v", o)
	}
	// When the publisher's build signs the manifest too, the description is
	// the publisher's, whoever else also stands behind it.
	both := by(release, actions, archive, manifest)
	o = OriginOf(trusting([]doc.Provenance{both}, described(m, a, "registry@example.test")), m, a)
	if !o.Shown || o.Described != ByPublisher || o.Curator != "" {
		t.Errorf("origin = %+v", o)
	}
	// Of two curators, the one named does not depend on the reading order.
	one, two := described(m, a, "registry@example.test"), described(m, a, "another@example.test")
	for _, atts := range [][]doc.Attestation{{one, two}, {two, one}} {
		if o := OriginOf(trusting([]doc.Provenance{files}, atts...), m, a); o.Curator != "another" {
			t.Errorf("curator = %q, want the id that sorts first", o.Curator)
		}
	}
}

func TestWhatADescriptionBySomeoneElseDoesNotShow(t *testing.T) {
	m, a := released()
	files := by(release, actions, archive)
	good := described(m, a, "registry@example.test")
	change := func(f func(*doc.Attestation)) doc.Attestation {
		at := good
		f(&at)
		return at
	}
	fork := by("https://github.com/someone-else/pruvo/.github/workflows/release.yml@refs/heads/main", actions, archive)
	otherCommit := by(release, actions, archive)
	otherCommit.Repo, otherCommit.Commit = pruvo, strings.Repeat("0", 40)
	git := doc.Artifact{Type: "git", Repo: pruvo, Commit: built}
	gitDescribed := good
	gitDescribed.Subject = git
	for name, tc := range map[string]struct {
		artifact doc.Artifact
		ps       []doc.Provenance
		atts     []doc.Attestation
		want     string
	}{
		"a description and no signed files":       {a, nil, []doc.Attestation{good}, "no signed statement by a build of"},
		"signed files and no description":         {a, []doc.Provenance{files}, nil, "signed neither by that build nor"},
		"files signed by a build of a fork":       {a, []doc.Provenance{fork}, []doc.Attestation{good}, "not a build of"},
		"files signed from another commit":        {a, []doc.Provenance{otherCommit}, []doc.Attestation{good}, "not the commit the manifest names"},
		"other files signed":                      {a, []doc.Provenance{by(release, actions, claims)}, []doc.Attestation{good}, "no signed statement by a build of"},
		"a description by a stranger":             {a, []doc.Provenance{files}, []doc.Attestation{described(m, a, "stranger@example.test")}, "signed neither"},
		"a re-runner, who describes nothing":      {a, []doc.Provenance{files}, []doc.Attestation{change(func(x *doc.Attestation) { x.Predicate.Role = "re-runner" })}, "signed neither"},
		"a description of another manifest":       {a, []doc.Provenance{files}, []doc.Attestation{change(func(x *doc.Attestation) { x.Predicate.ManifestDigest = "sha256:other" })}, "signed neither"},
		"a description of other files":            {a, []doc.Provenance{files}, []doc.Attestation{change(func(x *doc.Attestation) { x.Subject.Digest = "sha256:other" })}, "signed neither"},
		"a description that has expired":          {a, []doc.Provenance{files}, []doc.Attestation{change(func(x *doc.Attestation) { x.Predicate.Expires = "2027-01-10" })}, "signed neither"},
		"a description not yet issued":            {a, []doc.Provenance{files}, []doc.Attestation{change(func(x *doc.Attestation) { x.Predicate.Issued = "2027-02-01" })}, "signed neither"},
		"a git commit, which nobody signed":       {git, []doc.Provenance{files}, []doc.Attestation{gitDescribed}, "its artifact is a git commit"},
		"a git commit with nothing signed at all": {git, nil, []doc.Attestation{gitDescribed}, "its artifact is a git commit"},
	} {
		o := OriginOf(trusting(tc.ps, tc.atts...), m, tc.artifact)
		if o.Shown || !strings.Contains(o.Why, tc.want) {
			t.Errorf("%s: origin = %+v, want why with %q", name, o, tc.want)
		}
	}
}

// Who a description is by is said whether or not the origin is shown, and
// only from what is signed.
func TestWhoDescribedABlockWhoseOriginIsNotShown(t *testing.T) {
	m, a := released()
	files := by(release, actions, archive)
	good := described(m, a, "registry@example.test")
	fork := "https://github.com/someone-else/pruvo/.github/workflows/release.yml@refs/heads/main"
	git := doc.Artifact{Type: "git", Repo: pruvo, Commit: built}
	gitDescribed := good
	gitDescribed.Subject = git
	expired := good
	expired.Predicate.Expires = "2027-01-10"
	otherManifest := good
	otherManifest.Predicate.ManifestDigest = "sha256:other"
	for name, tc := range map[string]struct {
		artifact    doc.Artifact
		ps          []doc.Provenance
		atts        []doc.Attestation
		by, curator string
	}{
		"a curator and no signed files":                {a, nil, []doc.Attestation{good}, ByCurator, "registry"},
		"a curator of the block's other artifact":      {git, nil, []doc.Attestation{good}, ByCurator, "registry"},
		"a curator of a git commit":                    {git, nil, []doc.Attestation{gitDescribed}, ByCurator, "registry"},
		"a curator, and files signed by a fork":        {a, []doc.Provenance{by(fork, actions, archive)}, []doc.Attestation{good}, ByCurator, "registry"},
		"the publisher's build signed the manifest":    {a, []doc.Provenance{by(release, actions, manifest)}, nil, ByPublisher, ""},
		"the publisher's word comes before a curator":  {a, []doc.Provenance{by(release, actions, manifest)}, []doc.Attestation{good}, ByPublisher, ""},
		"a fork's build signed the manifest":           {a, []doc.Provenance{by(fork, actions, manifest, archive)}, nil, ByUnknown, ""},
		"signed files and no description":              {a, []doc.Provenance{files}, nil, ByUnknown, ""},
		"a description by a stranger":                  {a, []doc.Provenance{files}, []doc.Attestation{described(m, a, "stranger@example.test")}, ByUnknown, ""},
		"a description that has expired":               {a, nil, []doc.Attestation{expired}, ByUnknown, ""},
		"a description of another manifest":            {a, nil, []doc.Attestation{otherManifest}, ByUnknown, ""},
		"nothing signed at all":                        {a, nil, nil, ByUnknown, ""},
		"nothing signed at all, for a git commit":      {git, nil, nil, ByUnknown, ""},
		"a description of other files, for a git pin":  {git, nil, []doc.Attestation{good}, ByUnknown, ""},
		"the publisher's build signed the files alone": {git, []doc.Provenance{files}, nil, ByUnknown, ""},
	} {
		in := trusting(tc.ps, tc.atts...)
		o := OriginOf(in, m, tc.artifact)
		if name == "a curator of the block's other artifact" {
			two := *m
			two.Artifacts = []doc.Artifact{a, git}
			o = OriginOf(in, &two, tc.artifact)
		}
		if o.Shown || o.Why == "" || o.Described != tc.by || o.Curator != tc.curator ||
			(o.DescribedStatement == "") != (tc.by == ByUnknown) || (tc.by == ByCurator && o.CuratorStatement != o.DescribedStatement) {
			t.Errorf("%s: origin = %+v, want described by %q, curator %q, and not shown", name, o, tc.by, tc.curator)
		}
		// Saying who described a block changes nothing about its origin.
		if s := shownOrigin(in, m, tc.artifact); s.Shown != o.Shown || s.Why != o.Why || s.Builder != o.Builder || s.Statement != o.Statement {
			t.Errorf("%s: the origin %+v became %+v", name, s, o)
		}
	}
}

// Where the origin is shown, who described the block is what it was.
func TestWhoDescribedABlockWhoseOriginIsShown(t *testing.T) {
	m, a := released()
	o := originOf(m, a, []doc.Provenance{by(release, actions, archive, manifest)})
	if !o.Shown || o.Described != ByPublisher || o.DescribedStatement != o.Statement {
		t.Errorf("origin = %+v", o)
	}
	o = OriginOf(trusting([]doc.Provenance{by(release, actions, archive)}, described(m, a, "registry@example.test")), m, a)
	if !o.Shown || o.Described != ByCurator || o.DescribedStatement != o.CuratorStatement || o.CuratorStatement == "" {
		t.Errorf("origin = %+v", o)
	}
}

// The publisher's build signs the manifest in one statement and the artifact
// in another, and a curator stands behind the manifest too. The curator is
// what shows the origin, and the description is still the publisher's.
func TestThePublisherDescribedABlockWhoseOriginACuratorShows(t *testing.T) {
	m, a := released()
	files, words := by(release, actions, archive), by(release, actions, manifest)
	words.Source = "sha256:words"
	in := trusting([]doc.Provenance{files, words}, described(m, a, "registry@example.test"))
	o := OriginOf(in, m, a)
	if !o.Shown || o.Described != ByPublisher || o.DescribedStatement != "sha256:words" || o.Statement != files.Source ||
		o.Builder != release || o.Curator != "" || o.CuratorStatement != "" {
		t.Errorf("origin = %+v", o)
	}
	// Without the curator nothing ties that manifest to that artifact, so
	// the origin is not shown. That is as it was.
	if o := OriginOf(trusting([]doc.Provenance{files, words}), m, a); o.Shown || o.Described != ByPublisher {
		t.Errorf("without the curator: origin = %+v", o)
	}
}
