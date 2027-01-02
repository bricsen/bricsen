package gate

import (
	"net/url"
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
)

// Who stands behind a manifest as the description of a block's files.
const (
	// ByPublisher: the publisher's own build signed the manifest together
	// with the files, so the description is the publisher's.
	ByPublisher = "publisher"
	// ByCurator: the publisher's build signed the files only. Someone the
	// project trusts wrote the description and signed that it is theirs.
	ByCurator = "curator"
	// ByUnknown: nothing signed says whose the description is. No build of
	// the publisher's signed the manifest, and no attestor the project
	// trusts signed it as curator.
	ByUnknown = "unknown"
)

// Origin says whether something signed shows that a block's files came out
// of a build in the publisher's own repository, and who stands behind the
// manifest that describes them.
//
// The two are different things. A build's signature on files shows where
// the files came from. It says nothing about a description written by
// someone else. Described keeps them apart.
//
// Origin is about where files came from and never about what they do: it
// backs no claim and changes no level.
//
// Who the description is by is said whether or not the origin is shown. It
// is worked out on its own, after Shown, and changes neither Shown nor Why.
type Origin struct {
	Shown bool
	// Builder is the identity that signed the files, and Statement the
	// digest of the signed file that says so. Both are set when Shown is.
	Builder, Statement string
	// Described is ByPublisher, ByCurator or ByUnknown, and is always set.
	// When Shown is, it is one of the first two. It is ByPublisher whenever
	// a build of the publisher's signed the manifest, also where that is
	// another statement than the one that shows the origin.
	Described string
	// DescribedStatement is the digest of the signed file that says who the
	// description is by: the build's statement that covers the manifest, or
	// the curator's attestation. It is empty when Described is ByUnknown.
	DescribedStatement string
	// Curator is the policy's id of the attestor who stands behind the
	// manifest, and CuratorStatement the digest of the attestation that
	// says so. Both are set when Described is ByCurator.
	Curator, CuratorStatement string
	// Why says what is missing when Shown is false.
	Why string
}

// buildIssuers are the build services whose certificates name the workflow
// that ran, by its address in the repository it belongs to. For any other
// issuer the identity is not known to say which repository built the files,
// and only a certificate that names the source repository itself counts.
var buildIssuers = map[string]bool{
	"https://token.actions.githubusercontent.com": true,
}

// sameRepo compares two repository addresses as a host treats them: without
// regard to case, a trailing slash or ".git".
func sameRepo(a, b string) bool {
	trim := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git"))
	}
	return a != "" && b != "" && trim(a) == trim(b)
}

// hostIssuers names, for a code host, the one issuer whose certificates can
// say that a build ran from a repository kept there: the host's own build
// service. Other build services also put a source repository in their
// certificates, taken from what their own user set the build up with, and
// that user need not control the repository. So for a repository on one of
// these hosts, a certificate from any other issuer shows nothing.
var hostIssuers = map[string]string{
	"github.com": "https://token.actions.githubusercontent.com",
	"gitlab.com": "https://gitlab.com",
}

// hostOf is the host of a repository address, in lower case, or "" when the
// address has none.
func hostOf(repo string) string {
	u, err := url.Parse(repo)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// builtIn reports whether the provenance was signed by a build of repo. The
// certificate's own word for the source repository decides when it gives
// one, and for a repository on a host with a build service of its own only
// that service's certificate is heard. Otherwise the workflow must sit in
// the repository.
func builtIn(p *doc.Provenance, repo string) bool {
	if want, known := hostIssuers[hostOf(repo)]; known && p.Builder.Issuer != want {
		return false
	}
	if p.Repo != "" {
		return sameRepo(p.Repo, repo)
	}
	if !buildIssuers[p.Builder.Issuer] {
		return false
	}
	at := strings.TrimSuffix(strings.TrimSuffix(repo, "/"), ".git") + "/"
	id := p.Builder.Identity
	return len(id) > len(at) && strings.EqualFold(id[:len(at)], at)
}

// OriginOf looks for what ties a block to its publisher. There are two ways.
//
// The publisher describes its own block. One signed statement must:
//
//   - be signed by a build of the repository the manifest names as its source,
//   - come from the commit the manifest names, where the certificate names one,
//   - cover the manifest file itself, byte for byte, and
//   - cover the artifact, when the artifact is pinned by a digest.
//
// The manifest and the artifact must be covered by the same statement. Two
// statements, one for each, would not show that the manifest describes that
// artifact. An artifact that is a git commit needs no covering: the manifest
// names it, and a commit is its own digest.
//
// Someone else describes the block. Then two signed things are needed:
//
//   - a statement signed by a build of the source repository, from the
//     commit the manifest names where the certificate names one, that covers
//     the artifact by its digest, and
//   - an attestation in the role of curator, by an attestor the policy
//     trusts, about this artifact and this manifest, within its dates.
//
// The first shows where the files came from. The second names who answers
// for the description, since the publisher has not signed it. An artifact
// that is a git commit cannot be shown this way: nothing the publisher
// signed names the commit, only the description does.
func OriginOf(in *Input, m *doc.IndexedManifest, artifact doc.Artifact) Origin {
	o := shownOrigin(in, m, artifact)
	switch {
	case o.Described == ByPublisher:
		o.DescribedStatement = o.Statement
	case o.Described == ByCurator:
		o.DescribedStatement = o.CuratorStatement
		// The origin is shown through a curator, since no one statement of
		// the publisher's covers both the manifest and the artifact. If a
		// build of the publisher's signed the manifest all the same, in a
		// statement of its own, the description is the publisher's, and
		// the curator is not needed to answer for it.
		if by, statement, _, _ := describedBy(in, m, artifact); by == ByPublisher {
			o.Described, o.DescribedStatement, o.Curator, o.CuratorStatement = ByPublisher, statement, "", ""
		}
	default:
		// The origin is not shown. Whose the description is can still be
		// signed for, and is said apart from where the files came from.
		o.Described, o.DescribedStatement, o.Curator, o.CuratorStatement = describedBy(in, m, artifact)
	}
	return o
}

// describedBy says who stands behind a manifest whose block's origin is not
// shown. A build of the repository the manifest names as its source that
// signed the manifest's own bytes makes the description the publisher's,
// whatever else that statement lacks to show where the artifact came from.
// Otherwise a curator the policy trusts makes it the curator's: one found as
// for a shown origin, or one who signed about another artifact of the same
// manifest. Otherwise nothing signed says.
func describedBy(in *Input, m *doc.IndexedManifest, artifact doc.Artifact) (by, statement, curator, curatorStatement string) {
	ps := append([]doc.Provenance(nil), in.Provenance...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Source < ps[j].Source })
	for i := range ps {
		if contains(ps[i].Files, m.Digest) && builtIn(&ps[i], m.Source.Repo) {
			return ByPublisher, ps[i].Source, "", ""
		}
	}
	if id, s := curatorOf(in, m, artifact); id != "" {
		return ByCurator, s, id, s
	}
	// A curator signs about one artifact of the block and names the whole
	// manifest by its digest. Whose the manifest is does not depend on
	// which of its artifacts is asked about, so a statement about another
	// of them says it too. Of several, the curator whose id sorts first.
	for _, other := range m.Artifacts {
		if id, s := curatorOf(in, m, other); id != "" && (curator == "" || id < curator) {
			curator, curatorStatement = id, s
		}
	}
	if curator != "" {
		return ByCurator, curatorStatement, curator, curatorStatement
	}
	return ByUnknown, "", "", ""
}

// shownOrigin is OriginOf without the word on who described a block whose
// origin is not shown.
func shownOrigin(in *Input, m *doc.IndexedManifest, artifact doc.Artifact) Origin {
	ps := append([]doc.Provenance(nil), in.Provenance...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Source < ps[j].Source })
	why := ""
	for i := range ps {
		p := &ps[i]
		if !contains(p.Files, m.Digest) {
			continue
		}
		switch {
		case !builtIn(p, m.Source.Repo):
			why = "a signed statement covers this manifest, signed by " + p.Builder.Identity + ", which is not a build of " + m.Source.Repo
		case p.Commit != "" && m.Source.Commit != "" && p.Commit != m.Source.Commit:
			why = "a signed statement covers this manifest from commit " + p.Commit + ", not the commit it names"
		case artifact.Type != "git" && !contains(p.Files, artifact.Digest):
			why = "a signed statement covers this manifest and not its artifact " + artifact.Digest
		default:
			return Origin{Shown: true, Builder: p.Builder.Identity, Statement: p.Source, Described: ByPublisher}
		}
	}

	// No build of the publisher's signed the manifest. The files may still
	// be the publisher's, described by someone the project trusts.
	if artifact.Type == "git" || artifact.Digest == "" {
		if why == "" {
			why = "no signed statement by a build of " + m.Source.Repo + " covers this manifest, and its artifact is a git commit, which only a manifest that build signed ties to the publisher"
		}
		return Origin{Why: why}
	}
	var files *doc.Provenance
	for i := range ps {
		p := &ps[i]
		if !contains(p.Files, artifact.Digest) {
			continue
		}
		switch {
		case !builtIn(p, m.Source.Repo):
			if why == "" {
				why = "a signed statement covers the artifact, signed by " + p.Builder.Identity + ", which is not a build of " + m.Source.Repo
			}
		case p.Commit != "" && m.Source.Commit != "" && p.Commit != m.Source.Commit:
			if why == "" {
				why = "a build of " + m.Source.Repo + " signed the artifact from commit " + p.Commit + ", not the commit the manifest names"
			}
		default:
			files = p
		}
		if files != nil {
			break
		}
	}
	if files == nil {
		if why == "" {
			why = "no signed statement by a build of " + m.Source.Repo + " covers this manifest or its artifact " + artifact.Digest
		}
		return Origin{Why: why}
	}
	id, statement := curatorOf(in, m, artifact)
	if id == "" {
		return Origin{Why: files.Builder.Identity + " signed the artifact, and the manifest that describes it is signed neither by that build nor, as its curator, by an attestor this project trusts"}
	}
	return Origin{Shown: true, Builder: files.Builder.Identity, Statement: files.Source,
		Described: ByCurator, Curator: id, CuratorStatement: statement}
}

// curatorOf finds an attestor the policy trusts who says, as curator, that
// this manifest is their description of this artifact, on the day asked
// about. Of several, the one whose id sorts first is named, and of that
// attestor's statements the one whose digest sorts first, so the answer
// never depends on the order files are read in.
//
// A curator who no longer stands behind a description says so by
// withdrawing or disputing its claims in a newer attestation, in any role.
// Their newest word on a claim cancels the older one, as it does for a
// claim's level, and a curator whose newest word confirms none of the
// manifest's claims is not counted.
func curatorOf(in *Input, m *doc.IndexedManifest, artifact doc.Artifact) (id, statement string) {
	for i := range in.Attestations {
		a := &in.Attestations[i]
		p := &a.Predicate
		// News never adds to a block's standing, so a description is only
		// taken from the index.
		if a.News || p.Role != "curator" || !a.Subject.Is(artifact) || p.ManifestDigest != m.Digest {
			continue
		}
		if p.Issued > in.Today || (p.Expires != "" && p.Expires < in.Today) {
			continue
		}
		t := attestorFor(in.Policy, a)
		if t == nil || !standsBehind(in, m, artifact, t.ID) {
			continue
		}
		if id == "" || t.ID < id || (t.ID == id && a.Source < statement) {
			id, statement = t.ID, a.Source
		}
	}
	return id, statement
}

// standsBehind says whether an attestor's newest word on at least one of the
// manifest's claims is a confirmation.
func standsBehind(in *Input, m *doc.IndexedManifest, artifact doc.Artifact, attestor string) bool {
	for i := range m.Claims {
		latest, _ := latestWords(in, m, artifact, m.Claims[i].ID)
		if w, ok := latest[attestor]; ok && w.verdict == "confirmed" {
			return true
		}
	}
	return false
}

// DescribedNote says in one sentence who a block's description is by, for a
// block whose origin is not shown.
func DescribedNote(o Origin) string {
	switch o.Described {
	case ByPublisher:
		return "The description is the publisher's: a build of its repository signed it"
	case ByCurator:
		return "The description is attestor \"" + o.Curator + "\"'s, not the publisher's, so every claim in it is the attestor's account"
	}
	return "Nothing signed says who wrote the description"
}
