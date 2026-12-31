package gate

import (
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
type Origin struct {
	Shown bool
	// Builder is the identity that signed the files, and Statement the
	// digest of the signed file that says so. Both are set when Shown is.
	Builder, Statement string
	// Described is ByPublisher or ByCurator when Shown is.
	Described string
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

// builtIn reports whether the provenance was signed by a build of repo. The
// certificate's own word for the source repository decides when it gives
// one. Otherwise the workflow must sit in the repository.
func builtIn(p *doc.Provenance, repo string) bool {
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
