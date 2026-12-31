package gate

import (
	"sort"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
)

// Origin says whether signed build provenance shows that a block's files
// came out of a build in the publisher's own repository.
//
// It is about where files came from and never about what they do: it backs
// no claim and changes no level.
type Origin struct {
	Shown bool
	// Builder is the identity that signed, and Statement the digest of the
	// provenance file. Both are set when Shown is.
	Builder, Statement string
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

// OriginOf looks for one provenance statement that ties the block to its
// publisher. The statement must:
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
func OriginOf(m *doc.IndexedManifest, artifact doc.Artifact, all []doc.Provenance) Origin {
	ps := append([]doc.Provenance(nil), all...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Source < ps[j].Source })
	why := "no build provenance covers this manifest"
	for i := range ps {
		p := &ps[i]
		if !contains(p.Files, m.Digest) {
			continue
		}
		switch {
		case !builtIn(p, m.Source.Repo):
			why = "build provenance covers this manifest, signed by " + p.Builder.Identity + ", which is not a build of " + m.Source.Repo
		case p.Commit != "" && m.Source.Commit != "" && p.Commit != m.Source.Commit:
			why = "build provenance covers this manifest from commit " + p.Commit + ", not the commit it names"
		case artifact.Type != "git" && !contains(p.Files, artifact.Digest):
			why = "build provenance covers this manifest and not its artifact " + artifact.Digest
		default:
			return Origin{Shown: true, Builder: p.Builder.Identity, Statement: p.Source}
		}
	}
	return Origin{Why: why}
}
