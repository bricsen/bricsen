// Package attest writes a Bricsen claim attestation: the in-toto statement
// that says what an attestor found about a block's claims, and its signature.
package attest

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/signed"
)

// StatementType is the in-toto statement type.
const StatementType = "https://in-toto.io/Statement/v1"

// Claim is the attestor's word on one claim of the block.
type Claim struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Level   string `json:"level,omitempty"`
}

// Evidence points to where the work can be seen.
type Evidence struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Request is everything an attestation says. The signer is not part of it:
// the signature proves who that is.
type Request struct {
	Block    *doc.IndexedManifest
	Artifact doc.Artifact
	Role     string
	Basis    string
	Claims   []Claim
	Evidence []Evidence
	Issued   string
	Expires  string
	// Withdrawal is the signer's word on the block version as a whole, or nil.
	Withdrawal *Block
}

// Block is the signer's word on a block version as a whole: "withdrawn",
// with a reason, or "restored".
type Block struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	See     string `json:"see,omitempty"`
}

// PickArtifact chooses which of the block's artifacts an attestation is about.
// With an empty pin the block must have exactly one artifact.
func PickArtifact(block *doc.IndexedManifest, pin string) (doc.Artifact, error) {
	var pinned []doc.Artifact
	for _, a := range block.Artifacts {
		if a.Pin() != "" {
			pinned = append(pinned, a)
		}
	}
	if pin == "" {
		if len(pinned) == 1 {
			return pinned[0], nil
		}
		return doc.Artifact{}, fmt.Errorf("the block has %d pinned artifacts; name one of them: %s", len(pinned), pins(pinned))
	}
	for _, a := range pinned {
		if a.Pin() == pin {
			return a, nil
		}
	}
	return doc.Artifact{}, fmt.Errorf("the block has no artifact pinned as %q; it has: %s", pin, pins(pinned))
}

func pins(artifacts []doc.Artifact) string {
	if len(artifacts) == 0 {
		return "none"
	}
	var out []string
	for _, a := range artifacts {
		out = append(out, a.Pin())
	}
	return strings.Join(out, ", ")
}

// Statement builds the in-toto statement, as JSON, after checking that it
// speaks about this block: every claim is one the manifest makes, and the
// artifact is one the manifest lists. It does not judge whether the verdicts
// are right, or what they will count for. The gate decides that.
func Statement(r Request) ([]byte, error) {
	if r.Block == nil {
		return nil, fmt.Errorf("no block")
	}
	if len(r.Claims) == 0 && r.Withdrawal == nil {
		return nil, fmt.Errorf("an attestation must speak about at least one claim, or about the block as a whole")
	}
	if r.Claims == nil {
		r.Claims = []Claim{}
	}
	known := map[string]bool{}
	for _, c := range r.Block.Claims {
		known[c.ID] = true
	}
	seen := map[string]bool{}
	for _, c := range r.Claims {
		if !known[c.ID] {
			return nil, fmt.Errorf("%s@%s makes no claim %q", r.Block.Block.Name, r.Block.Block.Version, c.ID)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("claim %q is named twice", c.ID)
		}
		seen[c.ID] = true
	}
	subject := map[string]any{}
	// The subject is the artifact's pin: an image that names its source
	// commit is still attested to by its digest.
	pin := r.Artifact.Pin()
	switch {
	case strings.HasPrefix(pin, "gitCommit:"):
		subject["name"] = r.Artifact.Repo
		subject["digest"] = map[string]any{"gitCommit": r.Artifact.Commit}
	case strings.HasPrefix(pin, "sha256:"):
		name := r.Artifact.Name
		if name == "" {
			name = r.Artifact.Ref
		}
		if name == "" {
			name = r.Artifact.URL
		}
		if name == "" {
			// A manifest need not name an artifact it pins by digest, and a
			// subject needs a name, so the digest stands in for one.
			name = r.Artifact.Digest
		}
		subject["name"] = name
		subject["digest"] = map[string]any{"sha256": strings.TrimPrefix(r.Artifact.Digest, "sha256:")}
	default:
		return nil, fmt.Errorf("the artifact has neither a git commit nor a sha256 digest, so there is nothing to attest to")
	}
	if subject["name"] == "" {
		return nil, fmt.Errorf("the artifact has no name")
	}

	predicate := map[string]any{
		"manifest_digest": r.Block.Digest,
		"role":            r.Role,
		"basis":           r.Basis,
		"claims":          r.Claims,
		"issued":          r.Issued,
	}
	if r.Withdrawal != nil {
		// The word names the block version, so that it reaches a project
		// that pinned the same version under an earlier wording.
		predicate["block"] = struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Block
		}{r.Block.Block.Name, r.Block.Block.Version, *r.Withdrawal}
	}
	if len(r.Evidence) > 0 {
		predicate["evidence"] = r.Evidence
	}
	if r.Expires != "" {
		predicate["expires"] = r.Expires
	}
	// Check the predicate as a reader will see it, after a trip through JSON.
	raw, err := json.Marshal(predicate)
	if err != nil {
		return nil, err
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return nil, err
	}
	if err := doc.Validate(doc.AttestationSchema, plain); err != nil {
		return nil, err
	}
	// Both are dates by now, so comparing the text compares the days.
	if r.Expires != "" && r.Expires <= r.Issued {
		return nil, fmt.Errorf("it would expire on %s, which is not after its issue date %s", r.Expires, r.Issued)
	}
	return json.MarshalIndent(map[string]any{
		"_type":         StatementType,
		"subject":       []any{subject},
		"predicateType": signed.PredicateType,
		"predicate":     plain,
	}, "", "  ")
}
