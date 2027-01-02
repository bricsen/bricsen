package main

import (
	"sort"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/gate"
)

// description says who wrote a block's manifest, as signed files show. It
// asks no policy: a curator is named whether or not the project trusts
// them, and Trusted says whether it does. This is what a person browsing
// the index is after, and what a project needs in order to decide whom to
// trust. The origin, and everything verify does, count only the curators a
// policy trusts.
type description struct {
	By       string    `json:"by" jsonschema:"publisher: a build of the block's own repository signed the manifest, so its claims are the publisher's. curator: someone else wrote it and signed that it is theirs. The publisher has not agreed to its claims. unknown: nothing signed says who wrote it."`
	Curators []curator `json:"curators,omitempty" jsonschema:"everyone who signed, in the role of curator, that this manifest is their description of the block and who still stands behind it today"`
}

// curator is one signer who stands behind a manifest as its description.
type curator struct {
	Identity    string `json:"identity" jsonschema:"who signed: for a build service, the workflow that ran"`
	Issuer      string `json:"issuer,omitempty"`
	Trusted     string `json:"trusted_as,omitempty" jsonschema:"this project's policy's id for the signer. Left out when the policy does not trust them, and then origin does not count them."`
	Attestation string `json:"attestation" jsonschema:"digest of the signed statement"`
	Expires     string `json:"expires,omitempty" jsonschema:"the last day the statement holds"`
}

// describedIn works out a block's description from what is signed.
//
// Each signer of a curator statement about this manifest is asked about on
// their own, as if the project trusted them alone, with the rules the gate
// has for a curator: the statement is about this manifest and one of its
// artifacts, holds today, and the signer's newest word still confirms a
// claim. So the answer never says more than the gate would for a project
// that did trust them.
func describedIn(in *gate.Input, m *doc.IndexedManifest) description {
	var artifact doc.Artifact
	for _, a := range m.Artifacts {
		if a.Pin() != "" {
			artifact = a
			break
		}
	}
	out := description{By: gate.ByUnknown}
	type signer struct{ identity, issuer string }
	seen := map[signer]bool{}
	for i := range in.Attestations {
		a := &in.Attestations[i]
		who := signer{a.Signer.Identity, a.Signer.Issuer}
		if a.Predicate.Role != "curator" || a.Predicate.ManifestDigest != m.Digest || seen[who] {
			continue
		}
		seen[who] = true
		alone := *in
		alone.Policy = &doc.Policy{Attestors: []doc.Attestor{{ID: "curator", Identity: who.identity, Issuer: who.issuer,
			Levels: []string{"proven", "audited", "fuzzed", "tested"}}}}
		// Without the build statements, so that the publisher's own
		// signature on the manifest does not stand in front of a curator.
		alone.Provenance = nil
		o := gate.OriginOf(&alone, m, artifact)
		if o.Described != gate.ByCurator {
			continue
		}
		c := curator{Identity: who.identity, Issuer: who.issuer, Attestation: o.CuratorStatement}
		for j := range in.Attestations {
			if in.Attestations[j].Source == o.CuratorStatement {
				c.Expires = in.Attestations[j].Predicate.Expires
			}
		}
		for _, t := range in.Policy.Attestors {
			if t.Identity == who.identity && (t.Issuer == "" || t.Issuer == who.issuer) {
				c.Trusted = t.ID
				break
			}
		}
		out.Curators = append(out.Curators, c)
	}
	sort.Slice(out.Curators, func(i, j int) bool {
		a, b := out.Curators[i], out.Curators[j]
		if a.Identity != b.Identity {
			return a.Identity < b.Identity
		}
		return a.Issuer < b.Issuer
	})
	// The publisher's own signature on the manifest comes first, whoever
	// else also stands behind it. No policy enters into that.
	none := *in
	none.Policy = &doc.Policy{}
	switch {
	case gate.OriginOf(&none, m, artifact).Described == gate.ByPublisher:
		out.By = gate.ByPublisher
	case len(out.Curators) > 0:
		out.By = gate.ByCurator
	}
	return out
}
