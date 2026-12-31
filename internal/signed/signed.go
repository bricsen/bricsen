// Package signed turns a signed Sigstore bundle into an attestation the gate
// can use, after checking the signature.
package signed

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/bricsen/bricsen/internal/doc"
)

// PredicateType is the in-toto predicate type of a Bricsen claim attestation.
// Its predicate is described by spec/attestation.schema.json.
const PredicateType = "https://github.com/bricsen/bricsen/attestation/v0"

// Options says how strictly to check a bundle.
type Options struct {
	// RequireSCT requires proof that the signing certificate was logged, as
	// Sigstore's public instance provides. Only tests turn it off.
	RequireSCT bool
}

// Attestation checks the bundle's signature against the trusted root and
// returns its statement as an attestation.
//
// It does not decide whether the signer is one the project trusts. It reports
// the identity that the certificate proves, and the gate compares that with
// the policy.
//
// The statement must have Bricsen's predicate type and exactly one subject,
// whose digest is a sha256 digest or a git commit.
func Attestation(entity verify.SignedEntity, trusted root.TrustedMaterial, opts Options) (*doc.Attestation, error) {
	// The signature must be in a transparency log, and the log's time says when
	// it was made, so a certificate that has since expired still counts.
	config := []verify.VerifierOption{verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
	if opts.RequireSCT {
		config = append(config, verify.WithSignedCertificateTimestamps(1))
	}
	verifier, err := verify.NewVerifier(trusted, config...)
	if err != nil {
		return nil, err
	}
	// Neither "unsafe" skips the signature check. The statement names its own
	// subject, which is read below, and any identity is accepted here because
	// the gate does the matching against the policy.
	result, err := verifier.Verify(entity, verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithoutIdentitiesUnsafe()))
	if err != nil {
		return nil, fmt.Errorf("the signature does not verify: %w", err)
	}
	if result.Signature == nil || result.Signature.Certificate == nil {
		return nil, fmt.Errorf("the bundle is not signed with a certificate, so it proves no identity")
	}
	st := result.Statement
	if st == nil {
		return nil, fmt.Errorf("the bundle holds no in-toto statement")
	}
	if st.PredicateType != PredicateType {
		return nil, fmt.Errorf("the predicate type is %q, not %q", st.PredicateType, PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, fmt.Errorf("the statement has %d subjects; it must have exactly one", len(st.Subject))
	}

	var a doc.Attestation
	a.Signer.Identity = result.Signature.Certificate.SubjectAlternativeName
	a.Signer.Issuer = result.Signature.Certificate.Issuer
	if a.Signer.Identity == "" {
		return nil, fmt.Errorf("the certificate names no identity")
	}

	subject := st.Subject[0]
	switch {
	case subject.Digest["gitCommit"] != "":
		a.Subject = doc.Artifact{Type: "git", Repo: subject.Name, Commit: subject.Digest["gitCommit"]}
	case subject.Digest["sha256"] != "":
		a.Subject = doc.Artifact{Name: subject.Name, Digest: "sha256:" + subject.Digest["sha256"]}
	default:
		return nil, fmt.Errorf("the subject has neither a sha256 digest nor a gitCommit")
	}

	if st.Predicate == nil {
		return nil, fmt.Errorf("the statement has no predicate")
	}
	raw, err := json.Marshal(st.Predicate.AsMap())
	if err != nil {
		return nil, err
	}
	var predicate any
	if err := json.Unmarshal(raw, &predicate); err != nil {
		return nil, err
	}
	if err := doc.Validate(doc.AttestationSchema, predicate); err != nil {
		return nil, fmt.Errorf("the predicate is off schema: %w", err)
	}
	if err := json.Unmarshal(raw, &a.Predicate); err != nil {
		return nil, err
	}
	return &a, nil
}

// Rejected is a bundle that could not be used, and why.
type Rejected struct {
	Path string
	Err  error
}

// LoadDir reads every *.sigstore.json bundle in dir. A bundle that fails any
// check is left out and reported, since one bad file must not hide the rest,
// and must never count.
func LoadDir(dir string, trusted root.TrustedMaterial) ([]doc.Attestation, []Rejected, error) {
	paths, err := doc.Files(dir, ".sigstore.json")
	if err != nil {
		return nil, nil, err
	}
	var good []doc.Attestation
	var bad []Rejected
	for _, path := range paths {
		b, err := bundle.LoadJSONFromPath(path)
		if err != nil {
			bad = append(bad, Rejected{path, err})
			continue
		}
		a, err := Attestation(b, trusted, Options{RequireSCT: true})
		if err != nil {
			bad = append(bad, Rejected{path, err})
			continue
		}
		// Without its digest an attestation cannot be named in a lockfile
		// or counted in a snapshot, so a file that cannot be read again is
		// rejected, not passed on half-described.
		raw, err := os.ReadFile(path)
		if err != nil {
			bad = append(bad, Rejected{path, err})
			continue
		}
		a.Source = doc.Digest(raw)
		good = append(good, *a)
	}
	return good, bad, nil
}
