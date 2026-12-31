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
	// Both versions carry the subject, predicate type and predicate this
	// reads, and signing tools still write the older one.
	if st.Type != "https://in-toto.io/Statement/v1" && st.Type != "https://in-toto.io/Statement/v0.1" {
		return nil, fmt.Errorf("the statement type is %q, not an in-toto Statement v1 or v0.1", st.Type)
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

	// One subject may name the artifact by a commit, by a digest, or by
	// both. Both are kept, since which one counts depends on the artifact
	// the attestation is read against. Nothing before this point looks at
	// their form, so a value that could never match is refused here.
	subject := st.Subject[0]
	commit, sum := subject.Digest["gitCommit"], subject.Digest["sha256"]
	switch {
	case commit == "" && sum == "":
		return nil, fmt.Errorf("the subject has neither a sha256 digest nor a gitCommit")
	case commit != "" && !lowerHex(commit, 40):
		return nil, fmt.Errorf("the subject's gitCommit is not 40 lower-case hex digits")
	case sum != "" && !lowerHex(sum, 64):
		return nil, fmt.Errorf("the subject's sha256 digest is not 64 lower-case hex digits")
	}
	a.Subject = doc.Artifact{Name: subject.Name, Commit: commit}
	if commit != "" {
		a.Subject.Repo = subject.Name
	}
	if sum != "" {
		a.Subject.Digest = "sha256:" + sum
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

// lowerHex reports whether s is exactly n lower-case hex digits.
func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Rejected is a bundle that could not be used, and why. Digest is of the
// file's bytes, and is empty when there were none to read, as for a link to
// nothing.
type Rejected struct {
	Path   string
	Err    error
	Digest string
}

// LoadDir reads every *.sigstore.json bundle in dir. A bundle that fails any
// check is left out and reported, since one bad file must not hide the rest,
// and must never count.
//
// Each file is read once. The bytes that are checked are the bytes whose
// digest names the file, in a lockfile and in an index snapshot, so a file
// replaced while this runs cannot be counted under another file's name.
func LoadDir(dir string, trusted root.TrustedMaterial) ([]doc.Attestation, []Rejected, error) {
	paths, broken, err := doc.FilesAndBroken(dir, ".sigstore.json")
	if err != nil {
		return nil, nil, err
	}
	var good []doc.Attestation
	var bad []Rejected
	for _, b := range broken {
		bad = append(bad, Rejected{Path: b.Path, Err: b.Err})
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			bad = append(bad, Rejected{Path: path, Err: err})
			continue
		}
		digest := doc.Digest(raw)
		b := new(bundle.Bundle)
		if err := b.UnmarshalJSON(raw); err != nil {
			bad = append(bad, Rejected{path, err, digest})
			continue
		}
		a, err := Attestation(b, trusted, Options{RequireSCT: true})
		if err != nil {
			bad = append(bad, Rejected{path, err, digest})
			continue
		}
		a.Source = digest
		good = append(good, *a)
	}
	return good, bad, nil
}
