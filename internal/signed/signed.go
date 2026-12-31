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

// ProvenanceTypes are the in-toto predicate types of a statement by which
// a build says which files it made or signed: SLSA build provenance, and
// the statement cosign signs for a container image. Only the statement's
// subjects and its certificate are read, and they are the same in all.
var ProvenanceTypes = []string{
	"https://slsa.dev/provenance/v1",
	"https://slsa.dev/provenance/v0.2",
	"https://sigstore.dev/cosign/sign/v1",
}

// check verifies the bundle's signature against the trusted root and returns
// what it proves: a certificate and an in-toto statement.
func check(entity verify.SignedEntity, trusted root.TrustedMaterial, opts Options) (*verify.VerificationResult, error) {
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
	// subject, which the caller reads, and any identity is accepted here
	// because the gate does the matching.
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
	if result.Signature.Certificate.SubjectAlternativeName == "" {
		return nil, fmt.Errorf("the certificate names no identity")
	}
	return result, nil
}

func isProvenance(predicateType string) bool {
	for _, t := range ProvenanceTypes {
		if predicateType == t {
			return true
		}
	}
	return false
}

// Provenance checks the bundle's signature against the trusted root and
// returns its statement as build provenance.
//
// One statement may cover several files, as a release's does: the archive
// and the manifest that describes it. Every subject must carry a sha256
// digest. The predicate is not read. What counts is who signed, which the
// certificate proves, and which files the signature covers.
//
// It does not decide whether the builder is the block's publisher. The gate
// compares it with the manifest.
func Provenance(entity verify.SignedEntity, trusted root.TrustedMaterial, opts Options) (*doc.Provenance, error) {
	result, err := check(entity, trusted, opts)
	if err != nil {
		return nil, err
	}
	return provenance(result)
}

func provenance(result *verify.VerificationResult) (*doc.Provenance, error) {
	st := result.Statement
	if !isProvenance(st.PredicateType) {
		return nil, fmt.Errorf("the predicate type is %q, not a build's statement about its files", st.PredicateType)
	}
	if len(st.Subject) == 0 {
		return nil, fmt.Errorf("the statement covers no files")
	}
	var p doc.Provenance
	cert := result.Signature.Certificate
	p.Builder.Identity, p.Builder.Issuer = cert.SubjectAlternativeName, cert.Issuer
	p.Repo, p.Commit = source(cert.Issuer, cert.SourceRepositoryURI, cert.SourceRepositoryDigest,
		cert.GithubWorkflowRepository, cert.GithubWorkflowSHA)
	for _, subject := range st.Subject {
		sum := subject.Digest["sha256"]
		if !lowerHex(sum, 64) {
			return nil, fmt.Errorf("the subject %q has no sha256 digest of 64 lower-case hex digits", subject.Name)
		}
		p.Files = append(p.Files, "sha256:"+sum)
	}
	return &p, nil
}

// githubActions is the issuer of certificates for GitHub Actions jobs.
const githubActions = "https://token.actions.githubusercontent.com"

// source is the repository and commit a certificate says the build ran from.
// An older GitHub Actions certificate says so only in fields of its own:
// the repository as OWNER/NAME and the commit. They are read when the newer
// fields are absent, so that the commit is still there to be compared.
func source(issuer, repo, commit, githubRepo, githubCommit string) (string, string) {
	if issuer == githubActions {
		if repo == "" && githubRepo != "" {
			repo = "https://github.com/" + githubRepo
		}
		if commit == "" {
			commit = githubCommit
		}
	}
	return repo, commit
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
	result, err := check(entity, trusted, opts)
	if err != nil {
		return nil, err
	}
	return attestation(result)
}

func attestation(result *verify.VerificationResult) (*doc.Attestation, error) {
	st := result.Statement
	if st.PredicateType != PredicateType {
		return nil, fmt.Errorf("the predicate type is %q, not %q", st.PredicateType, PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, fmt.Errorf("the statement has %d subjects; it must have exactly one", len(st.Subject))
	}

	var a doc.Attestation
	cert := result.Signature.Certificate
	a.Signer.Identity = cert.SubjectAlternativeName
	a.Signer.Issuer = cert.Issuer
	a.Signer.Repo, _ = source(cert.Issuer, cert.SourceRepositoryURI, cert.SourceRepositoryDigest,
		cert.GithubWorkflowRepository, cert.GithubWorkflowSHA)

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

// Loaded is what a folder of bundles held.
type Loaded struct {
	Attestations []doc.Attestation
	Provenance   []doc.Provenance
	Rejected     []Rejected
}

// LoadDir reads every *.sigstore.json bundle in dir. A bundle is an
// attestation of claims or build provenance, by its predicate type. One that
// fails any check is left out and reported, since one bad file must not hide
// the rest, and must never count.
//
// Each file is read once. The bytes that are checked are the bytes whose
// digest names the file, in a lockfile and in an index snapshot, so a file
// replaced while this runs cannot be counted under another file's name.
func LoadDir(dir string, trusted root.TrustedMaterial) (Loaded, error) {
	var out Loaded
	paths, broken, err := doc.FilesAndBroken(dir, ".sigstore.json")
	if err != nil {
		return out, err
	}
	for _, b := range broken {
		out.Rejected = append(out.Rejected, Rejected{Path: b.Path, Err: b.Err})
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			out.Rejected = append(out.Rejected, Rejected{Path: path, Err: err})
			continue
		}
		digest := doc.Digest(raw)
		b := new(bundle.Bundle)
		if err := b.UnmarshalJSON(raw); err != nil {
			out.Rejected = append(out.Rejected, Rejected{path, err, digest})
			continue
		}
		result, err := check(b, trusted, Options{RequireSCT: true})
		if err != nil {
			out.Rejected = append(out.Rejected, Rejected{path, err, digest})
			continue
		}
		if isProvenance(result.Statement.PredicateType) {
			p, err := provenance(result)
			if err != nil {
				out.Rejected = append(out.Rejected, Rejected{path, err, digest})
				continue
			}
			p.Source = digest
			out.Provenance = append(out.Provenance, *p)
			continue
		}
		a, err := attestation(result)
		if err != nil {
			out.Rejected = append(out.Rejected, Rejected{path, err, digest})
			continue
		}
		a.Source = digest
		out.Attestations = append(out.Attestations, *a)
	}
	return out, nil
}
