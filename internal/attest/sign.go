package attest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/bricsen/bricsen/internal/doc"
	"github.com/bricsen/bricsen/internal/signed"
)

// Audience is who an identity token must be made out to for Sigstore.
const Audience = "sigstore"

// Sign signs the statement without a long-lived key: a certificate authority
// turns the identity token into a short-lived certificate, and the signature
// goes into a transparency log. With Sigstore's public services that log
// entry, which names the signer, is public and cannot be removed.
//
// The bundle is then read back the way "bricsen verify" reads it, so a bundle
// that Sign returns is one the gate accepts. The attestation it returns
// carries the identity the certificate proves.
func Sign(ctx context.Context, statement []byte, token string, config *root.SigningConfig, trusted root.TrustedMaterial) ([]byte, *doc.Attestation, error) {
	if token == "" {
		return nil, nil, fmt.Errorf("no identity token")
	}
	now := time.Now()
	fulcio, err := root.SelectService(config.FulcioCertificateAuthorityURLs(), sign.FulcioAPIVersions, now)
	if err != nil {
		return nil, nil, fmt.Errorf("the signing configuration names no usable certificate authority: %w", err)
	}
	opts := sign.BundleOptions{
		Context:                    ctx,
		TrustedRoot:                trusted,
		CertificateProvider:        sign.NewFulcio(&sign.FulcioOptions{BaseURL: fulcio.URL, Timeout: 30 * time.Second, Retries: 1}),
		CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: token},
	}
	logs, err := root.SelectServices(config.RekorLogURLs(), config.RekorLogURLsConfig(), sign.RekorAPIVersions, now)
	if err != nil {
		return nil, nil, fmt.Errorf("the signing configuration names no usable transparency log: %w", err)
	}
	for _, s := range logs {
		opts.TransparencyLogs = append(opts.TransparencyLogs, sign.NewRekor(&sign.RekorOptions{
			BaseURL: s.URL, Timeout: 90 * time.Second, Retries: 1, Version: s.MajorAPIVersion,
		}))
	}
	// Newer logs do not date their entries, so a timestamp authority does,
	// where the configuration names one.
	if stamps, err := root.SelectServices(config.TimestampAuthorityURLs(), config.TimestampAuthorityURLsConfig(),
		sign.TimestampAuthorityAPIVersions, now); err == nil {
		for _, s := range stamps {
			opts.TimestampAuthorities = append(opts.TimestampAuthorities, sign.NewTimestampAuthority(
				&sign.TimestampAuthorityOptions{URL: s.URL, Timeout: 30 * time.Second, Retries: 1}))
		}
	}

	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		return nil, nil, err
	}
	pb, err := sign.Bundle(&sign.DSSEData{Data: statement, PayloadType: "application/vnd.in-toto+json"}, keypair, opts)
	if err != nil {
		return nil, nil, err
	}
	raw, err := protojson.Marshal(pb)
	if err != nil {
		return nil, nil, err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(raw); err != nil {
		return raw, nil, fmt.Errorf("the new bundle does not read back: %w", err)
	}
	a, err := signed.Attestation(&b, trusted, signed.Options{RequireSCT: true})
	if err != nil {
		return raw, nil, fmt.Errorf("the new bundle was signed and logged, but it does not pass verification: %w", err)
	}
	return raw, a, nil
}

// GitHubToken asks GitHub Actions for an identity token for this workflow run.
// It works only in a job that has the "id-token: write" permission, which sets
// the two values it takes: ACTIONS_ID_TOKEN_REQUEST_URL and
// ACTIONS_ID_TOKEN_REQUEST_TOKEN.
func GitHubToken(ctx context.Context, requestURL, requestToken string) (string, error) {
	u, err := url.Parse(requestURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("audience", Audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered %s to the identity token request", resp.Status)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Value == "" {
		return "", fmt.Errorf("GitHub's answer to the identity token request holds no token")
	}
	return out.Value, nil
}
