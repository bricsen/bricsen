package attest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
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
	opts, err := services(config, time.Now())
	if err != nil {
		return nil, nil, err
	}
	opts.Context = ctx
	opts.CertificateProviderOptions = &sign.CertificateProviderOptions{IDToken: token}
	return signWith(statement, opts, trusted)
}

// services picks the certificate authority, the transparency logs and the
// timestamp authorities to sign with. It refuses a configuration that would
// log a signature nothing could then verify, because the log entry would
// already be public and permanent.
func services(config *root.SigningConfig, now time.Time) (sign.BundleOptions, error) {
	var opts sign.BundleOptions
	fulcio, err := root.SelectService(config.FulcioCertificateAuthorityURLs(), sign.FulcioAPIVersions, now)
	if err != nil {
		return opts, fmt.Errorf("the signing configuration names no usable certificate authority: %w", err)
	}
	// The identity token goes to this address as a bearer token. Anyone who
	// reads it on the way can get a certificate in the signer's name while
	// the token lasts, so it is only ever sent over an encrypted connection.
	if u, err := url.Parse(fulcio.URL); err != nil || u.Scheme != "https" {
		return opts, fmt.Errorf("the certificate authority %q is not an https address, and the identity token would be sent to it unencrypted", fulcio.URL)
	}
	opts.CertificateProvider = sign.NewFulcio(certificateAuthority(fulcio.URL))
	logs, err := root.SelectServices(config.RekorLogURLs(), config.RekorLogURLsConfig(), sign.RekorAPIVersions, now)
	if err != nil {
		return opts, fmt.Errorf("the signing configuration names no usable transparency log: %w", err)
	}
	undated := false
	for _, s := range logs {
		// From version 2 on, a log does not date its entries.
		undated = undated || s.MajorAPIVersion >= 2
		opts.TransparencyLogs = append(opts.TransparencyLogs, sign.NewRekor(&sign.RekorOptions{
			BaseURL: s.URL, Timeout: 90 * time.Second, Retries: 1, Version: s.MajorAPIVersion,
		}))
	}
	stamps, err := root.SelectServices(config.TimestampAuthorityURLs(), config.TimestampAuthorityURLsConfig(),
		sign.TimestampAuthorityAPIVersions, now)
	if err != nil && undated {
		return opts, fmt.Errorf("the signing configuration names a transparency log that does not date its entries, and no usable timestamp authority to date them: %w", err)
	}
	for _, s := range stamps {
		opts.TimestampAuthorities = append(opts.TimestampAuthorities, sign.NewTimestampAuthority(
			&sign.TimestampAuthorityOptions{URL: s.URL, Timeout: 30 * time.Second, Retries: 1}))
	}
	return opts, nil
}

// certificateAuthority is how the certificate authority is reached: always
// through encryptedOnly, since every request to it carries the identity token.
func certificateAuthority(address string) *sign.FulcioOptions {
	return &sign.FulcioOptions{
		BaseURL: address, Timeout: 30 * time.Second, Retries: 1, Transport: encryptedOnly{transport},
	}
}

// transport is what carries a request once encryptedOnly has let it through.
// Tests replace it to reach a server of their own.
var transport = http.DefaultTransport

// encryptedOnly refuses to send a request anywhere but to an https address.
// It is what stops a certificate authority from redirecting the request, and
// the identity token with it, to an unencrypted one.
type encryptedOnly struct {
	next http.RoundTripper
}

func (e encryptedOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, fmt.Errorf("refused to send the identity token to %s, which is not an https address", r.URL.Redacted())
	}
	return e.next.RoundTrip(r)
}

// keeper passes a bundle on to a transparency log and remembers it once the
// log has taken it. The signing library returns nothing when a later step
// fails, and by then the entry is public and cannot be removed.
type keeper struct {
	log    sign.Transparency
	logged **protobundle.Bundle
}

func (k keeper) GetTransparencyLogEntry(ctx context.Context, pem []byte, b *protobundle.Bundle) error {
	err := k.log.GetTransparencyLogEntry(ctx, pem, b)
	if err == nil {
		*k.logged = b
	}
	return err
}

// signWith signs, logs and reads back. Whenever a log has taken the
// signature it returns the bundle, even beside an error.
func signWith(statement []byte, opts sign.BundleOptions, trusted root.TrustedMaterial) ([]byte, *doc.Attestation, error) {
	// The library would verify the bundle itself if it were given the trusted
	// root, after logging it, and return nothing when that fails. The same
	// check is made below, where the bundle can still be kept.
	opts.TrustedRoot = nil
	var logged *protobundle.Bundle
	logs := opts.TransparencyLogs
	opts.TransparencyLogs = nil
	for _, l := range logs {
		opts.TransparencyLogs = append(opts.TransparencyLogs, keeper{l, &logged})
	}

	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		return nil, nil, err
	}
	pb, err := sign.Bundle(&sign.DSSEData{Data: statement, PayloadType: "application/vnd.in-toto+json"}, keypair, opts)
	if err != nil {
		if logged == nil {
			return nil, nil, err
		}
		raw, merr := protojson.Marshal(logged)
		if merr != nil {
			return nil, nil, fmt.Errorf("the signature was logged, signing then failed (%w), and the bundle could not be kept: %v", err, merr)
		}
		return raw, nil, fmt.Errorf("the signature was logged, and signing then failed: %w", err)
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
