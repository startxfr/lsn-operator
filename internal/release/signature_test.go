/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"oras.land/oras-go/v2/errdef"

	"github.com/startxfr/lsn-operator/internal/release/trustedroot"
)

// The signature of the operator image v0.10.0, as the registry served it: a real cosign v3 signature,
// made by the release workflow of that tag, and the SBOM attestation next to it (testdata).
const (
	opSubject  = "sha256:ac54ff298369a74d7be871b1b8ffef258b1463d2c9a972b8c5899abed72657b9"
	opIdentity = "https://github.com/startxfr/lsn-operator/.github/workflows/release.yml@refs/tags/v0.10.0"
	opSign     = "sha256:7fc026d89fe49af245daa3c2e33e484f86868ded06b7c7405231c039f040de4c"
	opSBOM     = "sha256:90281494a5c9f61a0a5262faae17815561596fe687d47663d2a1f628c60fd298"
	opLayer    = "sha256:91e57a906b8e1e2571e969f8cd11895c8c6bf1bb34fb1e10263e7241f23bed20"
)

// memSource is a registry in memory: a list of referrers and the blobs by digest. It records what is fetched.
type memSource struct {
	referrers []ocispec.Descriptor
	blobs     map[string][]byte
	fetched   []string
}

func (m *memSource) Referrers(_ context.Context, _ ocispec.Descriptor, _ string, fn func([]ocispec.Descriptor) error) error {
	return fn(m.referrers)
}

func (m *memSource) Fetch(_ context.Context, d ocispec.Descriptor) (io.ReadCloser, error) {
	m.fetched = append(m.fetched, d.Digest.String())
	b, ok := m.blobs[d.Digest.String()]
	if !ok {
		return nil, fmt.Errorf("%s: %w", d.Digest, errdef.ErrNotFound)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func readData(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/operator-v0.10.0/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// operatorSource serves the real referrers of the operator image: the signature and the SBOM. The
// SBOM bundle (760 KB) is not in the source: asking for it is a failure.
func operatorSource(t *testing.T) *memSource {
	t.Helper()
	var listing struct {
		Manifests []ocispec.Descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(readData(t, "referrers.json"), &listing); err != nil {
		t.Fatal(err)
	}
	return &memSource{referrers: listing.Manifests, blobs: map[string][]byte{
		opSign:  readData(t, "manifest-"+strings.TrimPrefix(opSign, "sha256:")+".json"),
		opSBOM:  readData(t, "manifest-"+strings.TrimPrefix(opSBOM, "sha256:")+".json"),
		opLayer: readData(t, "bundle-sign.json"),
	}}
}

func embeddedVerifier(t *testing.T, identity string) *SignatureVerifier {
	t.Helper()
	tr, err := root.NewTrustedRootFromJSON(trustedroot.JSON())
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewSignatureVerifier(tr, identity, DefaultSignerIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func subject(digest string) ocispec.Descriptor {
	return ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: godigest.Digest(digest)}
}

// TestRealSignature verifies a real signature offline, with the trusted root that is embedded.
func TestRealSignature(t *testing.T) {
	ctx := context.Background()
	src := operatorSource(t)
	if err := embeddedVerifier(t, opIdentity).Verify(ctx, src, "v0.10.0", subject(opSubject)); err != nil {
		t.Fatalf("the real signature of the operator image: %v", err)
	}
	for _, d := range src.fetched {
		if d == opSBOM {
			t.Errorf("the SBOM attestation was fetched (%v): it is not a signature", src.fetched)
		}
	}

	// The signature is bound to the digest: it is refused for another manifest.
	err := embeddedVerifier(t, opIdentity).Verify(ctx, operatorSource(t), "v0.10.0",
		subject("sha256:c0907622790bbbf726f866f9acc519469c3955ece089273ef26d500e15236e05"))
	var se *SignatureError
	if !errors.As(err, &se) || se.Missing || !strings.Contains(err.Error(), "does not match any digest") {
		t.Errorf("a valid bundle of another artifact attached to this one: %v", err)
	}
	// And to the identity: the workflow of main is not the workflow of the tag.
	err = embeddedVerifier(t, DefaultSignerIdentity).Verify(ctx, operatorSource(t), "v0.10.0", subject(opSubject))
	if !errors.As(err, &se) || !strings.Contains(err.Error(), "no matching CertificateIdentity") {
		t.Errorf("another identity: %v", err)
	}
}

// TestSignatureWithoutBundles checks the two ways a release is not signed.
func TestSignatureWithoutBundles(t *testing.T) {
	ctx := context.Background()
	v := embeddedVerifier(t, opIdentity)
	var se *SignatureError
	if err := v.Verify(ctx, &memSource{}, "r", subject(opSubject)); !errors.As(err, &se) || !se.Missing {
		t.Errorf("a release with no referrer: %v", err)
	}
	// Only the SBOM, even re-annotated as a signature: its bundle is larger than the bound and is not fetched.
	src := operatorSource(t)
	src.referrers = []ocispec.Descriptor{src.referrers[1]}
	src.referrers[0].Annotations = map[string]string{predicateAnnotation: SignaturePredicate}
	if err := v.Verify(ctx, src, "r", subject(opSubject)); !errors.As(err, &se) || se.Missing ||
		!strings.Contains(err.Error(), "larger than") {
		t.Errorf("an SBOM bundle annotated as a signature: %v", err)
	}
	for _, d := range src.fetched {
		if d != opSBOM {
			t.Errorf("fetched %s: only the manifest of the SBOM referrer may be read", d)
		}
	}
	// A referrer that does not say it is a signature is not tried.
	src = operatorSource(t)
	src.referrers[0].Annotations = nil
	src.referrers = src.referrers[:1]
	if err := v.Verify(ctx, src, "r", subject(opSubject)); !errors.As(err, &se) || !se.Missing {
		t.Errorf("a referrer with no predicate annotation: %v", err)
	}
	// A registry that fails is not a signature problem.
	if err := v.Verify(ctx, &failing{}, "r", subject(opSubject)); err == nil || errors.As(err, &se) {
		t.Errorf("a registry error: %v", err)
	}
}

type failing struct{ memSource }

func (failing) Referrers(context.Context, ocispec.Descriptor, string, func([]ocispec.Descriptor) error) error {
	return errors.New("registry unavailable")
}

// A verifier on a virtual Sigstore: its own CA and logs, so the entities are made here.
func virtualVerifier(t *testing.T, identity string) (*SignatureVerifier, *ca.VirtualSigstore) {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	// The virtual Sigstore has no certificate timestamps: the other checks of the signature stay.
	v, err := newSignatureVerifier(vs, identity, DefaultSignerIssuer, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		t.Fatal(err)
	}
	return v, vs
}

func statement(digest, predicate string) []byte {
	return []byte(fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"release","digest":{"sha256":%q}}],`+
		`"predicateType":%q,"predicate":{}}`, strings.TrimPrefix(digest, "sha256:"), predicate))
}

func TestVerifyEntity(t *testing.T) {
	const issuer = DefaultSignerIssuer
	digest := "sha256:" + strings.Repeat("a", 64)
	v, vs := virtualVerifier(t, DefaultSignerIdentity)
	sign := func(identity, digest, predicate string) verify.SignedEntity {
		t.Helper()
		e, err := vs.Attest(identity, issuer, statement(digest, predicate))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	if err := v.VerifyEntity(sign(DefaultSignerIdentity, digest, SignaturePredicate), digest); err != nil {
		t.Fatalf("a valid signature: %v", err)
	}
	for name, tc := range map[string]struct {
		entity verify.SignedEntity
		digest string
		want   string
	}{
		"the digest of another release": {sign(DefaultSignerIdentity, "sha256:"+strings.Repeat("b", 64), SignaturePredicate),
			digest, "does not match any digest"},
		"the workflow of devel": {sign(strings.Replace(DefaultSignerIdentity, "heads/main", "heads/devel", 1), digest, SignaturePredicate),
			digest, "no matching CertificateIdentity"},
		"a signer that only starts like the identity": {sign(DefaultSignerIdentity+"x", digest, SignaturePredicate),
			digest, "no matching CertificateIdentity"},
		// An SBOM attestation, valid and for the right digest, that someone annotated as a signature.
		"an attestation of another predicate": {sign(DefaultSignerIdentity, digest, "https://spdx.dev/Document"),
			digest, "not a signature"},
		"a digest that is not sha256": {sign(DefaultSignerIdentity, digest, SignaturePredicate), "sha512:abc", "not a sha256 digest"},
	} {
		if err := v.VerifyEntity(tc.entity, tc.digest); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, tc.want)
		}
	}
}

// TestSeveralBundles checks that one valid bundle among the referrers is enough, and an invalid extra one
// does not fail the check, whatever its place.
func TestSeveralBundles(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	v, vs := virtualVerifier(t, DefaultSignerIdentity)
	good, err := vs.Attest(DefaultSignerIdentity, DefaultSignerIssuer, statement(digest, SignaturePredicate))
	if err != nil {
		t.Fatal(err)
	}
	other, err := vs.Attest("https://github.com/evil/repo/.github/workflows/x.yml@refs/heads/main", DefaultSignerIssuer,
		statement(digest, SignaturePredicate))
	if err != nil {
		t.Fatal(err)
	}
	entities := map[string]verify.SignedEntity{"sha256:" + strings.Repeat("1", 64): other, "sha256:" + strings.Repeat("2", 64): good,
		"sha256:" + strings.Repeat("3", 64): other}
	v.load = func(_ context.Context, _ bundleSource, d ocispec.Descriptor) (verify.SignedEntity, error) {
		e, ok := entities[d.Digest.String()]
		if !ok {
			return nil, errors.New("not a bundle")
		}
		return e, nil
	}
	referrer := func(n string) ocispec.Descriptor {
		return ocispec.Descriptor{ArtifactType: BundleArtifactType, Size: 1000, Digest: godigest.Digest("sha256:" + strings.Repeat(n, 64)),
			Annotations: map[string]string{predicateAnnotation: SignaturePredicate}}
	}
	ctx := context.Background()
	for name, list := range map[string][]ocispec.Descriptor{
		"the valid one last":    {referrer("1"), referrer("3"), referrer("2")},
		"the valid one first":   {referrer("2"), referrer("1")},
		"the valid one between": {referrer("1"), referrer("2"), referrer("3")},
	} {
		if err := v.Verify(ctx, &memSource{referrers: list}, "r", subject(digest)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	var se *SignatureError
	if err := v.Verify(ctx, &memSource{referrers: []ocispec.Descriptor{referrer("1"), referrer("3")}}, "r", subject(digest)); !errors.As(err, &se) || se.Missing {
		t.Errorf("only invalid bundles: %v", err)
	}
}

func TestSignatureMode(t *testing.T) {
	for _, ok := range []string{"enforce", "warn", "off"} {
		if m, err := ParseSignatureMode(ok); err != nil || string(m) != ok {
			t.Errorf("ParseSignatureMode(%q) = %q, %v", ok, m, err)
		}
	}
	for _, bad := range []string{"", "Enforce", "on", "strict"} {
		if _, err := ParseSignatureMode(bad); err == nil {
			t.Errorf("ParseSignatureMode(%q) was accepted", bad)
		}
	}
	if _, err := NewSignatureVerifier(nil, "", DefaultSignerIssuer); err == nil {
		t.Error("a verifier without an identity")
	}
}

// TestTrustedRootIsFresh fails when the embedded trusted root is older than six months: Sigstore rotates
// its keys, and an operator with an old root cannot verify new signatures (ADR-0027).
func TestTrustedRootIsFresh(t *testing.T) {
	date, err := trustedroot.Date()
	if err != nil {
		t.Fatal(err)
	}
	if age := time.Since(date); age > trustedroot.MaxAge {
		t.Fatalf("the embedded trusted root is from %s: run `make refresh-trusted-root`, review the diff and commit it",
			date.Format("2006-01-02"))
	}
	if _, err := root.NewTrustedRootFromJSON(trustedroot.JSON()); err != nil {
		t.Fatalf("the embedded trusted root: %v", err)
	}
}

// TestFetcherModes checks what each mode of --release-signature does with a release that is signed, and
// with one that is not.
func TestFetcherModes(t *testing.T) {
	ctx := context.Background()
	resolved := func(digest string) *Resolved {
		return &Resolved{Release: &SuiteRelease{Version: "2027.1.0"}, Digest: digest}
	}
	signed, unsigned := resolved(opSubject), resolved("sha256:"+strings.Repeat("9", 64))
	v := embeddedVerifier(t, opIdentity)

	enforce := &Fetcher{Mode: SignatureEnforce, Verifier: v}
	if got, err := enforce.check(ctx, operatorSource(t), signed); err != nil || got.Unverified != "" {
		t.Errorf("enforce, signed: %v %+v", err, got)
	}
	var se *SignatureError
	if _, err := enforce.check(ctx, operatorSource(t), unsigned); !errors.As(err, &se) {
		t.Errorf("enforce, another digest: %v", err)
	}

	warn := &Fetcher{Mode: SignatureWarn, Verifier: v}
	if got, err := warn.check(ctx, operatorSource(t), unsigned); err != nil || got.Unverified == "" {
		t.Errorf("warn, not signed: err %v, unverified %q: the release must be used and say it is not verified", err, got.Unverified)
	}
	if got, err := warn.check(ctx, operatorSource(t), signed); err != nil || got.Unverified != "" {
		t.Errorf("warn, signed: %v %q", err, got.Unverified)
	}

	off := &Fetcher{Mode: SignatureOff}
	src := operatorSource(t)
	if got, err := off.check(ctx, src, resolved("sha256:"+strings.Repeat("9", 64))); err != nil || got.Unverified != "" || len(src.fetched) != 0 {
		t.Errorf("off: %v %q, fetched %v: nothing may be read", err, got.Unverified, src.fetched)
	}

	// A mode that checks and no verifier is a mistake of the program, never a release that passes.
	if _, err := (&Fetcher{Mode: SignatureEnforce}).check(ctx, operatorSource(t), signed); err == nil {
		t.Error("enforce without a verifier accepted a release")
	}
}

// TestReferrerLimits checks that a listing that does not end is cut short, and that bundles which the limits
// skipped are not reported as an absent signature.
func TestReferrerLimits(t *testing.T) {
	v := embeddedVerifier(t, opIdentity)
	bogus := func(n int, size int64) ocispec.Descriptor {
		return ocispec.Descriptor{ArtifactType: BundleArtifactType, Size: size,
			Digest:      godigest.Digest(fmt.Sprintf("sha256:%064x", n)),
			Annotations: map[string]string{predicateAnnotation: SignaturePredicate}}
	}
	// A registry that lists referrers for ever: the callback is not called again once enough has been read.
	pages := 0
	endless := &pagedSource{pages: func(fn func([]ocispec.Descriptor) error) error {
		for {
			pages++
			page := make([]ocispec.Descriptor, 100)
			for i := range page {
				page[i] = bogus(pages*1000+i, 1000)
			}
			if err := fn(page); err != nil {
				return err
			}
			if pages > 1000 {
				return errors.New("the listing was followed without end")
			}
		}
	}}
	var se *SignatureError
	if err := v.Verify(context.Background(), endless, "r", subject(opSubject)); !errors.As(err, &se) || pages > 3 {
		t.Errorf("an endless listing: %v after %d pages", err, pages)
	}
	// Only bundles that are too large: they are not read, and the message says it.
	big := &memSource{referrers: []ocispec.Descriptor{bogus(1, MaxBundleSize+1), bogus(2, 10<<20)}}
	err := v.Verify(context.Background(), big, "r", subject(opSubject))
	if !errors.As(err, &se) || se.Missing || !strings.Contains(err.Error(), "none was read") {
		t.Errorf("bundles beyond the size limit: %v", err)
	}
	if len(big.fetched) != 0 {
		t.Errorf("fetched %v: a bundle over the limit must not be read", big.fetched)
	}
}

// pagedSource lists referrers from a function, so that a listing can be made to go on.
type pagedSource struct {
	memSource
	pages func(fn func([]ocispec.Descriptor) error) error
}

func (p *pagedSource) Referrers(_ context.Context, _ ocispec.Descriptor, _ string, fn func([]ocispec.Descriptor) error) error {
	return p.pages(fn)
}
