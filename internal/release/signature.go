/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry"
)

// The signature of a suite release is a Sigstore bundle that cosign v3 stores as an OCI referrer of
// the manifest of the release (ADR-0027).
const (
	// BundleArtifactType is the artifact type of the referrer that holds a Sigstore bundle.
	BundleArtifactType = "application/vnd.dev.sigstore.bundle.v0.3+json"
	// SignaturePredicate is the predicate type of the statement that cosign signs for an artifact.
	SignaturePredicate = "https://sigstore.dev/cosign/sign/v1"
	// predicateAnnotation is the annotation of a referrer that names the predicate of its bundle. It is a
	// filter only: anyone who can attach a referrer can set it, so the predicate is checked again inside
	// the signed statement.
	predicateAnnotation = "dev.sigstore.bundle.predicateType"
	// MaxBundleSize bounds what is read for a signature: a referrer manifest, and the bundle in its layer.
	MaxBundleSize = 64 << 10
	// maxCandidates bounds the bundles tried for one release, and maxReferrers the referrers that are listed
	// before the listing is cut short.
	maxCandidates = 8
	maxReferrers  = 256
)

// DefaultSignerIdentity and DefaultSignerIssuer are the identity that signs the suite releases: the
// workflow that publishes them, on main (ADR-0026), and the issuer of the GitHub Actions tokens.
const (
	DefaultSignerIdentity = "https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main"
	DefaultSignerIssuer   = "https://token.actions.githubusercontent.com"
)

// SignatureMode says what the operator does with a release whose signature it cannot verify.
type SignatureMode string

// The modes of --release-signature.
const (
	// SignatureEnforce refuses the release: it is not resolved.
	SignatureEnforce SignatureMode = "enforce"
	// SignatureWarn resolves it, and says that it is not verified.
	SignatureWarn SignatureMode = "warn"
	// SignatureOff checks nothing.
	SignatureOff SignatureMode = "off"
)

// ParseSignatureMode reads the value of --release-signature.
func ParseSignatureMode(s string) (SignatureMode, error) {
	switch m := SignatureMode(s); m {
	case SignatureEnforce, SignatureWarn, SignatureOff:
		return m, nil
	}
	return "", fmt.Errorf("--release-signature must be enforce, warn or off, got %q", s)
}

// errEnoughReferrers stops the listing of referrers once enough has been read.
var errEnoughReferrers = errors.New("enough referrers read")

// SignatureError says that a release has no signature that the operator accepts. Missing is true when
// the release has no bundle at all, which is the case of a release published before suite releases
// were signed from main.
type SignatureError struct {
	Release string
	Missing bool
	Detail  string
}

func (e *SignatureError) Error() string {
	if e.Missing {
		return fmt.Sprintf("suite release %s has no signature: %s", e.Release, e.Detail)
	}
	return fmt.Sprintf("suite release %s has no signature that the operator accepts: %s", e.Release, e.Detail)
}

// bundleSource is the registry as the verifier reads it: the referrers of a manifest, and content.
type bundleSource interface {
	registry.ReferrerLister
	content.Fetcher
}

// SignatureVerifier verifies the signature of a release against one identity (ADR-0027).
type SignatureVerifier struct {
	verifier *verify.Verifier
	identity verify.CertificateIdentity
	// load reads the bundle that a referrer holds; replaced in tests.
	load func(ctx context.Context, src bundleSource, referrer ocispec.Descriptor) (verify.SignedEntity, error)
}

// NewSignatureVerifier makes a verifier from the trusted material of a Sigstore instance, and the exact
// identity and issuer that sign the releases. A regular expression is not accepted: the strings are
// compared as they are.
func NewSignatureVerifier(trusted root.TrustedMaterial, identity, issuer string) (*SignatureVerifier, error) {
	// A signature counts with the timestamp of the certificate (SCT), an entry in the transparency log
	// and a time that the log vouches for.
	return newSignatureVerifier(trusted, identity, issuer, verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
}

// newSignatureVerifier is NewSignatureVerifier with the checks of the signature chosen by the caller,
// so that the tests, whose virtual Sigstore has no certificate timestamps, can use the others.
func newSignatureVerifier(trusted root.TrustedMaterial, identity, issuer string,
	options ...verify.VerifierOption) (*SignatureVerifier, error) {
	if identity == "" || issuer == "" {
		return nil, errors.New("the signer identity and issuer of the releases are required")
	}
	v, err := verify.NewVerifier(trusted, options...)
	if err != nil {
		return nil, fmt.Errorf("signature verifier: %w", err)
	}
	id, err := verify.NewShortCertificateIdentity(issuer, "", identity, "")
	if err != nil {
		return nil, fmt.Errorf("signer identity: %w", err)
	}
	return &SignatureVerifier{verifier: v, identity: id, load: loadBundle}, nil
}

// Identity is the signer that the verifier accepts.
func (v *SignatureVerifier) Identity() string {
	return v.identity.SubjectAlternativeName.SubjectAlternativeName
}

// Verify checks that the manifest subject was signed by the expected identity. It lists the
// bundles attached to the manifest (the referrers API, or the tag schema of a registry without it),
// keeps the ones that look like a signature, and accepts the manifest when one of them is valid for the
// digest of the manifest. An invalid extra bundle does not fail the check. A failure to read the
// registry is an error that is not a SignatureError: it may pass.
func (v *SignatureVerifier) Verify(ctx context.Context, src bundleSource, release string, subject ocispec.Descriptor) error {
	var candidates []ocispec.Descriptor
	scanned, skipped := 0, 0
	err := src.Referrers(ctx, subject, BundleArtifactType, func(page []ocispec.Descriptor) error {
		for _, d := range page {
			scanned++
			// The annotation is a filter, the size is bounded before anything is fetched, and so is the
			// number of bundles that are tried.
			switch {
			case d.ArtifactType != BundleArtifactType || d.Annotations[predicateAnnotation] != SignaturePredicate:
				// Not a signature: an attestation, or something else attached to the release.
			case d.Size > MaxBundleSize || len(candidates) >= maxCandidates:
				skipped++
			default:
				candidates = append(candidates, d)
			}
		}
		// A registry that lists referrers without end is not followed: enough has been read.
		if len(candidates) >= maxCandidates || scanned >= maxReferrers {
			return errEnoughReferrers
		}
		return nil
	})
	if err != nil && !errors.Is(err, errEnoughReferrers) {
		return fmt.Errorf("list the signatures of suite release %s: %w", release, err)
	}
	if len(candidates) == 0 {
		detail := "no signature bundle is attached to the release, which must be signed by " + v.Identity()
		if skipped > 0 {
			detail = fmt.Sprintf("%d signature bundles are attached and none was read: each is larger than %d bytes "+
				"or beyond the %d that are tried; the release must be signed by %s", skipped, MaxBundleSize, maxCandidates, v.Identity())
		}
		return &SignatureError{Release: release, Missing: skipped == 0, Detail: detail}
	}
	var problems []string
	for _, d := range candidates {
		entity, err := v.load(ctx, src, d)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", d.Digest, err))
			continue
		}
		if err := v.VerifyEntity(entity, subject.Digest.String()); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", d.Digest, err))
			continue
		}
		return nil
	}
	return &SignatureError{Release: release, Detail: strings.Join(problems, "; ")}
}

// VerifyEntity checks one signed entity for the digest of a manifest: the signature is bound to that
// digest, the certificate has the expected identity and issuer, and the statement that was signed
// (not an annotation of a referrer) is the signature predicate of cosign, so that an attestation of
// another kind, an SBOM for instance, is not taken for a signature.
func (v *SignatureVerifier) VerifyEntity(entity verify.SignedEntity, digest string) error {
	raw, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("%q is not a sha256 digest", digest)
	}
	res, err := v.verifier.Verify(entity, verify.NewPolicy(verify.WithArtifactDigest("sha256", raw),
		verify.WithCertificateIdentity(v.identity)))
	if err != nil {
		return err
	}
	if res.Statement == nil || res.Statement.PredicateType != SignaturePredicate {
		got := "none"
		if res.Statement != nil {
			got = res.Statement.PredicateType
		}
		return fmt.Errorf("the signed statement is of predicate %s, not a signature (%s)", got, SignaturePredicate)
	}
	return nil
}

// loadBundle reads the Sigstore bundle held by a referrer: the manifest, then its single layer, each
// bounded in size before it is fetched.
func loadBundle(ctx context.Context, src bundleSource, referrer ocispec.Descriptor) (verify.SignedEntity, error) {
	raw, err := content.FetchAll(ctx, src, referrer)
	if err != nil {
		return nil, fmt.Errorf("fetch the referrer: %w", err)
	}
	manifest, err := parseManifest(raw)
	if err != nil {
		return nil, err
	}
	if len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != BundleArtifactType {
		return nil, fmt.Errorf("expected one layer of %s", BundleArtifactType)
	}
	layer := manifest.Layers[0]
	if layer.Size > MaxBundleSize {
		return nil, fmt.Errorf("the bundle is larger than %d bytes", MaxBundleSize)
	}
	data, err := content.FetchAll(ctx, src, layer)
	if err != nil {
		return nil, fmt.Errorf("fetch the bundle: %w", err)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(data); err != nil {
		return nil, fmt.Errorf("read the bundle: %w", err)
	}
	return &b, nil
}

// parseManifest reads an OCI image manifest.
func parseManifest(raw []byte) (*ocispec.Manifest, error) {
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("invalid OCI manifest: %w", err)
	}
	return &m, nil
}
