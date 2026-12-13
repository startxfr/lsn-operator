/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// maxManifestSize bounds the OCI manifest of a release artifact.
const maxManifestSize = 64 << 10

// Source is a repository of suite releases, tagged by version.
type Source struct {
	// Repository, such as oci://quay.io/startx_lsn/releases/suite.
	Repository string
	// PlainHTTP talks to the registry without TLS.
	PlainHTTP bool
}

// Resolved is a fetched release and the digest of its OCI manifest.
type Resolved struct {
	Release *SuiteRelease
	Digest  string
	// Unverified says why the signature of the release was not verified, in warn mode. Empty when it
	// was verified, or when nothing is checked.
	Unverified string
}

// FetchTimeout bounds the reading of one release, the signature included: a registry that hangs holds a
// reconcile for that long and no more. A variable so that a test can shorten it.
var FetchTimeout = 30 * time.Second

// newRepository opens the registry of a release source.
func newRepository(src Source) (*remote.Repository, error) {
	name, ok := strings.CutPrefix(src.Repository, "oci://")
	if !ok {
		return nil, fmt.Errorf("release repository %q is not an oci:// reference", src.Repository)
	}
	repo, err := remote.NewRepository(name)
	if err != nil {
		return nil, fmt.Errorf("release repository %q: %w", src.Repository, err)
	}
	repo.PlainHTTP = src.PlainHTTP
	repo.Client = &auth.Client{Client: retry.DefaultClient, Cache: auth.NewCache()}
	repo.ManifestMediaTypes = []string{ocispec.MediaTypeImageManifest}
	return repo, nil
}

// Fetch pulls the release named by reference, a version or a version with a digest, from src
// anonymously and checks it. It does not look at a signature: see Fetcher.
func Fetch(ctx context.Context, src Source, reference string) (*Resolved, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	repo, err := newRepository(src)
	if err != nil {
		return nil, err
	}
	return FetchFrom(ctx, repo, reference)
}

// Fetcher fetches releases and checks their signature (ADR-0027).
type Fetcher struct {
	// Mode says what a release that is not verified becomes.
	Mode SignatureMode
	// Verifier is nil only when Mode is SignatureOff.
	Verifier *SignatureVerifier
}

// Fetch is Fetch, then the verification of the signature of the manifest that was read. In enforce
// mode a release that cannot be verified is not returned; in warn mode it is, with Unverified set to why.
func (f *Fetcher) Fetch(ctx context.Context, src Source, reference string) (*Resolved, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	repo, err := newRepository(src)
	if err != nil {
		return nil, err
	}
	resolved, err := FetchFrom(ctx, repo, reference)
	if err != nil {
		return nil, err
	}
	return f.check(ctx, repo, resolved)
}

// check applies the mode of the fetcher to a release that was read from src.
func (f *Fetcher) check(ctx context.Context, src bundleSource, resolved *Resolved) (*Resolved, error) {
	switch {
	case f.Mode == SignatureOff:
		return resolved, nil
	case f.Verifier == nil:
		return nil, fmt.Errorf("the signature of suite releases is checked (%s) and there is no verifier", f.Mode)
	}
	subject := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: godigest.Digest(resolved.Digest)}
	if err := f.Verifier.Verify(ctx, src, resolved.Release.Version, subject); err != nil {
		if f.Mode == SignatureWarn {
			resolved.Unverified = err.Error()
			return resolved, nil
		}
		return nil, err
	}
	return resolved, nil
}

// ErrPlainHTTP is what a fetch refuses a plain-HTTP registry with.
var ErrPlainHTTP = errors.New("a release source with plainHTTP is not allowed: " +
	"start the operator with --allow-plain-http-registries to use a registry without TLS")

// RefusePlainHTTP wraps a fetch so that it refuses a source with plainHTTP: a registry without
// TLS lets anyone on the path change the release, and so the charts that the operator applies.
func RefusePlainHTTP(fetch func(context.Context, Source, string) (*Resolved, error),
) func(context.Context, Source, string) (*Resolved, error) {
	return func(ctx context.Context, src Source, version string) (*Resolved, error) {
		if src.PlainHTTP {
			return nil, ErrPlainHTTP
		}
		return fetch(ctx, src, version)
	}
}

// FetchFrom reads the release named by ref from target: ref is a calendar version, which is
// resolved as a tag, or a calendar version with the digest of its OCI manifest, which is fetched
// by digest and never by tag (ADR-0027). Every byte read is checked against its digest, the
// artifact must hold exactly one layer of LayerMediaType, and the manifest inside must be valid
// and name the same version. The digest in the result is the one of the manifest that was read,
// and it is the one asked for when the reference has one.
func FetchFrom(ctx context.Context, target oras.ReadOnlyTarget, reference string) (*Resolved, error) {
	ref, err := ParseRef(reference)
	if err != nil {
		return nil, err
	}
	version := ref.Version
	by := version
	if ref.Digest != "" {
		by = ref.Digest
	}
	desc, raw, err := oras.FetchBytes(ctx, target, by, oras.FetchBytesOptions{MaxBytes: maxManifestSize})
	if err != nil {
		return nil, fmt.Errorf("fetch release %s: %w", ref, err)
	}
	if ref.Digest != "" && desc.Digest.String() != ref.Digest {
		return nil, &MismatchError{fmt.Sprintf("release %s: the registry returned the manifest %s", ref, desc.Digest)}
	}
	if desc.MediaType != ocispec.MediaTypeImageManifest {
		return nil, fmt.Errorf("release %s: unexpected media type %q", ref, desc.MediaType)
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("release %s: invalid OCI manifest: %w", ref, err)
	}
	if len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != LayerMediaType {
		return nil, fmt.Errorf("release %s: expected one layer of media type %s", ref, LayerMediaType)
	}
	layer := manifest.Layers[0]
	if layer.Size > MaxSize {
		return nil, fmt.Errorf("release %s: layer is larger than %d bytes", ref, MaxSize)
	}
	data, err := content.FetchAll(ctx, target, layer)
	if err != nil {
		return nil, fmt.Errorf("release %s: fetch layer: %w", ref, err)
	}
	r, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", ref, err)
	}
	if r.Version != version {
		return nil, &MismatchError{fmt.Sprintf("release %s: manifest declares version %s", ref, r.Version)}
	}
	return &Resolved{Release: r, Digest: desc.Digest.String()}, nil
}
