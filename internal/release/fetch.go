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
}

// Fetch pulls the release version from src anonymously and checks it.
func Fetch(ctx context.Context, src Source, version string) (*Resolved, error) {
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
	return FetchFrom(ctx, repo, version)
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

// FetchFrom reads the release version from target. Every byte read is checked against its
// digest, the artifact must hold exactly one layer of LayerMediaType, and the manifest
// inside must be valid and name the same version.
func FetchFrom(ctx context.Context, target oras.ReadOnlyTarget, version string) (*Resolved, error) {
	if !calver.MatchString(version) {
		return nil, fmt.Errorf("release version %q is not a calendar version", version)
	}
	desc, raw, err := oras.FetchBytes(ctx, target, version, oras.FetchBytesOptions{MaxBytes: maxManifestSize})
	if err != nil {
		return nil, fmt.Errorf("fetch release %s: %w", version, err)
	}
	if desc.MediaType != ocispec.MediaTypeImageManifest {
		return nil, fmt.Errorf("release %s: unexpected media type %q", version, desc.MediaType)
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("release %s: invalid OCI manifest: %w", version, err)
	}
	if len(manifest.Layers) != 1 || manifest.Layers[0].MediaType != LayerMediaType {
		return nil, fmt.Errorf("release %s: expected one layer of media type %s", version, LayerMediaType)
	}
	layer := manifest.Layers[0]
	if layer.Size > MaxSize {
		return nil, fmt.Errorf("release %s: layer is larger than %d bytes", version, MaxSize)
	}
	data, err := content.FetchAll(ctx, target, layer)
	if err != nil {
		return nil, fmt.Errorf("release %s: fetch layer: %w", version, err)
	}
	r, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", version, err)
	}
	if r.Version != version {
		return nil, fmt.Errorf("release %s: manifest declares version %s", version, r.Version)
	}
	return &Resolved{Release: r, Digest: desc.Digest.String()}, nil
}
