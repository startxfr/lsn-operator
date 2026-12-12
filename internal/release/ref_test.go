/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"bytes"
	"context"
	"strings"
	"testing"

	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
)

func TestParseRef(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]Ref{
		"2027.1.0-alpha.12":      {Version: "2027.1.0-alpha.12"},
		"2027.1.0-alpha.12@" + d: {Version: "2027.1.0-alpha.12", Digest: d},
		"2027.1.0":               {Version: "2027.1.0"},
	} {
		got, err := ParseRef(in)
		if err != nil || got != want || got.String() != in {
			t.Errorf("ParseRef(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "1.0.0", "latest", "2027.1.0@", "2027.1.0@sha256:abc", "2027.1.0@sha512:" + strings.Repeat("a", 64),
		"2027.1.0@sha256:" + strings.Repeat("A", 64), "2027.1.0@sha256:" + strings.Repeat("a", 64) + "@x", "@" + d} {
		if r, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) = %+v, want an error", bad, r)
		}
	}
	if VersionOf("2027.1.0@"+d) != "2027.1.0" || DigestOf("2027.1.0@"+d) != d || DigestOf("2027.1.0") != "" {
		t.Error("VersionOf and DigestOf")
	}
}

// pushRelease stores the test release as an artifact in a memory store and tags it with its version.
func pushRelease(t *testing.T, tag string, manifest []byte) (*memory.Store, string) {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	layer := ocispec.Descriptor{MediaType: LayerMediaType, Digest: godigest.FromBytes(manifest), Size: int64(len(manifest))}
	if err := store.Push(ctx, layer, bytes.NewReader(manifest)); err != nil {
		t.Fatal(err)
	}
	desc, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, ArtifactType,
		oras.PackManifestOptions{Layers: []ocispec.Descriptor{layer}})
	if err != nil {
		t.Fatal(err)
	}
	// A registry resolves a digest reference by itself; the memory store needs it as a tag too.
	for _, name := range []string{tag, desc.Digest.String()} {
		if err := store.Tag(ctx, desc, name); err != nil {
			t.Fatal(err)
		}
	}
	return store, desc.Digest.String()
}

func TestFetchFromByTagAndByDigest(t *testing.T) {
	ctx := context.Background()
	store, d := pushRelease(t, testVersion, readTestRelease(t))

	byTag, err := FetchFrom(ctx, store, testVersion)
	if err != nil || byTag.Digest != d || byTag.Release.Version != testVersion {
		t.Fatalf("by tag: %+v, %v", byTag, err)
	}
	byDigest, err := FetchFrom(ctx, store, testVersion+"@"+d)
	if err != nil || byDigest.Digest != d {
		t.Fatalf("by digest: %+v, %v", byDigest, err)
	}

	// A digest that the registry does not hold is not found, and nothing is read by tag instead.
	other := "sha256:" + strings.Repeat("b", 64)
	if _, err := FetchFrom(ctx, store, testVersion+"@"+other); err == nil {
		t.Error("a digest that is not in the registry was fetched")
	}
	// The digest of another release of the same registry, named with this version, is refused.
	other2, d2 := pushRelease(t, "2027.1.1", []byte(strings.Replace(string(readTestRelease(t)), "version: "+testVersion, "version: 2027.1.1", 1)))
	if _, err := FetchFrom(ctx, other2, testVersion+"@"+d2); err == nil || !strings.Contains(err.Error(), "declares version 2027.1.1") {
		t.Errorf("a release fetched by the digest of another version: %v", err)
	}
	// A malformed reference is refused before the registry is read.
	if _, err := FetchFrom(ctx, store, testVersion+"@sha256:abc"); err == nil {
		t.Error("a malformed digest was accepted")
	}
}
