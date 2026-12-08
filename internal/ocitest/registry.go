/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package ocitest serves OCI artifacts from memory over the read-only part of the OCI
// distribution API, for tests that pull releases and charts over plain HTTP.
package ocitest

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
)

// T is the part of testing.T the registry uses, so that Ginkgo tests can pass GinkgoT().
type T interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// Registry is an in-memory registry. Every repository name serves the same store.
type Registry struct {
	Store  *memory.Store
	server *httptest.Server
	// descs indexes manifests by tag and by digest, and blobs by digest.
	descs map[string]ocispec.Descriptor
}

// NewRegistry starts a registry that stops at the end of the test.
func NewRegistry(t T) *Registry {
	t.Helper()
	r := &Registry{Store: memory.New(), descs: map[string]ocispec.Descriptor{}}
	r.server = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.server.Close)
	return r
}

// Host is the host:port of the registry.
func (r *Registry) Host() string {
	return strings.TrimPrefix(r.server.URL, "http://")
}

// Push stores one layer of mediaType under an image manifest with artifactType and
// configMediaType, tags it, and returns the manifest descriptor. An empty
// configMediaType gives an OCI 1.1 artifact with the empty config.
func (r *Registry) Push(t T, tag, artifactType, configMediaType string, config []byte,
	mediaType string, layer []byte) ocispec.Descriptor {
	t.Helper()
	ctx := context.Background()
	layerDesc := r.pushBlob(t, mediaType, layer)
	opts := oras.PackManifestOptions{Layers: []ocispec.Descriptor{layerDesc}}
	version := oras.PackManifestVersion1_1
	if configMediaType != "" {
		cfg := r.pushBlob(t, configMediaType, config)
		opts.ConfigDescriptor = &cfg
		version = oras.PackManifestVersion1_0
		artifactType = ""
	}
	desc, err := oras.PackManifest(ctx, r.Store, version, artifactType, opts)
	if err != nil {
		t.Fatalf("pack manifest: %v", err)
	}
	r.descs[tag] = desc
	r.descs[desc.Digest.String()] = desc
	return desc
}

func (r *Registry) pushBlob(t T, mediaType string, data []byte) ocispec.Descriptor {
	t.Helper()
	desc := ocispec.Descriptor{MediaType: mediaType, Digest: digest.FromBytes(data), Size: int64(len(data))}
	exists, err := r.Store.Exists(context.Background(), desc)
	if err != nil {
		t.Fatalf("blob exists: %v", err)
	}
	if !exists {
		if err := r.Store.Push(context.Background(), desc, bytes.NewReader(data)); err != nil {
			t.Fatalf("push blob: %v", err)
		}
	}
	r.descs[desc.Digest.String()] = desc
	return desc
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.Error(w, "read-only registry", http.StatusMethodNotAllowed)
		return
	}
	if req.URL.Path == "/v2/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	path := strings.TrimPrefix(req.URL.Path, "/v2/")
	var ref string
	if i := strings.LastIndex(path, "/manifests/"); i > 0 {
		ref = path[i+len("/manifests/"):]
	} else if i := strings.LastIndex(path, "/blobs/"); i > 0 {
		ref = path[i+len("/blobs/"):]
	} else {
		http.NotFound(w, req)
		return
	}
	desc, ok := r.descs[ref]
	if !ok {
		http.NotFound(w, req)
		return
	}
	data, err := r.fetch(req.Context(), desc)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", desc.MediaType)
	w.Header().Set("Docker-Content-Digest", desc.Digest.String())
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if req.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (r *Registry) fetch(ctx context.Context, desc ocispec.Descriptor) ([]byte, error) {
	rc, err := r.Store.Fetch(ctx, desc)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	var buf bytes.Buffer
	_, err = buf.ReadFrom(rc)
	return buf.Bytes(), err
}
