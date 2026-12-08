/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package chart pulls the charts that suite releases pin by digest, with the Helm 4 SDK,
// and caches them by digest (ADR-0006, ADR-0013).
package chart

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/registry"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// pullTimeout bounds one chart pull: the Helm registry client takes no context.
const pullTimeout = 2 * time.Minute

var digestPattern = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)

// Ref is a chart pinned by the digest of its OCI manifest.
type Ref struct {
	// Repository, such as oci://quay.io/startx_lsn/charts/docs. Its last path element
	// is the chart name.
	Repository string
	Version    string
	Digest     string
	PlainHTTP  bool
}

// Puller pulls charts anonymously and keeps them in CacheDir, one archive per manifest
// digest. It is safe for concurrent use.
type Puller struct {
	CacheDir string

	mu sync.Mutex
}

// Pull returns the chart of ref, from the cache when it is there. A pulled chart must
// come from a manifest with exactly ref.Digest, and carry the name and version of ref.
func (p *Puller) Pull(ref Ref) (*chartv2.Chart, error) {
	m := digestPattern.FindStringSubmatch(ref.Digest)
	if m == nil {
		return nil, fmt.Errorf("chart digest %q is not a sha256 digest", ref.Digest)
	}
	name, ok := strings.CutPrefix(ref.Repository, "oci://")
	if !ok {
		return nil, fmt.Errorf("chart repository %q is not an oci:// reference", ref.Repository)
	}
	cached := filepath.Join(p.CacheDir, "charts", "sha256-"+m[1]+".tgz")

	p.mu.Lock()
	defer p.mu.Unlock()

	if data, err := os.ReadFile(cached); err == nil {
		return load(data, ref)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read chart cache: %w", err)
	}

	data, err := p.pull(name, ref)
	if err != nil {
		return nil, err
	}
	c, err := load(data, ref)
	if err != nil {
		return nil, err
	}
	if err := writeFile(cached, data); err != nil {
		return nil, fmt.Errorf("write chart cache: %w", err)
	}
	return c, nil
}

func (p *Puller) pull(name string, ref Ref) ([]byte, error) {
	httpClient := &http.Client{Transport: retry.NewTransport(nil), Timeout: pullTimeout}
	opts := []registry.ClientOption{
		// Anonymous: no credentials from the Helm or Docker configuration of the host.
		registry.ClientOptCredentialsFile(filepath.Join(p.CacheDir, "no-credentials.json")),
		registry.ClientOptHTTPClient(httpClient),
		registry.ClientOptAuthorizer(auth.Client{Client: httpClient, Cache: auth.NewCache()}),
	}
	if ref.PlainHTTP {
		opts = append(opts, registry.ClientOptPlainHTTP())
	}
	client, err := registry.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("chart registry client: %w", err)
	}
	// By digest only: with tag@digest the Helm client resolves the tag.
	res, err := client.Pull(name + "@" + ref.Digest)
	if err != nil {
		return nil, fmt.Errorf("pull chart %s@%s: %w", ref.Repository, ref.Digest, err)
	}
	if res.Manifest.Digest != ref.Digest {
		return nil, fmt.Errorf("pull chart %s: got manifest %s, want %s", ref.Repository, res.Manifest.Digest, ref.Digest)
	}
	return res.Chart.Data, nil
}

func load(data []byte, ref Ref) (*chartv2.Chart, error) {
	c, err := loader.LoadArchive(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("load chart %s@%s: %w", ref.Repository, ref.Digest, err)
	}
	name := path.Base(ref.Repository)
	if c.Metadata.Name != name || c.Metadata.Version != ref.Version {
		return nil, fmt.Errorf("chart %s@%s is %s %s, want %s %s", ref.Repository, ref.Digest,
			c.Metadata.Name, c.Metadata.Version, name, ref.Version)
	}
	return c, nil
}

// writeFile writes through a temporary file, so a reader never sees half an archive.
func writeFile(name string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".pull-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}
