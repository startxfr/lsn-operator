/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package chart

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/registry"

	"github.com/startxfr/lsn-operator/internal/ocitest"
)

const testChartVersion = "6.1.1-startx.2"

// archive builds a chart archive with one template.
func archive(t *testing.T, name, version string) []byte {
	t.Helper()
	files := map[string]string{
		name + "/Chart.yaml":            "apiVersion: v2\nname: " + name + "\nversion: " + version + "\n",
		name + "/values.yaml":           "greeting: hello\n",
		name + "/templates/config.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n",
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// push publishes a chart the way helm push does and returns its manifest digest.
func push(t *testing.T, reg *ocitest.Registry, tag, name, version string) string {
	t.Helper()
	config := []byte(`{"apiVersion":"v2","name":"` + name + `","version":"` + version + `"}`)
	desc := reg.Push(t, tag, "", registry.ConfigMediaType, config,
		registry.ChartLayerMediaType, archive(t, name, version))
	return desc.Digest.String()
}

func TestPull(t *testing.T) {
	reg := ocitest.NewRegistry(t)
	digest := push(t, reg, testChartVersion, "docs", testChartVersion)
	cache := t.TempDir()
	ref := Ref{
		Repository: "oci://" + reg.Host() + "/charts/docs",
		Version:    testChartVersion,
		Digest:     digest,
		PlainHTTP:  true,
	}

	c, err := (&Puller{CacheDir: cache}).Pull(ref)
	if err != nil {
		t.Fatal(err)
	}
	if c.Metadata.Name != "docs" || len(c.Templates) != 1 {
		t.Errorf("Pull() = %s with %d templates", c.Metadata.Name, len(c.Templates))
	}
	cached := filepath.Join(cache, "charts", "sha256-"+strings.TrimPrefix(digest, "sha256:")+".tgz")
	if _, err := os.Stat(cached); err != nil {
		t.Fatalf("chart not cached: %v", err)
	}

	// A second puller on the same cache does not reach the registry.
	offline := ref
	offline.Repository = "oci://127.0.0.1:1/charts/docs"
	if _, err := (&Puller{CacheDir: cache}).Pull(offline); err != nil {
		t.Errorf("Pull() from the cache: %v", err)
	}
}

func TestPullRefusesWrongCharts(t *testing.T) {
	reg := ocitest.NewRegistry(t)
	digest := push(t, reg, testChartVersion, "docs", testChartVersion)
	other := push(t, reg, "1.0.0", "docs", "1.0.0")
	base := Ref{Repository: "oci://" + reg.Host() + "/charts/docs", Version: testChartVersion, PlainHTTP: true}

	cases := map[string]struct {
		mutate func(*Ref)
		want   string
	}{
		"tag instead of digest": {func(r *Ref) { r.Digest = testChartVersion }, "not a sha256 digest"},
		"unknown digest": {func(r *Ref) {
			r.Digest = "sha256:" + strings.Repeat("0", 64)
		}, "pull chart"},
		"other version":    {func(r *Ref) { r.Digest = other }, "want docs " + testChartVersion},
		"other name":       {func(r *Ref) { r.Digest, r.Repository = digest, "oci://"+reg.Host()+"/charts/drive" }, "want drive"},
		"https repository": {func(r *Ref) { r.Digest, r.Repository = digest, "https://"+reg.Host() }, "not an oci://"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			ref := base
			c.mutate(&ref)
			_, err := (&Puller{CacheDir: cache}).Pull(ref)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Pull() error = %v, want it to contain %q", err, c.want)
			}
			if entries, _ := os.ReadDir(filepath.Join(cache, "charts")); len(entries) != 0 {
				t.Errorf("a refused chart was cached: %v", entries)
			}
		})
	}
}
