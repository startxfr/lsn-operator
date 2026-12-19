/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestGristTestChartIsTheForkCommit (review C6 of lsn-security): the chart of the tests is the one of a pinned commit of lsn-grist-core. testdata/grist-chart.sha256 names the commit and the SHA-256 of
// every file of the archive; hack/grist-test-chart.sh writes both and checks that each file but Chart.yaml (which helm writes again) is the file of the commit. The archive holds those files and no other,
// regular files only.
func TestGristTestChartIsTheForkCommit(t *testing.T) {
	want := map[string]string{}
	mf, err := os.Open(filepath.Join("testdata", "grist-chart.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mf.Close() }()
	sc := bufio.NewScanner(mf)
	commit := ""
	for sc.Scan() {
		line := sc.Text()
		if c, ok := strings.CutPrefix(line, "# fork lsn-grist-core "); ok {
			commit = c
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("a line of the manifest is not <sha256>  <file>: %q", line)
		}
		want[name] = sum
	}
	if len(commit) != 40 || len(want) == 0 {
		t.Fatalf("the manifest names no commit (%q) or no file", commit)
	}
	f, err := os.Open(filepath.Join("testdata", "grist-0.1.0.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.FileInfo().Mode()&0o111 != 0 {
			t.Errorf("%s is not a plain file", h.Name)
			continue
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, tr); err != nil {
			t.Fatal(err)
		}
		got[h.Name] = hex.EncodeToString(hash.Sum(nil))
	}
	if !maps.Equal(got, want) {
		t.Errorf("the archive is not the chart of %s: files %v, want %v", commit, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
		for name, sum := range got {
			if want[name] != sum {
				t.Errorf("%s differs from the manifest", name)
			}
		}
	}
}
