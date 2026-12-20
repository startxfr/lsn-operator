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
// regular files only, each once (a second entry of the same name would hide the first from this test, and the loader takes one of them).
//
// What this test proves is that the archive is the manifest. That the manifest is the fork commit it names is proven by the script when it writes them, and by the review of the change of both files
// (review C-6 of lsn-security): regenerating both from another tree also passes here.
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
	got, problems, err := readArchive(tar.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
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

// TestGristTestChartManifestCatchesADuplicateEntry: an archive with the same file twice is refused by the reading above (built here, not loaded from testdata).
func TestGristTestChartManifestCatchesADuplicateEntry(t *testing.T) {
	var buf strings.Builder
	tw := tar.NewWriter(&buf)
	for _, body := range []string{"one", "two"} {
		if err := tw.WriteHeader(&tar.Header{Name: "grist/values.yaml", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	_, problems, err := readArchive(tar.NewReader(strings.NewReader(buf.String())))
	if err != nil || len(problems) != 1 || !strings.Contains(problems[0], "twice") {
		t.Errorf("a duplicate entry is not found: %v %v", problems, err)
	}
}

// readArchive gives the SHA-256 of each file of a chart archive, and what is wrong with its entries: a file that is not plain, or a name that comes twice.
func readArchive(tr *tar.Reader) (map[string]string, []string, error) {
	got := map[string]string{}
	var problems []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return got, problems, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if h.Typeflag != tar.TypeReg || h.FileInfo().Mode()&0o111 != 0 {
			problems = append(problems, h.Name+" is not a plain file")
			continue
		}
		if _, dup := got[h.Name]; dup {
			problems = append(problems, h.Name+" is twice in the archive")
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, tr); err != nil {
			return nil, nil, err
		}
		got[h.Name] = hex.EncodeToString(hash.Sum(nil))
	}
}
