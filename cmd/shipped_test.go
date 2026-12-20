/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGristIsOffInEveryShippedManifest (lsn-operator WP-0014, "Ships off"; review D-2 of lsn-security):
// the Grist kind is in the API and in the controller behind --enable-grist, off by default, and no shipped
// manifest, sample, catalog file, workflow or generated bundle turns it on. The default of the flag is read
// from main.go.
func TestGristIsOffInEveryShippedManifest(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `flag.BoolVar(&enableGrist, "enable-grist", false,`) {
		t.Error("the flag --enable-grist is not declared with the default false")
	}
	read := 0
	for _, dir := range []string{"config", "catalog", "bundle", ".github", "releases"} {
		err := filepath.WalkDir(filepath.Join("..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			read++
			if strings.Contains(string(b), "enable-grist") {
				t.Errorf("%s names --enable-grist: Grist ships off", path)
			}
			return nil
		})
		// bundle/ exists only once make bundle ran.
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if read < 20 {
		t.Fatalf("only %d files read: the shipped manifests were not found", read)
	}
}
