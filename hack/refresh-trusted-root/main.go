/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Command refresh-trusted-root downloads the trusted root of the public-good Sigstore instance, through
// its TUF repository, and writes it where the operator embeds it, with the date of the download
// (ADR-0027). Run it with `make refresh-trusted-root` at every release: a test fails when the
// embedded root is older than six months. Review the diff before you commit it: this file is what
// the operator trusts to verify the signatures of suite releases.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sigstore/sigstore-go/pkg/tuf"
)

func main() {
	dir := "internal/release/trustedroot"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	opts := tuf.DefaultOptions()
	cache, err := os.MkdirTemp("", "lsn-tuf-")
	if err != nil {
		fail(err)
	}
	defer func() { _ = os.RemoveAll(cache) }()
	opts.CachePath = cache
	client, err := tuf.New(opts)
	if err != nil {
		fail(err)
	}
	data, err := client.GetTarget("trusted_root.json")
	if err != nil {
		fail(err)
	}
	// Public data, read by the build: readable by everyone.
	if err := os.WriteFile(filepath.Join(dir, "trusted_root.json"), data, 0o644); err != nil { //nolint:gosec
		fail(err)
	}
	date := time.Now().UTC().Format("2006-01-02")
	if err := os.WriteFile(filepath.Join(dir, "DATE"), []byte(date+"\n"), 0o644); err != nil { //nolint:gosec
		fail(err)
	}
	fmt.Printf("trusted root of %s written to %s (%d bytes)\n", date, dir, len(data))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "refresh-trusted-root:", err)
	os.Exit(1)
}
