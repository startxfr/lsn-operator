/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Command verify-release reads a suite release from a registry the way the operator does, and verifies its
// signature with the same code, the embedded Sigstore root and, by default, the identity of the release
// workflow on main (ADR-0027). It tells what a Suite would see: `make verify-release VERSION_REF=2027.1.0-alpha.12`.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/root"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/release/trustedroot"
)

func main() {
	repository := flag.String("repository", lasuitev1alpha1.DefaultReleaseRepository, "The release repository, oci://...")
	identity := flag.String("identity", release.DefaultSignerIdentity, "The exact identity of the signing certificate.")
	issuer := flag.String("issuer", release.DefaultSignerIssuer, "The exact issuer of the signing certificate.")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: verify-release [flags] <version or version@sha256:digest>")
		os.Exit(2)
	}
	trusted, err := root.NewTrustedRootFromJSON(trustedroot.JSON())
	if err != nil {
		fail(err)
	}
	verifier, err := release.NewSignatureVerifier(trusted, *identity, *issuer)
	if err != nil {
		fail(err)
	}
	fetcher := &release.Fetcher{Mode: release.SignatureEnforce, Verifier: verifier}
	resolved, err := fetcher.Fetch(context.Background(), release.Source{Repository: *repository}, flag.Arg(0))
	if err != nil {
		fail(err)
	}
	fmt.Printf("verified: suite release %s, manifest %s, signed by %s\n",
		resolved.Release.Version, resolved.Digest, *identity)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "not verified:", err)
	os.Exit(1)
}
