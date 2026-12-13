/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"oras.land/oras-go/v2/errdef"
)

// digestRE is the digest of an OCI manifest, as the registries and ADR-0027 write it.
var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Ref names a suite release: a calendar version, and, when the reference pins the content, the
// digest of its OCI manifest (ADR-0027). It is written 2027.1.0-alpha.12 or
// 2027.1.0-alpha.12@sha256:<64 hex>.
type Ref struct {
	Version string
	Digest  string
}

// ParseRef reads a reference: a calendar version, optionally followed by @ and a sha256 digest.
func ParseRef(s string) (Ref, error) {
	version, digest, pinned := strings.Cut(s, "@")
	if !calver.MatchString(version) {
		return Ref{}, fmt.Errorf("release version %q is not a calendar version", version)
	}
	if pinned && !digestRE.MatchString(digest) {
		return Ref{}, fmt.Errorf("release %q: the digest after @ must be sha256: and 64 lowercase hex characters", s)
	}
	return Ref{Version: version, Digest: digest}, nil
}

// String writes the reference the way ParseRef reads it.
func (r Ref) String() string {
	if r.Digest == "" {
		return r.Version
	}
	return r.Version + "@" + r.Digest
}

// VersionOf is the calendar version of a reference, or the text itself when it is not one, so that a
// comparison of versions keeps working on a value that was not validated.
func VersionOf(s string) string {
	version, _, _ := strings.Cut(s, "@")
	return version
}

// DigestOf is the digest of a reference, empty for a version alone.
func DigestOf(s string) string {
	_, digest, _ := strings.Cut(s, "@")
	return digest
}

// ValidDigest tells whether s is the digest of an OCI manifest.
func ValidDigest(s string) bool { return digestRE.MatchString(s) }

// MismatchError says that what a registry returned is not the release that was asked for: another
// manifest than the digest named, or a release that declares another version than the reference.
type MismatchError struct{ Detail string }

func (e *MismatchError) Error() string { return e.Detail }

// WrongContent tells whether a failed fetch of a release says that what the reference names is not
// there or is not that release (a digest the registry does not hold, a release of another version), as
// opposed to a registry that cannot be reached, which may pass.
func WrongContent(err error) bool {
	var mismatch *MismatchError
	return errors.Is(err, errdef.ErrNotFound) || errors.As(err, &mismatch)
}
