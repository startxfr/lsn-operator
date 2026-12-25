/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's R11 on 6d5953e3 (zz_sec19_*), renamed.

// lsn-security R11 on 6d5953e3, killer of mutant Q7: the per-key read of an annotation value is safe only with the warning that
// names, beside last-applied, the other annotations that hold a copy of the whole object (kapp, wrangler): without it, a person who
// "reads the value of each annotation that your tools need" may read kapp.k14s.io/original and print the password.

import (
	"strings"
	"testing"
)

func TestR19SecThePerKeyReadWarnsOfEveryWholeObjectCopy(t *testing.T) {
	doc := strings.Join(strings.Fields(identityDoc(t)), " ")
	const read = `{{with .metadata.annotations}}{{index . "<key>"}}{{end}}`
	i := strings.Index(doc, read)
	if i < 0 {
		t.Fatal("no per-key read of an annotation in identity.md")
	}
	rest := doc[i:]
	if j := strings.Index(rest, "Keep `--allow-missing-template-keys=true` on these reads"); j > 0 {
		rest = rest[:j]
	} else {
		t.Fatal("the per-key read is not followed by the flag sentence")
	}
	for _, want := range []string{
		"never the value of `kubectl.kubernetes.io/last-applied-configuration`",
		"nor of another annotation that holds a copy of the whole object",
	} {
		if !strings.Contains(rest, want) {
			t.Errorf("the per-key read does not say %q: %q", want, rest)
		}
	}
}
