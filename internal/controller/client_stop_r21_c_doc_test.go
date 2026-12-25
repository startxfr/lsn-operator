/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R12 on 4c1b6cdb (zz_revc21_doc_test.go), with the anchors adapted where said, and "Scratch specs, not for the
// commit." taken out of its header.

// Reviewer C (secrets, manual commands, test strength) of the gate on 4c1b6cdb: what the read of the keys of identity.md really does
// as written (curl 7.76.1 + jq 1.6, run against a local https server on 127.0.0.1 only, fake kids).

import (
	"regexp"
	"strings"
	"testing"
)

// revc21KeyRead is the read of the keys of step 1, as a code span.
func revc21KeyRead(t *testing.T) (span, text string) {
	t.Helper()
	text = strings.Join(strings.Fields(identityDoc(t)), " ")
	for _, s := range codeSpans(identityDoc(t)) {
		// Anchor adapted: the read is `command curl -q …` (NIT of lsn-main's verdict on 4c1b6cdb).
		if strings.HasPrefix(s, "command curl ") && strings.Contains(s, "/protocol/openid-connect/certs") {
			return s, text
		}
	}
	t.Fatal("no read of the keys")
	return "", ""
}

// TestRevC21ARedirectPrintsItsBodyUnlessCurlFollows: without -L, --max-redirs does nothing, and -f fails only on 400 and up: curl
// prints the body of a 3xx and exits 0 (shown: a 302 whose body is a key set printed "fake-kid-in-302-body", curl=0 jq=0). The
// text says that a redirect prints nothing. Either the read turns a 3xx into an error (-L with --max-redirs 0: exit 47, nothing
// printed, shown), or the text stops saying that a redirect prints nothing.
func TestRevC21ARedirectPrintsItsBodyUnlessCurlFollows(t *testing.T) {
	span, text := revc21KeyRead(t)
	follows := regexp.MustCompile(`(^| )(-L|--location|-[a-zA-Z]*L[a-zA-Z]*)( |$)`).MatchString(span)
	inert := strings.Contains(span, "--max-redirs") && !follows
	claims := strings.Contains(text, "a redirect, an error, a TLS error, a page or an empty set prints nothing")
	if inert && claims {
		t.Errorf("--max-redirs without -L is inert, and the text says that a redirect prints nothing: %q", span)
	}
}

// TestRevC21OnlyAStringKidCounts (NIT): jq -r '.keys[].kid' prints "null" for a key with no kid and 7 for a number, and cat -v leaves a
// tab and a newline as they are, so one kid with a newline reads as two (shown). A string filter and a visible end of line keep "a
// kid printed" to what Keycloak publishes.
func TestRevC21OnlyAStringKidCounts(t *testing.T) {
	span, _ := revc21KeyRead(t)
	stringsOnly := strings.Contains(span, "| strings") || strings.Contains(span, "|strings") || strings.Contains(span, "select(type")
	visible := strings.Contains(span, "cat -vet") || strings.Contains(span, "cat -A") || strings.Contains(span, "jq '.keys[].kid'")
	if !stringsOnly || !visible {
		t.Errorf("a key with no string kid prints null, and a newline in a kid splits it: %q", span)
	}
}

// TestRevC21TheGuardReadsThePassiveKeys: the test key is passive (Active off), and the Keys list of the admin console of Keycloak
// shows the active keys by default (a filter: Active keys, Passive keys, Disabled keys; recalled from the admin UI, not checked here:
// no network). "check that the kid of the test key is not listed" on the default view then passes on the live server, in the
// harmful direction (an address that reaches the new Keycloak is taken for the former one). The guard must name the view that
// lists a passive key.
func TestRevC21TheGuardReadsThePassiveKeys(t *testing.T) {
	_, text := revc21KeyRead(t)
	i := strings.Index(text, "The guard, before any change through a former address")
	j := strings.Index(text, "A former URL where the key written through the new URL shows is the live server") // anchor: "A former URL"
	if i < 0 || j < i {
		t.Fatal("no guard")
	}
	guard := text[i:j]
	if !strings.Contains(guard, "Passive keys") && !strings.Contains(guard, "passive keys") {
		t.Errorf("the guard looks for a passive key in a list that shows the active keys by default: %q", guard)
	}
}

// TestRevC21EveryCAVariableOfCurlIsADoubt (NIT): the curl tool takes its CA from CURL_CA_BUNDLE, SSL_CERT_DIR or SSL_CERT_FILE (shown:
// each one alone made curl trust a test CA on 127.0.0.1).
func TestRevC21EveryCAVariableOfCurlIsADoubt(t *testing.T) {
	_, text := revc21KeyRead(t)
	for _, v := range []string{"CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if !strings.Contains(text, "`"+v+"`") {
			t.Errorf("the CA variable %s is not named", v)
		}
	}
}
