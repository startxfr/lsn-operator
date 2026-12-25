/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 3fbec79a (revc_tag20_doc_test.go), with the doc anchors adapted to the wording of the fold where said.

// Reviewer C (secrets and supply chain) on 3fbec79a. What the manual commands of the tell-apart
// test of "The step of v0.5 on a former Keycloak" really do, as the text writes them. Expected to FAIL on 3fbec79a: each subtest is
// the guard that the text lacks.

import (
	"regexp"
	"strings"
	"testing"
)

func TestRevC20TheTellApartCommandsDoWhatTheTextSays(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	// Anchor adapted: "Otherwise, tell the case with no admin on the former URL, from your records first, then with the keys:".
	i := strings.Index(text, "tell the case with no admin on the former URL, from your records first, then with the keys:")
	j := strings.Index(text, "- **The same Keycloak**")
	if i < 0 || j < i {
		t.Fatal("no tell-apart test")
	}
	head := text[i:j]
	// Anchor adapted: the read is now `command curl -q …`, so that no shell alias puts flags before -q (NIT of lsn-main's verdict
	// on 4c1b6cdb).
	curl := regexp.MustCompile("`command curl [^`]*`").FindString(head)
	if curl == "" {
		t.Fatal("no curl read")
	}
	t.Logf("the read: %s", curl)

	// (1) curl reads ~/.curlrc ($CURL_HOME, $XDG_CONFIG_HOME) unless -q comes first: a curlrc with insecure, resolve, connect-to or
	// proxy changes which server answers, or whether its TLS is checked, and so the verdict.
	t.Run("curlrc off", func(t *testing.T) {
		if !strings.HasPrefix(curl, "`command curl -q ") && !strings.HasPrefix(curl, "`command curl --disable ") {
			t.Errorf("the read does not start with -q: %s", curl)
		}
	})
	// (2) --proto-redir limits a redirect that curl follows only with -L: without it, a 3xx is printed as it is (often no body),
	// with exit 0 even under -f (an error is 400 and up). An empty or non-JWKS answer then reads as "No kid in common: another
	// Keycloak", whose clean-up goes through the former URL, which a browser follows to the server that the redirect names.
	t.Run("a redirect is never no kid", func(t *testing.T) {
		follows := strings.Contains(curl, " -L ") || strings.Contains(curl, " --location ") || strings.Contains(curl, "-fsSL")
		if strings.Contains(curl, "--proto-redir") && !follows {
			t.Errorf("--proto-redir without -L does nothing: %s", curl)
		}
		said := false
		for _, s := range []string{"a redirect", "no set of keys", "not a set of keys", "no `keys`", "an error or a page"} {
			if strings.Contains(head, s) {
				said = true
			}
		}
		if !said {
			t.Error("the text does not say that a read with no keys (an error, a redirect, a page) is a doubt, never \"no kid in common\"")
		}
	})
	// (3) The key added through the new URL: rsa-generated keeps its private key in Keycloak. A provider that imports a private key
	// (rsa, rsa-enc, java-keystore) puts a master-realm signing key on a workstation, and Keycloak verifies with every enabled key,
	// active or passive, so a low priority does not stop a forged token. Active off makes "nothing signs with it" hold whatever the
	// priority.
	t.Run("never an imported key", func(t *testing.T) {
		if !strings.Contains(head, "never `rsa`") && !strings.Contains(head, "java-keystore") && !strings.Contains(head, "private key") {
			t.Error("the text does not forbid a key provider that takes a private key")
		}
		if !strings.Contains(head, "Active") {
			t.Error("the text relies on the priority alone (no Active off) for a key that must never sign")
		}
	})
	// (4) KUBERC=off drops the whole kuberc, its credentialPluginPolicy included (kubectl v0.37.1 pkg/kuberc: Apply returns before
	// applyPluginPolicy when no kuberc is loaded; client-go exec: an empty policy is AllowAll).
	t.Run("KUBERC=off names the plugin policy", func(t *testing.T) {
		if !strings.Contains(text, "credentialPluginPolicy") {
			t.Error("the text does not say that KUBERC=off also turns off the credential plugin policy of a kuberc")
		}
	})
}
