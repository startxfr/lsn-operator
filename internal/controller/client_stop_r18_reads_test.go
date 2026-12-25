/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer C (secrets, manual procedures) on e7df48ba, adapted to this commit (lsn-main's addendum 1):
// what the Secret reads of identity.md really print. Fake data only.

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestR18TheValuesReadPrintsAToolCopyOfThePassword: the read of the annotations "but the last-applied copy" that identity.md gives
// for the adminSecretRef Secret prints every other annotation with its value. A Secret that a tool other than kubectl applied may hold
// a copy of its data under another key (kapp keeps the original manifest in kapp.k14s.io/original): the read prints the password.
func TestR18TheValuesReadPrintsAToolCopyOfThePassword(t *testing.T) {
	tpl := r18cValueRead(t)
	const password = "fake-admin-password"
	b64 := base64.StdEncoding.EncodeToString([]byte(password))
	for name, original := range map[string]map[string]any{
		"data (base64)":         {"apiVersion": "v1", "kind": "Secret", "data": map[string]string{"password": b64}},
		"stringData (in clear)": {"apiVersion": "v1", "kind": "Secret", "stringData": map[string]string{"password": password}},
	} {
		raw, err := json.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		s := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Namespace: "lasuite-dev",
				Annotations: map[string]string{"kapp.k14s.io/original": string(raw), "example.org/other": "fake-value"}},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte(password)}}
		out, err := kubectlGoTemplate(strings.ReplaceAll(tpl, "<key>", "example.org/other"), true, s)
		if err != nil {
			t.Fatal(err)
		}
		if out != "fake-value\n" || strings.Contains(out, b64) || strings.Contains(out, password) {
			t.Errorf("%s: the values read prints the password from another tool's copy: %q", name, out)
		}
	}
}

// TestR18EverySecretJSONPathReadPinsTheFlag: identity.md says that with --allow-missing-template-keys=false (the command line, or
// a default of a kuberc) a missing key makes kubectl print the whole Secret. Every jsonpath read of a Secret in identity.md that does
// not pin the flag is run as kubectl runs it with false, on the Secret that the procedure expects (an oidc Secret written by a person:
// issuer, clientId, clientSecret, no label, no owner) and on one without clientId: none may print the client secret.
func TestR18EverySecretJSONPathReadPinsTheFlag(t *testing.T) {
	const secret = "fake-client-secret"
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	expected := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-oidc", Namespace: "lasuite-dev"},
		Data: map[string][]byte{"issuer": []byte("https://kc.example.org/realms/fake"), "clientId": []byte("fake"),
			"clientSecret": []byte(secret)}}
	noID := expected.DeepCopy()
	delete(noID.Data, "clientId")
	read := regexp.MustCompile(`^KUBERC=off command kubectl .*\bget secret\b.* -o jsonpath='([^']+)'`)
	n := 0
	for _, span := range codeSpans(identityDoc(t)) {
		m := read.FindStringSubmatch(span)
		if m == nil {
			continue
		}
		n++
		if strings.Contains(span, "--allow-missing-template-keys=true") {
			continue
		}
		for name, s := range map[string]*corev1.Secret{"the expected Secret": expected, "a Secret without clientId": noID} {
			out, err := kubectlJSONPath(m[1], false, s)
			if strings.Contains(out, b64) || err != nil && strings.Contains(err.Error(), b64) {
				t.Errorf("%q, with a kuberc default false, on %s: kubectl prints the client secret", span, name)
			}
		}
	}
	if n < 3 {
		t.Errorf("only %d jsonpath reads of a Secret", n)
	}
}

// TestR18TheValuesReadPrintsRawControlBytes: the values of the annotations are free text, written by whoever may write the
// Secret; the values read of identity.md prints them raw to the terminal of the person (go-template escapes nothing), an escape
// sequence included. The names read and the labels read cannot carry one (the API restricts keys and label values).
func TestR18TheValuesReadPrintsRawControlBytes(t *testing.T) {
	tpl := r18cValueRead(t)
	s := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Namespace: "lasuite-dev",
			Annotations: map[string]string{"example.org/note": "fake\x1b]0;fake-title\x07\x1b[2K"}}}
	out, err := kubectlGoTemplate(strings.ReplaceAll(tpl, "<key>", "example.org/note"), true, s)
	if err != nil {
		t.Fatal(err)
	}
	if out = catV(out); strings.ContainsRune(out, 0x1b) || !strings.Contains(out, "^[") {
		t.Errorf("the values read prints an escape sequence of an annotation raw: %q", out)
	}
}

// r18cValueRead is the template of the read of one annotation of identity.md, which goes through cat -v (lsn-main's nit on e7df48ba).
func r18cValueRead(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile("`KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true "+
		"-o go-template='([^']+)' \\| cat -v`").FindAllStringSubmatch(identityDoc(t), -1)
	if len(m) != 1 || !strings.Contains(m[0][1], "index") {
		t.Fatalf("no single read of one annotation through cat -v in identity.md: %q", m)
	}
	return m[0][1]
}

// catV is what cat -v prints of the control bytes: ^ and the byte plus 64, ^? for DEL (a byte over 127 is M-...: not used here).
func catV(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\n' || c == '\t':
			b.WriteByte(c)
		case c < 0x20:
			b.WriteByte('^')
			b.WriteByte(c + 64)
		case c == 0x7f:
			b.WriteString("^?")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
