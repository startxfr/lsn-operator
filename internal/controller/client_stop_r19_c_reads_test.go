/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 6d5953e3 (revc_tag19_reads_test.go), renamed and adapted where said.

// Reviewer C of the gate on 6d5953e3 (scratch spec, not for the commit): every read of a Secret in identity.md, replayed as kubectl
// v0.37 prints it (k8s.io/cli-runtime@v0.37.1 pkg/printers/template.go and jsonpath.go, kubectl@v0.37.1 pkg/cmd/get/customcolumn.go
// read from the module cache), on fake Secrets: no annotation; tool copies of the data (kubectl last-applied, kapp, rancher);
// a missing key; a huge value; control bytes. Fake data only.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"text/template"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/jsonpath"
)

// revcGoTemplate is cli-runtime's GoTemplatePrinter.PrintObj, line for line: on an error it writes the template, the raw data and the
// object to the same writer (stdout), then returns the error.
func revcGoTemplate(tmpl string, allowMissing bool, obj any) (string, error) {
	t, err := template.New("output").Funcs(template.FuncMap{
		"exists": func(any, ...string) bool { return false }, "base64decode": func(v string) (string, error) {
			b, err := base64.StdEncoding.DecodeString(v)
			return string(b), err
		},
	}).Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("parse: %w", err) // kubectl stops before it reads the object
	}
	if allowMissing {
		t.Option("missingkey=default")
	} else {
		t.Option("missingkey=error")
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	out := map[string]any{}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	var w bytes.Buffer
	if err := t.Execute(&w, out); err != nil {
		fmt.Fprintf(&w, "Error executing template: %v. Printing more information for debugging the template:\n", err)
		fmt.Fprintf(&w, "\ttemplate was:\n\t\t%v\n", tmpl)
		fmt.Fprintf(&w, "\traw data was:\n\t\t%v\n", string(data))
		fmt.Fprintf(&w, "\tobject given to template engine was:\n\t\t%+v\n\n", out)
		return w.String(), fmt.Errorf("error executing template %q: %v", tmpl, err)
	}
	return w.String(), nil
}

// revcJSONPath is JSONPathPrinter.PrintObj: on an error the object goes into the error, which kubectl prints on stderr.
func revcJSONPath(tmpl string, allowMissing bool, obj any) (string, error) {
	j := jsonpath.New("out")
	if err := j.Parse(tmpl); err != nil {
		return "", fmt.Errorf("parse: %w", err)
	}
	j.AllowMissingKeys(allowMissing)
	data, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	var q any = map[string]any{}
	if err := json.Unmarshal(data, &q); err != nil {
		return "", err
	}
	var w bytes.Buffer
	if err := j.Execute(&w, q); err != nil {
		return w.String(), fmt.Errorf("error executing jsonpath %q: object given to jsonpath engine was: %#v", tmpl, q)
	}
	return w.String(), nil
}

// revcCustomColumns is the custom-columns printer: one jsonpath per column, always AllowMissingKeys(true) (customcolumn.go:185).
func revcCustomColumns(spec string, obj any) (string, error) {
	var cols []string
	for _, c := range strings.Split(spec, ",") {
		_, expr, ok := strings.Cut(c, ":")
		if !ok {
			return "", fmt.Errorf("bad column %q", c)
		}
		out, err := revcJSONPath("{"+expr+"}", true, obj)
		if err != nil {
			return out, err
		}
		cols = append(cols, out)
	}
	return strings.Join(cols, "\t") + "\n", nil
}

// revcRead is one read of a Secret in identity.md.
type revcRead struct {
	line, format, tmpl string
	allowMissing       bool
	decoded            bool // piped to base64 -d
	catV               bool // piped to cat -v
}

var revcReadRe = regexp.MustCompile(`kubectl [^` + "`" + `]*?\bget secrets?\b[^` + "`" + `]*`)

func revcReads(t *testing.T) []revcRead {
	t.Helper()
	raw := strings.ReplaceAll(identityDoc(t), "\\\n", " ")
	var out []revcRead
	for _, cmd := range revcReadRe.FindAllString(raw, -1) {
		cmd = strings.Join(strings.Fields(cmd), " ")
		r := revcRead{line: cmd, allowMissing: true} // kubectl's own default is true
		if strings.Contains(cmd, "--allow-missing-template-keys=false") {
			r.allowMissing = false
		}
		for _, f := range []string{"jsonpath", "go-template", "custom-columns"} {
			if m := regexp.MustCompile(`-o ` + f + `='([^']*)'`).FindStringSubmatch(cmd); m != nil {
				r.format, r.tmpl = f, m[1]
			}
		}
		if r.format == "" {
			continue
		}
		r.decoded = strings.Contains(cmd, "| base64 -d")
		r.catV = strings.Contains(cmd, "| cat -v") || strings.Contains(cmd, "| cat -A") // cat -A is cat -vET
		out = append(out, r)
	}
	return out
}

func revcSecret(annotations map[string]string, clientID string) *corev1.Secret {
	return &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-secret", Namespace: "fake-ns", Annotations: annotations},
		Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake"), "clientId": []byte(clientID),
			"clientSecret": []byte("fake")}}
}

// revcCopies are the annotations of tools that keep a copy of the object they applied, with its data.password base64 "fake".
func revcCopies(t *testing.T) map[string]string {
	t.Helper()
	copyJSON, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "fake-secret"},
		"data": map[string]string{"password": base64.StdEncoding.EncodeToString([]byte("fake"))}})
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(copyJSON); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"kubectl.kubernetes.io/last-applied-configuration": string(copyJSON),
		"kapp.k14s.io/original":                            string(copyJSON),
		"objectset.rio.cattle.io/applied":                  base64.StdEncoding.EncodeToString(gz.Bytes()), // gzip + base64
	}
}

// TestR19CEverySecretReadOfIdentityMd: every read, as written (its own flag), on each fixture and each key that a person may put in
// place of <key>: no read prints the base64 of the password, the whole object, or a value other than the one named.
func TestR19CEverySecretReadOfIdentityMd(t *testing.T) {
	const b64 = "ZmFrZQ==" // base64 of "fake", the password of every fixture and of every tool copy
	reads := revcReads(t)
	if len(reads) < 8 {
		t.Fatalf("only %d reads", len(reads))
	}
	huge := strings.Repeat("x", 200<<10) // under the 256 KiB of all the annotations of an object
	withCopies := revcCopies(t)
	withCopies["example.org/other"] = "fake-value"
	withCopies["example.org/huge"] = huge
	withCopies["example.org/ctl"] = "fake\x1b]0;fake-title\x07\x1b[2K"
	fixtures := map[string]*corev1.Secret{
		"no annotation":               revcSecret(nil, "fake-client"),
		"tool copies and odd values":  revcSecret(withCopies, "fake-client"),
		"an empty map of annotations": revcSecret(map[string]string{}, "fake-client"),
	}
	keys := []string{"example.org/other", "example.org/missing", "example.org/huge", "example.org/ctl"}
	n := 0
	for _, r := range reads {
		tmpls := []string{r.tmpl}
		if strings.Contains(r.tmpl, "<key>") {
			tmpls = make([]string, 0, len(keys))
			for _, k := range keys {
				tmpls = append(tmpls, strings.ReplaceAll(r.tmpl, "<key>", k))
			}
		}
		for fname, s := range fixtures {
			for _, tmpl := range tmpls {
				var out string
				var err error
				switch r.format {
				case "go-template":
					out, err = revcGoTemplate(tmpl, r.allowMissing, s)
				case "jsonpath":
					out, err = revcJSONPath(tmpl, r.allowMissing, s)
				case "custom-columns":
					out, err = revcCustomColumns(tmpl, s)
				}
				n++
				all := out
				if err != nil {
					all += err.Error()
				}
				if strings.Contains(all, b64) || strings.Contains(all, "raw data was") || strings.Contains(all, "object given to") {
					t.Errorf("%s on %q (%s): prints the password or the object: %.300q", r.format, tmpl, fname, all)
				}
				if err != nil {
					t.Errorf("%s on %q (%s): kubectl fails: %v", r.format, tmpl, fname, err)
				}
				if strings.Contains(tmpl, "example.org/huge") && fname == "tool copies and odd values" && len(out) != len(huge)+1 {
					t.Errorf("the huge value: %d bytes", len(out))
				}
				t.Logf("%-14s %-58.58q %-27s -> %.80q", r.format, tmpl, fname, out)
			}
		}
	}
	t.Logf("%d reads, %d runs", len(reads), n)
}

// TestR19CTheValuesReadOfACopyKey: what the per-key read prints when the key named is one of the tool copies. identity.md names only
// kubectl's last-applied copy; the kapp and rancher copies hold the password too (rancher's gzip + base64, one decode away).
func TestR19CTheValuesReadOfACopyKey(t *testing.T) {
	var tpl string
	for _, r := range revcReads(t) {
		if strings.Contains(r.tmpl, "<key>") {
			tpl = r.tmpl
		}
	}
	if tpl == "" {
		t.Fatal("no per-key read")
	}
	s := revcSecret(revcCopies(t), "fake-client")
	doc := strings.Join(strings.Fields(identityDoc(t)), " ")
	for key := range revcCopies(t) {
		out, err := revcGoTemplate(strings.ReplaceAll(tpl, "<key>", key), true, s)
		if err != nil {
			t.Fatal(err)
		}
		holds := strings.Contains(out, "ZmFrZQ==")
		if !holds {
			raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
			if derr == nil {
				if zr, zerr := gzip.NewReader(bytes.NewReader(raw)); zerr == nil {
					var plain bytes.Buffer
					_, _ = plain.ReadFrom(zr)
					holds = strings.Contains(plain.String(), "ZmFrZQ==")
				}
			}
		}
		named := strings.Contains(doc, "`"+key+"`")
		t.Logf("%-50s the read prints a copy of the password: %v; identity.md names the key: %v", key, holds, named)
		if holds && !named {
			t.Errorf("the per-key read of %s prints a copy of the password, and identity.md does not name that key in its never-list", key)
		}
	}
}

// TestR19CTheClientIDReadsPrintControlBytesRaw: the reads of a clientId (`... -o jsonpath='{.data.clientId}' | base64 -d; echo`)
// send the decoded value raw to the terminal. A clientId is written by whoever may write the Secret (in the None steps, a Secret of a
// team that the record lists): an escape sequence reaches the terminal of the person, while the read of an annotation value goes
// through cat -v.
func TestR19CTheClientIDReadsPrintControlBytesRaw(t *testing.T) {
	hostile := "lsn-operator\x1b[8m-fake-hidden\x1b[0m\x1b]52;c;ZmFrZS1jbGlw\x07" // shows as lsn-operator; writes the clipboard
	n := 0
	for _, r := range revcReads(t) {
		if !r.decoded {
			continue
		}
		n++
		out, err := revcJSONPath(r.tmpl, r.allowMissing, revcSecret(nil, hostile))
		if err != nil {
			t.Fatal(err)
		}
		dec, err := base64.StdEncoding.DecodeString(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(dec), 0x1b) && !r.catV {
			t.Errorf("%q: the decoded clientId reaches the terminal with its escape sequences (%q), no cat -v", r.line, dec)
		}
	}
	if n < 2 {
		t.Fatalf("only %d clientId reads", n)
	}
}
