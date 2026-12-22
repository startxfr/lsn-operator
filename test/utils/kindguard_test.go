/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package utils

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kubeconfigFile writes a kubeconfig with one context and its cluster at server, and the given current context, in
// dir. It holds no credential: no real cluster is ever reached.
func kubeconfigFile(t *testing.T, dir, context, server, current string) string {
	t.Helper()
	body := `apiVersion: v1
kind: Config
clusters:
- name: ` + context + `
  cluster:
    server: ` + server + `
contexts:
- name: ` + context + `
  context:
    cluster: ` + context + `
    user: ` + context + `
users:
- name: ` + context + `
  user: {}
current-context: ` + current + `
`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// recorder is a Runner that answers kind and kubectl from fixed outputs and records every call.
type recorder struct {
	calls []string
	kind  string
	nodes string
	names string
	err   error
}

func (r *recorder) run(name string, args ...string) (string, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.err != nil {
		return "", r.err
	}
	switch {
	case name == "kind":
		return r.kind, nil
	case strings.Contains(strings.Join(args, " "), "providerID"):
		return r.nodes, nil
	default:
		return r.names, nil
	}
}

const kindServer = "https://127.0.0.1:41234"

func TestKindContext(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	kind := kubeconfigFile(t, filepath.Join(dir, "kind"), "kind-lsn-operator-e2e", kindServer, "kind-lsn-operator-e2e")
	other := func(name, context, server, current string) string {
		return kubeconfigFile(t, filepath.Join(dir, name), context, server, current)
	}
	for name, tc := range map[string]struct {
		optIn, kubeconfig, cluster, refusal string
	}{
		"the kind cluster": {"1", kind, "lsn-operator-e2e", ""},
		"localhost":        {"1", other("lh", "kind-x", "https://localhost:6443", "kind-x"), "x", ""},
		"IPv6 loopback":    {"1", other("v6", "kind-x", "https://[::1]:6443", "kind-x"), "x", ""},
		"no opt-in":        {"", kind, "lsn-operator-e2e", "LSN_E2E is not 1"},
		"another opt-in":   {"true", kind, "lsn-operator-e2e", "LSN_E2E is not 1"},
		"no KUBECONFIG":    {"1", "", "lsn-operator-e2e", "KUBECONFIG is not set"},
		"no KIND_CLUSTER":  {"1", kind, "", "KIND_CLUSTER is not set"},
		"a list of files":  {"1", kind + string(os.PathListSeparator) + kind, "lsn-operator-e2e", "more than one file"},
		"the home kubeconfig": {"1", kubeconfigFile(t, filepath.Join(home, ".kube"), "kind-lsn-operator-e2e", kindServer,
			"kind-lsn-operator-e2e"), "lsn-operator-e2e", "the kubeconfig of this machine"},
		"a missing file":    {"1", filepath.Join(dir, "none"), "lsn-operator-e2e", "read KUBECONFIG"},
		"another kind name": {"1", kind, "other", `not "kind-other"`},
		"a remote cluster": {"1", other("remote", "kind-x", "https://api.cluster.example.com:6443", "kind-x"), "x",
			"not on the loopback"},
		"a routable address": {"1", other("addr", "kind-x", "https://192.0.2.10:6443", "kind-x"), "x",
			"not on the loopback"},
		"no current context":  {"1", other("none-ctx", "kind-x", kindServer, ""), "x", `is "", not "kind-x"`},
		"context not in file": {"1", other("missing-ctx", "kind-y", kindServer, "kind-x"), "x", `has no context "kind-x"`},
		"a lab context": {"1", other("lab", "default/api-lab:6443/kube:admin", "https://api.lab.example.com:6443",
			"default/api-lab:6443/kube:admin"), "lsn-operator-e2e", `is "default/api-lab:6443/kube:admin"`},
	} {
		server, err := KindContext(tc.optIn, tc.kubeconfig, tc.cluster, home)
		switch {
		case tc.refusal == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.refusal == "" && server == "":
			t.Errorf("%s: no server", name)
		case tc.refusal != "" && err == nil:
			t.Errorf("%s: accepted, want a refusal with %q", name, tc.refusal)
		case tc.refusal != "" && !strings.Contains(err.Error(), tc.refusal):
			t.Errorf("%s: %v, want %q", name, err, tc.refusal)
		}
	}
}

// TestKindContextFollowsLinks: a link outside ~/.kube to the kubeconfig of the machine, or a ~/.kube that is itself a
// link, is still the kubeconfig of the machine (lsn-security's nit b on c3ac110).
func TestKindContextFollowsLinks(t *testing.T) {
	home := t.TempDir()
	real := kubeconfigFile(t, filepath.Join(home, ".kube"), "kind-lsn-operator-e2e", kindServer, "kind-lsn-operator-e2e")
	link := filepath.Join(t.TempDir(), "e2e.kubeconfig")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := KindContext("1", link, "lsn-operator-e2e", home); err == nil ||
		!strings.Contains(err.Error(), "the kubeconfig of this machine") {
		t.Errorf("a link to ~/.kube/config: %v", err)
	}

	// ~/.kube a link to a directory elsewhere: a path through that directory is refused too.
	home2 := t.TempDir()
	elsewhere := t.TempDir()
	cfg := kubeconfigFile(t, elsewhere, "kind-lsn-operator-e2e", kindServer, "kind-lsn-operator-e2e")
	if err := os.Symlink(elsewhere, filepath.Join(home2, ".kube")); err != nil {
		t.Fatal(err)
	}
	if _, err := KindContext("1", cfg, "lsn-operator-e2e", home2); err == nil ||
		!strings.Contains(err.Error(), "the kubeconfig of this machine") {
		t.Errorf("a file in the directory that ~/.kube links to: %v", err)
	}
}

// TestTargetCallsNothingOnAFakeLab is layer 6: with a kubeconfig of another cluster (fake, no credential), Target
// refuses before it runs kind or kubectl, and with no opt-in it refuses even on a good kind kubeconfig.
func TestTargetCallsNothingOnAFakeLab(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	lab := kubeconfigFile(t, filepath.Join(dir, "lab"), "default/api-lab:6443/kube:admin",
		"https://api.lab.example.com:6443",
		"default/api-lab:6443/kube:admin")
	kind := kubeconfigFile(t, filepath.Join(dir, "kind"), "kind-lsn-operator-e2e", kindServer, "kind-lsn-operator-e2e")
	for name, env := range map[string]map[string]string{
		"a lab kubeconfig":       {"LSN_E2E": "1", "KIND_CLUSTER": "lsn-operator-e2e", "KUBECONFIG": lab},
		"no KUBECONFIG":          {"LSN_E2E": "1", "KIND_CLUSTER": "lsn-operator-e2e"},
		"no opt-in, kind config": {"KIND_CLUSTER": "lsn-operator-e2e", "KUBECONFIG": kind},
		"the default kubeconfig": {"LSN_E2E": "1", "KIND_CLUSTER": "lsn-operator-e2e",
			"KUBECONFIG": filepath.Join(home, ".kube", "config")},
		"go test ./..., no setup": {},
	} {
		r := &recorder{}
		err := Target(func(k string) string { return env[k] }, home, r.run)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(r.calls) != 0 {
			t.Errorf("%s: ran %v before refusing", name, r.calls)
		}
	}
}

func TestTarget(t *testing.T) {
	home := t.TempDir()
	kind := kubeconfigFile(t, t.TempDir(), "kind-lsn-operator-e2e", kindServer, "kind-lsn-operator-e2e")
	env := map[string]string{"LSN_E2E": "1", "KIND_CLUSTER": "lsn-operator-e2e", "KUBECONFIG": kind}
	getenv := func(k string) string { return env[k] }
	kindOut := "apiVersion: v1\nkind: Config\nclusters:\n- name: kind-lsn-operator-e2e\n  cluster:\n    server: " +
		kindServer + "\n"
	cases := map[string]struct {
		r       recorder
		refusal string
	}{
		"a kind cluster with kind nodes": {recorder{kind: kindOut, nodes: "kind://podman/x/n1\n", names: "n1\n"}, ""},
		"kind does not know the cluster": {recorder{err: errors.New("no cluster")}, "kind does not give the kubeconfig"},
		"kind gives another server": {recorder{kind: strings.ReplaceAll(kindOut, "41234", "40000"), nodes: "kind://x\n",
			names: "n1\n"}, "another server"},
		"a node of a cloud": {recorder{kind: kindOut, nodes: "kind://x\naws:///eu-west-3a/i-0\n", names: "a\nb\n"},
			"not a kind:// one"},
		"a node with no providerID": {recorder{kind: kindOut, nodes: "kind://x\n", names: "a\nb\n"},
			"2 nodes of the cluster, 1"},
		"no node": {recorder{kind: kindOut}, "lists no node"},
	}
	for name, tc := range cases {
		r := tc.r
		err := Target(getenv, home, r.run)
		// Every kubectl call names the context that KindContext checked (lsn-security's nit on 816141b), and the
		// accepted target was read through both of them.
		kubectlCalls := 0
		for _, call := range r.calls {
			if !strings.HasPrefix(call, "kubectl ") {
				continue
			}
			kubectlCalls++
			if !strings.HasPrefix(call, "kubectl --context kind-lsn-operator-e2e ") {
				t.Errorf("%s: %q does not name the kind context", name, call)
			}
		}
		if tc.refusal == "" && kubectlCalls != 2 {
			t.Errorf("%s: %d kubectl calls, want the two reads of the nodes", name, kubectlCalls)
		}
		switch {
		case tc.refusal == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.refusal != "" && (err == nil || !strings.Contains(err.Error(), tc.refusal)):
			t.Errorf("%s: %v, want %q", name, err, tc.refusal)
		}
	}
}

func TestTeardownAllowed(t *testing.T) {
	ok := func() error { return nil }
	called := false
	never := func() error { called = true; return nil }
	runs := func(v ...string) func() ([]string, error) { return func() ([]string, error) { return v, nil } }
	if err := TeardownAllowed("", never, runs("r1")); err == nil || called {
		t.Errorf("no deploy: %v, target called %v", err, called)
	}
	if err := TeardownAllowed("r1", func() error { return errors.New("not kind") }, runs("r1")); err == nil {
		t.Error("a target refused, yet the teardown is allowed")
	}
	for name, tc := range map[string]struct {
		runs    func() ([]string, error)
		allowed bool
	}{
		"every CRD of this run":   {runs("r1", "r1", "r1", "r1", "r1", "r1"), true},
		"a CRD without the label": {runs("r1", "", "r1"), false},
		"a CRD of another run":    {runs("r1", "r0"), false},
		"no CRD":                  {runs(), false},
		"the CRDs cannot be read": {func() ([]string, error) { return nil, errors.New("forbidden") }, false},
	} {
		err := TeardownAllowed("r1", ok, tc.runs)
		if (err == nil) != tc.allowed {
			t.Errorf("%s: %v, want allowed %v", name, err, tc.allowed)
		}
	}
}

// TestLasuiteCRDs keeps LasuiteCRDs in step with the CRDs that make deploy installs: one missing would escape the
// check of a fresh cluster and the run label, and the teardown would refuse or miss it.
func TestLasuiteCRDs(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRD in config/crd/bases: %v", err)
	}
	want := make([]string, 0, len(files))
	for _, f := range files {
		plural := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "lasuite.startx.fr_"), ".yaml")
		want = append(want, plural+".lasuite.startx.fr")
	}
	if strings.Join(want, ",") != strings.Join(LasuiteCRDs, ",") {
		t.Errorf("LasuiteCRDs is %v, config/crd/bases has %v", LasuiteCRDs, want)
	}
}
