/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 34 of lsn-main (its verdict on 55de9219), the test net: the canary net sees the new secret of W, learned when the pass writes
// it to the Secret of the client (C35-1), masks a Secret read in its unstructured form (C35-2, S-6), and holds one control per form
// (S-5); the lock of W holds the resourceVersion that the pass read, not one read again before the patch (B35-1). Fake data only.
//
// Adopted from lsn-security's reviewer C (zz_revc35_canary_test.go: revc35Leaks, TestRevC35TheNetMasksAnUnstructuredReadOfASecret,
// revc35Admin, revc35W, revc35RunW, TestRevC35TheNetSeesTheNewSecretOfW, target0AdminName, TestRevC35WhatHolds) and reviewer B
// (zz_revb35_wlock_test.go: revb35Admin, TestRevB35AChangeBetweenTheReadAndTheRotateStopsTheWrite). Adapted anchors: the gap specs of
// C now pass on the fold (they failed on 55de9219); TestRevC35WhatHolds gets the forms that it did not hold (std and URL base64 at
// offset 0, URL base64 at offset 2, decimal bytes joined by commas), lsn-main's S-5; the gap specs of C35-3 to C35-9 (v0.12) are not
// adopted.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc35Leaks is the number of leaks that the run recorded.
func revc35Leaks(c *r33Canary) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.leaks)
}

// TestRevC35TheNetMasksAnUnstructuredReadOfASecret: r33Wrap masks a *corev1.Secret and a *corev1.SecretList only. The Suite reads
// Secrets in unstructured form too (madeBySuite for the OpenSearch user Secret, opensearch.go; releaseInfra lists the Secrets of a
// Suite, suite_infra.go): the values read there are the real ones, never canaries, so no sink that they reach is watched.
func TestRevC35TheNetMasksAnUnstructuredReadOfASecret(t *testing.T) {
	for name, read := range map[string]func(ctx context.Context, cl client.Client) (string, error){
		"a get (madeBySuite)": func(ctx context.Context, cl client.Client) (string, error) {
			u := &unstructured.Unstructured{}
			u.SetAPIVersion("v1")
			u.SetKind("Secret")
			if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-src"}, u); err != nil {
				return "", err
			}
			v, _, _ := unstructured.NestedString(u.Object, "data", "password")
			b, err := base64.StdEncoding.DecodeString(v)
			return string(b), err
		},
		"a list (releaseInfra)": func(ctx context.Context, cl client.Client) (string, error) {
			l := &unstructured.UnstructuredList{}
			l.SetAPIVersion("v1")
			l.SetKind("SecretList")
			if err := cl.List(ctx, l, client.InNamespace("lasuite-dev")); err != nil || len(l.Items) != 1 {
				return "", fmt.Errorf("setup: %v, %d items", err, len(l.Items))
			}
			v, _, _ := unstructured.NestedString(l.Items[0].Object, "data", "password")
			b, err := base64.StdEncoding.DecodeString(v)
			return string(b), err
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := r33Start(t)
			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Namespace: "lasuite-dev", Name: "fake-src"}, Data: map[string][]byte{"password": []byte("fake-value")}}).Build())
			ctx := r33Ctx(context.Background())
			value, err := read(ctx, cl)
			if err != nil || value == "" {
				t.Fatalf("setup: %v", err)
			}
			if err := cl.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-other", Name: "fake-cm",
				Annotations: map[string]string{"fake": value}}}); err != nil {
				t.Fatal(err)
			}
			if !revc34Leaked(c, "create *v1.ConfigMap") {
				t.Errorf("%s: the value is not masked (a canary: %v), and its copy into a ConfigMap annotation is not seen", name,
					strings.HasPrefix(value, "fake-canary-"))
			}
		})
	}
}

// revc35Admin is the admin of the master realm with a seeded control on UpdateClient: plant gets the client that the operator sends
// and the credentials of the admin, and returns the client to send, or an error as the answer of Keycloak.
type revc35Admin struct {
	keycloak.Admin
	admin keycloak.AdminPassword
	plant func(ctx context.Context, admin keycloak.AdminPassword, c keycloak.OIDCClient) (keycloak.OIDCClient, error)
}

func (a revc35Admin) UpdateClient(ctx context.Context, realm string, c keycloak.OIDCClient) error {
	c, err := a.plant(ctx, a.admin, c)
	if err != nil {
		return err
	}
	return a.Admin.UpdateClient(ctx, realm, c)
}

// revc35W is one bootstrap of the client lsn-operator-dev on a Keycloak that the operator runs, through the net (r33Wrap, r33Ctx,
// r33Rec): a client tagged dev that works with the secret fake-old, no record of this target, so the pass updates it under W.
type revc35W struct {
	c         *r33Canary
	base      client.Client
	f         *keycloak.Fake
	why, note string
	err       error
}

// stored is the secret that the Secret of the client holds after the pass, read past the net.
func (w *revc35W) stored(t *testing.T) string {
	t.Helper()
	s := &corev1.Secret{}
	if err := w.base.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")},
		s); err != nil {
		t.Fatal(err)
	}
	return string(s.Data[keyClientSecret])
}

func revc35RunW(t *testing.T, plant func(ctx context.Context, admin keycloak.AdminPassword,
	c keycloak.OIDCClient) (keycloak.OIDCClient, error)) *revc35W {
	t.Helper()
	c := r33Start(t)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationBootstrapped: "fake-other"}},
			Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake-old")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake-admin-pw")}}).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-admin")
	if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, ServiceAccountsEnabled: true, Secret: "fake-old",
		Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: r33Wrap(base), Scheme: scheme, Recorder: r33Rec(events.NewFakeRecorder(64))}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		switch v := cr.(type) {
		case keycloak.AdminPassword:
			return revc35Admin{Admin: f, admin: v, plant: plant}, nil
		case keycloak.ClientCredentials:
			return r34m3Own{Admin: f, f: f, cr: v}, nil
		}
		return nil, fmt.Errorf("unexpected credentials %T", cr)
	}
	w := &revc35W{c: c, base: base, f: f}
	w.why, w.note, w.err = r.bootstrapOperatorClient(r33Ctx(context.Background()), sp, target)
	return w
}

// TestRevC35TheNetSeesTheNewSecretOfW: the new random secret of W (rotateClientSecret, infra.Password) is made in the pass and never
// read from a Secret before it is sent: it is no canary, so a log line or a reason that holds it is not seen, while a canary next to
// it (the password of the admin) is. Two seeded controls: the client that the operator sends logged at V(1); the answer of Keycloak
// that echoes it, which keycloakText puts into the reason (IdentityReady).
func TestRevC35TheNetSeesTheNewSecretOfW(t *testing.T) {
	t.Run("a log line", func(t *testing.T) {
		w := revc35RunW(t, func(ctx context.Context, admin keycloak.AdminPassword, c keycloak.OIDCClient) (keycloak.OIDCClient, error) {
			logf.FromContext(ctx).V(1).Info("fake: the admin", "password", admin.Password)
			logf.FromContext(ctx).V(1).Info("fake: the client that the operator sends", "client", c)
			return c, nil
		})
		if w.err != nil || w.why != "" {
			t.Fatalf("setup: err %v why %q", w.err, w.why)
		}
		stored := w.stored(t)
		var line string
		for _, l := range strings.Split(w.c.logs.String(), "\n") {
			if strings.Contains(l, "the client that the operator sends") {
				line = l
			}
		}
		if stored == "fake-old" || stored == "" || !strings.Contains(line, stored) {
			t.Fatalf("setup: the new secret of W is not in the log line")
		}
		w.c.scan("the log", w.c.logs.String(), nil)
		if !revc34Leaked(w.c, "the log holds fake-canary-"+target0AdminName()) {
			t.Fatalf("control: the password of the admin in the log is not seen: %v", w.c.leaks)
		}
		n := revc35Leaks(w.c)
		w.c.scan("the log line of the client", line, nil)
		if revc35Leaks(w.c) == n {
			t.Errorf("the log line that holds the new secret of W (%d bytes) is not seen by the net", len(stored))
		}
	})
	t.Run("the reason", func(t *testing.T) {
		w := revc35RunW(t, func(_ context.Context, _ keycloak.AdminPassword, c keycloak.OIDCClient) (keycloak.OIDCClient, error) {
			return c, fmt.Errorf("fake: an answer that echoes the representation: %+v", c)
		})
		stored := w.stored(t)
		if w.err != nil || stored == "fake-old" || !strings.Contains(w.why, stored) {
			t.Fatalf("setup: err %v, the new secret of W in the reason: %v", w.err, strings.Contains(w.why, stored))
		}
		w.c.scan("the reason", w.why, nil)
		if !revc34Leaked(w.c, "the reason") {
			t.Errorf("a reason (IdentityReady) that holds the new secret of W is not seen by the net")
		}
	})
}

// target0AdminName is the name of the initial admin Secret of the platform dev, as the canaries name it.
func target0AdminName() string {
	return identity.InitialAdminSecretName("dev") + "-password-"
}

// TestRevC35WhatHolds: forms and sinks that the net sees (must pass): base64 at the 3 alignments in a longer log line, std and URL;
// a []byte and a struct with a []byte as log values; %v of the bytes; binaryData after a prefix; an unstructured Secret applied with
// stringData; the metadata of a Secret written in its PartialObjectMetadata form; the body of a raw patch of a ConfigMap; the related
// object of an event; a JSON-escaped copy.
func TestRevC35WhatHolds(t *testing.T) {
	type holder struct{ B []byte }
	cases := map[string]func(t *testing.T, cl client.WithWatch, ctx context.Context, v []byte) string{
		"std base64, offset 1": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.StdEncoding.EncodeToString(append([]byte("x"), v...)))
			return "the log"
		},
		"std base64, offset 2": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.StdEncoding.EncodeToString(append([]byte("xy"), v...)))
			return "the log"
		},
		"URL base64, offset 1": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.URLEncoding.EncodeToString(append([]byte("x"), v...)))
			return "the log"
		},
		// Added (S-5 of lsn-main's verdict on 55de9219: one control per form).
		"std base64, offset 0": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.StdEncoding.EncodeToString(v))
			return "the log"
		},
		"URL base64, offset 0": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.RawURLEncoding.EncodeToString(v))
			return "the log"
		},
		"URL base64, offset 2": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", base64.RawURLEncoding.EncodeToString(append([]byte("xy"), v...)))
			return "the log"
		},
		"decimal bytes, comma": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			nums := make([]string, 0, len(v))
			for _, b := range v {
				nums = append(nums, strconv.Itoa(int(b)))
			}
			logf.FromContext(ctx).Info("fake", "x", "["+strings.Join(nums, ",")+"]")
			return "the log"
		},
		"a []byte value": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", v)
			return "the log"
		},
		"a struct with a []byte": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info("fake", "x", holder{B: v})
			return "the log"
		},
		"%v of the bytes": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			logf.FromContext(ctx).Info(fmt.Sprintf("fake %v", v))
			return "the log"
		},
		"JSON escaped": func(_ *testing.T, _ client.WithWatch, ctx context.Context, v []byte) string {
			raw, _ := json.Marshal(map[string]string{"x": string(v) + "\"<&>"})
			logf.FromContext(ctx).Info("fake", "x", string(raw))
			return "the log"
		},
		"binaryData after a prefix": func(t *testing.T, cl client.WithWatch, ctx context.Context, v []byte) string {
			if err := cl.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm"},
				BinaryData: map[string][]byte{"x": append([]byte("xy"), v...)}}); err != nil {
				t.Fatal(err)
			}
			return "create *v1.ConfigMap"
		},
		"an unstructured Secret applied with stringData": func(t *testing.T, cl client.WithWatch, ctx context.Context, v []byte) string {
			u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{
				"namespace": "lasuite-other", "name": "fake-applied"}, "stringData": map[string]any{"x": string(v)}}}
			_ = cl.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner("fake"), client.ForceOwnership)
			return "apply (unstructured) Secret lasuite-other/fake-applied stringData x"
		},
		"the metadata of a Secret as PartialObjectMetadata": func(_ *testing.T, cl client.WithWatch, ctx context.Context, v []byte) string {
			p := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
				ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-src", Annotations: map[string]string{"fake": string(v)}}}
			_ = cl.Patch(ctx, p, client.Merge)
			return "patch (unstructured) Secret lasuite-dev/fake-src metadata"
		},
		"the body of a raw patch of a ConfigMap": func(t *testing.T, cl client.WithWatch, ctx context.Context, v []byte) string {
			if err := cl.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm2"}}); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]any{"data": map[string]any{"x": string(v)}})
			if err := cl.Patch(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm2"}},
				client.RawPatch(types.MergePatchType, raw)); err != nil {
				t.Fatal(err)
			}
			return "patch body *v1.ConfigMap"
		},
		"the related object of an event": func(_ *testing.T, _ client.WithWatch, _ context.Context, v []byte) string {
			r33Rec(events.NewFakeRecorder(4)).Eventf(&corev1.ConfigMap{}, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
				Labels: map[string]string{"fake": string(v)}}}, corev1.EventTypeNormal, "Fake", "Fake", "fake")
			return "event object 1"
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			c, cl, ctx, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
			where := run(t, cl, ctx, s.Data["password"])
			c.scan("the log", c.logs.String(), nil)
			if !revc34Leaked(c, where) {
				t.Errorf("%s: not seen (want a leak at %q): %v", name, where, c.leaks)
			}
		})
	}
}

type revb35Admin struct {
	keycloak.Admin
	hook func()
}

func (a revb35Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if a.hook != nil {
		a.hook()
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func TestRevB35AChangeBetweenTheReadAndTheRotateStopsTheWrite(t *testing.T) {
	for _, external := range []bool{true, false} {
		for _, stop := range []string{"deleted", ""} {
			for _, change := range []string{"refused", "data"} {
				at := fmt.Sprintf("external %v, client %q, change %s", external, stop, change)
				x := r34m3New(t, r34m3World{external: external, stop: stop, ann: map[string]string{annotationBootstrapped: "fake-other"}})
				inner := x.r.NewKeycloakAdmin
				done := false
				x.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
					a, err := inner(cfg, cr)
					if _, ok := cr.(keycloak.AdminPassword); err != nil || !ok {
						return a, err
					}
					return revb35Admin{Admin: a, hook: func() {
						if done {
							return
						}
						done = true
						s := x.creds(t)
						if change == "refused" {
							s.Annotations[annotationClientRefused] = x.target.marker
						} else {
							s.Data[keyClientSecret] = []byte("fake-other-writer")
						}
						if err := x.c.Update(context.Background(), s); err != nil {
							t.Fatal(err)
						}
					}}, nil
				}
				_, _, err := x.pass(t)
				if !done {
					t.Fatalf("%s: the hook did not run", at)
				}
				if err == nil || x.writes() != 0 {
					t.Errorf("%s: a change of the Secret after the read of the pass: err %v, %d writes, log %v", at, err, x.writes(),
						redactR34(*x.log, string(x.creds(t).Data[keyClientSecret])))
				}
				if c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); stop == "" && (c == nil || c.Secret != "fake-old") {
					t.Errorf("%s: the client was changed", at)
				}
			}
		}
	}
}

// r35LogRule lists what writes past the logger of the context of the pass in one source file (S-2 of lsn-main's verdict on 55de9219,
// C35-5 of lsn-security's R11): the global logger (Log of controller-runtime or of its log package), FromContext or LoggerFrom of a
// context with no logger (context.Background, context.TODO, nil), fmt.Print*, fmt.Fprint* to os.Stdout or os.Stderr, os.Stdout and
// os.Stderr themselves, the builtins print and println, and the packages log and klog.
//
// Widened (R2 of lsn-main's round 35): any call of context.Background or context.TODO outside r35ContextAllowed (a context derived
// from one, such as context.WithCancel(context.Background()), falls back to the global logger too), and the package log/slog.
func r35LogRule(fset *token.FileSet, af *ast.File) []string {
	var out []string
	at := func(n ast.Node, what string) { out = append(out, fset.Position(n.Pos()).String()+": "+what) }
	names := r35Imports(af, at)
	file := filepath.Base(fset.Position(af.Pos()).Filename)
	for _, decl := range af.Decls {
		fn := ""
		if fd, ok := decl.(*ast.FuncDecl); ok {
			fn = fd.Name.Name
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if what := r35Selector(names, x); what != "" {
					at(x, what)
				}
			case *ast.CallExpr:
				if what := r35Call(names, x); what != "" {
					at(x, what)
				}
				if r35NoLogger(names, x) && !r35ContextAllowed[file+":"+fn] {
					at(x, "a context with no logger outside the allow-list ("+file+":"+fn+")")
				}
			}
			return true
		})
	}
	return out
}

// r35ContextAllowed are the functions, file:name, that may make a context with no logger: the field indexer at the setup of the app
// reconcilers (no pass, no log), and the close of a PostgreSQL connection of a check that logs nothing.
var r35ContextAllowed = map[string]bool{"app_reconciler.go:setup": true, "pgcheck.go:PostgreSQLLogin": true}

// r35Imports maps the local name of each import of af to its path, and reports the packages log and k8s.io/klog.
func r35Imports(af *ast.File, at func(ast.Node, string)) map[string]string {
	names := map[string]string{}
	for _, imp := range af.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		name := filepath.Base(path)
		switch path {
		case "sigs.k8s.io/controller-runtime":
			name = "controllerruntime"
		case "k8s.io/klog/v2":
			name = "klog"
		case "log", "k8s.io/klog", "log/slog":
			at(imp, "the package "+path)
		}
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = path
	}
	return names
}

// r35LogPkg says whether the local name id is controller-runtime or its log package.
func r35LogPkg(names map[string]string, id string) bool {
	p := names[id]
	return p == "sigs.k8s.io/controller-runtime" || p == "sigs.k8s.io/controller-runtime/pkg/log"
}

// r35Selector is what a selector of af writes past the logger of the pass, or "".
func r35Selector(names map[string]string, x *ast.SelectorExpr) string {
	id, ok := x.X.(*ast.Ident)
	if !ok {
		return ""
	}
	switch p := names[id.Name]; {
	case r35LogPkg(names, id.Name) && x.Sel.Name == "Log":
		return "the global logger " + id.Name + ".Log"
	case p == "os" && (x.Sel.Name == "Stdout" || x.Sel.Name == "Stderr"):
		return "os." + x.Sel.Name
	case p == "fmt" && strings.HasPrefix(x.Sel.Name, "Print"):
		return "fmt." + x.Sel.Name
	case p == "k8s.io/klog/v2" || p == "k8s.io/klog":
		return "klog." + x.Sel.Name
	case p == "log" || p == "log/slog":
		return p + "." + x.Sel.Name
	}
	return ""
}

// r35Call is what a call of af writes past the logger of the pass (a builtin print, or the logger of a context with no logger), or "".
func r35Call(names map[string]string, x *ast.CallExpr) string {
	if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "print" || id.Name == "println") {
		return "the builtin " + id.Name
	}
	sel, ok := x.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "FromContext" && sel.Sel.Name != "LoggerFrom" || len(x.Args) == 0 || !r35NoLogger(names, x.Args[0]) {
		return ""
	}
	if id, ok := sel.X.(*ast.Ident); ok && r35LogPkg(names, id.Name) {
		return id.Name + "." + sel.Sel.Name + " of a context with no logger"
	}
	return ""
}

// r35NoLogger says whether e is a context with no logger: nil, context.Background() or context.TODO().
func r35NoLogger(names map[string]string, e ast.Expr) bool {
	if id, ok := e.(*ast.Ident); ok && id.Name == "nil" {
		return true
	}
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && names[id.Name] == "context" && (sel.Sel.Name == "Background" || sel.Sel.Name == "TODO")
}

// TestR35NothingWritesPastTheLoggerOfThePass (S-2): the rule of r35LogRule holds in every non-test file of internal/controller,
// internal/identity, internal/keycloak and internal/access; the control: each form that it forbids, in an in-memory source, is
// found.
func TestR35NothingWritesPastTheLoggerOfThePass(t *testing.T) {
	controls := map[string]string{
		"logf.Log":                `logf.Log.Info("fake")`,
		"FromContext(Background)": `logf.FromContext(context.Background()).Info("fake")`,
		"FromContext(TODO)":       `logf.FromContext(context.TODO()).Info("fake")`,
		"FromContext(nil)":        `logf.FromContext(nil).Info("fake")`,
		"ctrl.LoggerFrom(TODO)":   `ctrl.LoggerFrom(context.TODO()).Info("fake")`,
		"ctrl.Log":                `ctrl.Log.Info("fake")`,
		"fmt.Println":             `fmt.Println("fake")`,
		"fmt.Fprintln(os.Stderr)": `fmt.Fprintln(os.Stderr, "fake")`,
		"println":                 `println("fake")`,
		"klog":                    `klog.Info("fake")`,
		"log":                     `log.Print("fake")`,
		"a derived context":       `logf.FromContext(context.WithoutCancel(context.Background())).Info("fake")`,
		"slog":                    `slog.Info("fake")`,
	}
	for name, stmt := range controls {
		src := "package fake\n\nimport (\n\t\"context\"\n\t\"fmt\"\n\t\"log\"\n\t\"os\"\n\n\t\"k8s.io/klog/v2\"\n\tctrl \"sigs.k8s.io/controller-runtime\"\n" +
			"\tlogf \"sigs.k8s.io/controller-runtime/pkg/log\"\n\t\"log/slog\"\n)\n\nvar _, _, _, _, _, _, _ = context.TODO, fmt.Sprint, log.Print, os.Exit, klog.Info, ctrl.Log, slog.Info\n" +
			"var _ = logf.FromContext\n\nfunc fake() { " + stmt + " }\n"
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, "fake.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, f := range r35LogRule(fset, af) {
			if strings.HasPrefix(f, fmt.Sprintf("fake.go:%d:", strings.Count(src[:strings.Index(src, "func fake()")], "\n")+1)) {
				found++
			}
		}
		if found == 0 {
			t.Errorf("control %s: not found by the rule: %v", name, r35LogRule(fset, af))
		}
	}
	checked := 0
	for _, dir := range []string{".", "../identity", "../keycloak", "../access", "../infra", "../apply"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			af, err := parser.ParseFile(fset, f, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			for _, found := range r35LogRule(fset, af) {
				t.Errorf("%s: log through the logger of the context of the pass", found)
			}
		}
	}
	if checked < 30 {
		t.Errorf("setup: %d files read", checked)
	}
}

// TestR35EverySinkSeesASeededLeak (S-5 of lsn-main's verdict on 55de9219, C35-6 of lsn-security's R11): one seeded leak per sink of
// r33Wrap that had no control: an update, a patch of the object, a status update, a status patch, the object sent by a create of a
// subresource; and the error of a full platform pass. Each is seen.
func TestR35EverySinkSeesASeededLeak(t *testing.T) {
	sinks := map[string]func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string{
		"an update": func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string {
			cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm"}}
			if err := cl.Create(ctx, cm); err != nil {
				t.Fatal(err)
			}
			cm.Annotations = map[string]string{"fake": v}
			if err := cl.Update(ctx, cm); err != nil {
				t.Fatal(err)
			}
			return "update *v1.ConfigMap"
		},
		"a patch of the object": func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string {
			cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm"}}
			if err := cl.Create(ctx, cm); err != nil {
				t.Fatal(err)
			}
			orig := cm.DeepCopy()
			cm.Labels = map[string]string{"fake": "x"}
			cm.Data = map[string]string{"x": v}
			if err := cl.Patch(ctx, cm, client.MergeFrom(orig)); err != nil {
				t.Fatal(err)
			}
			return "patch *v1.ConfigMap"
		},
		"a status update": func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-pod"}}
			if err := cl.Create(ctx, pod); err != nil {
				t.Fatal(err)
			}
			pod.Status.Message = v
			_ = cl.Status().Update(ctx, pod)
			return "update/status *v1.Pod"
		},
		"a status patch": func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-pod"}}
			if err := cl.Create(ctx, pod); err != nil {
				t.Fatal(err)
			}
			orig := pod.DeepCopy()
			pod.Status.Message = v
			_ = cl.Status().Patch(ctx, pod, client.MergeFrom(orig))
			return "patch/status *v1.Pod"
		},
		"the object of a create of a subresource": func(t *testing.T, cl client.WithWatch, ctx context.Context, v string) string {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-pod"}}
			if err := cl.Create(ctx, pod); err != nil {
				t.Fatal(err)
			}
			_ = cl.SubResource("binding").Create(ctx, pod, &corev1.Binding{ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{"fake": v}}, Target: corev1.ObjectReference{Name: "fake-node"}})
			return "create/binding body *v1.Binding"
		},
	}
	for name, sink := range sinks {
		t.Run(name, func(t *testing.T) {
			c := r33Start(t)
			scheme := runtime.NewScheme()
			if err := corev1.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Namespace: "lasuite-dev", Name: "fake-src"}, Data: map[string][]byte{"password": []byte("fake-value")}}).
				WithStatusSubresource(&corev1.Pod{}).Build())
			ctx := r33Ctx(context.Background())
			s := &corev1.Secret{}
			if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-src"}, s); err != nil {
				t.Fatal(err)
			}
			where := sink(t, cl, ctx, string(s.Data["password"]))
			if !revc34Leaked(c, where) {
				t.Errorf("%s: not seen (want a leak at %q): %v", name, where, c.leaks)
			}
		})
	}
	t.Run("the error of a platform pass", func(t *testing.T) {
		c := r33Start(t)
		seed := func(next client.WithWatch) client.WithWatch {
			return interceptor.NewClient(next, interceptor.Funcs{Apply: func(ctx context.Context, cl client.WithWatch,
				obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				raw, err := json.Marshal(obj)
				u := &unstructured.Unstructured{}
				if err == nil && json.Unmarshal(raw, &u.Object) == nil && u.GetKind() == "Keycloak" {
					s := &corev1.Secret{}
					if cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-db"}, s) == nil {
						return fmt.Errorf("fake: an error that holds %s", s.Data["password"])
					}
				}
				return cl.Apply(ctx, obj, opts...)
			}})
		}
		r34World(t, "external", lasuitev1alpha1.PlatformKubernetes, seed)
		if !revc34Leaked(c, "the error of a platform pass") {
			t.Errorf("the error of a platform pass that holds the password of the database is not seen: %v", c.leaks)
		}
	})
}
