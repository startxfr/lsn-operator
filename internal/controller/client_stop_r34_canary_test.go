/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// M5, M6, M8 and C34-6 of lsn-main's verdict on 6270e979 (the canary net of round 33): the global logger is out of the controllers, a
// status write and every part of an event are seen, and every harness of the canary spec is wired to the net. Fake data only.

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// TestR34NoGlobalLoggerInTheControllers (M5): the controllers log through the logger of the context of the pass (logf.FromContext,
// ctrl.LoggerFrom), which the canary spec records at every level; the global one (Log of controller-runtime or of its log package)
// would write past it.
func TestR34NoGlobalLoggerInTheControllers(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	logPkgs := map[string]bool{"sigs.k8s.io/controller-runtime": true, "sigs.k8s.io/controller-runtime/pkg/log": true}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, imp := range af.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !logPkgs[path] {
				continue
			}
			name := filepath.Base(path)
			if path == "sigs.k8s.io/controller-runtime" {
				name = "controllerruntime"
			}
			if imp.Name != nil {
				name = imp.Name.Name
			}
			names[name] = true
		}
		checked++
		ast.Inspect(af, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && names[id.Name] && sel.Sel.Name == "Log" {
				t.Errorf("%s: the global logger %s.Log: log through the logger of the context", fset.Position(sel.Pos()), id.Name)
			}
			return true
		})
	}
	if checked < 20 {
		t.Errorf("setup: %d files read", checked)
	}
}

// TestR34TheNetSeesAStatusAndEveryPartOfAnEvent (M6, M8, the controls): a status written through the net, and an event whose canary is
// only in its action, its related object, the object it regards, or its note, are each seen.
func TestR34TheNetSeesAStatusAndEveryPartOfAnEvent(t *testing.T) {
	c := r33Start(t)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: "fake-src"}, Data: map[string][]byte{"password": []byte("fake-value")}}).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build())
	ctx := r33Ctx(context.Background())
	s := &corev1.Secret{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-src"}, s); err != nil {
		t.Fatal(err)
	}
	value := string(s.Data["password"])
	cur := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKey{Name: "dev"}, cur); err != nil {
		t.Fatal(err)
	}
	cur.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Reason: value}}
	if err := cl.Status().Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	rec := r33Rec(events.NewFakeRecorder(8))
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "fake-cm", Annotations: map[string]string{"fake": value}}}
	rec.Eventf(sp, nil, corev1.EventTypeNormal, "Fake", value, "fake")
	rec.Eventf(sp, other, corev1.EventTypeNormal, "Fake", "Reconcile", "fake")
	rec.Eventf(other, nil, corev1.EventTypeNormal, "Fake", "Reconcile", "fake")
	rec.Eventf(sp, nil, corev1.EventTypeNormal, "Fake", "Reconcile", "%s", value)
	want := map[string]int{"update/status": 1, "event object 1": 1, "event object 0": 1, "event holds": 2}
	for prefix, n := range want {
		got := 0
		for _, l := range c.leaks {
			if strings.HasPrefix(l, prefix) {
				got++
			}
		}
		if got < n {
			t.Errorf("the net sees %d leaks into %q, want %d: %v", got, prefix, n, c.leaks)
		}
	}
}

// TestR34EveryCanaryHarnessIsWired (C34-6): each harness of the canary spec reads its Secrets through the net, writes through it, logs
// into its recorder and sends its events and statuses through it: a harness left unwrapped, or with a context that does not record,
// fails here, where the canary spec alone would still pass.
func TestR34EveryCanaryHarnessIsWired(t *testing.T) {
	c := r33Start(t)
	type count struct{ reads, writes, statuses, events, logs int }
	now := func() count {
		c.mu.Lock()
		defer c.mu.Unlock()
		return count{c.reads, c.writes, c.statuses, c.events, c.logs.Len()}
	}
	check := func(name string, run func(), reads, writes, statuses, evs, logs bool) {
		before := now()
		run()
		after := now()
		for what, w := range map[string]struct {
			want bool
			got  bool
		}{"read": {reads, after.reads > before.reads}, "write": {writes, after.writes > before.writes},
			"status": {statuses, after.statuses > before.statuses}, "event": {evs, after.events > before.events},
			"log": {logs, after.logs > before.logs}} {
			if w.want && !w.got {
				t.Errorf("%s: no %s through the net: the harness is not wired", name, what)
			}
		}
	}
	check("tag30PassAll, no answer", func() { tag30PassAll(t, false, "", tag30States["no answer"]) }, true, false, false, false, true)
	check("tag30PassAll, a step that runs", func() { tag30PassAll(t, false, "", tag30States["a step that runs"]) },
		true, true, false, true, true)
	check("revc29Reconcile, the record gate", func() { revc29Reconcile(t, false, "", tag30States["the record gate"]) },
		true, true, true, false, false)
	check("revB31Pass, a refused pass", func() {
		revB31Pass(t, "dev", "lasuite-dev", revB31World{bootstrapped: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()})
	}, true, true, false, false, false)
	check("the backup world", func() { r33BackupWorld(t, map[string][]byte{infra.KeySecretAccessKey: []byte("fake-secret-key")}) },
		true, false, false, false, false)
	check("the P1b world", func() {
		w := newP1bWorld(t, p1bOwn, false)
		var sent []string
		r := w.suiteReconciler(&sent, r33Rec(events.NewFakeRecorder(64)))
		_, _ = r.Reconcile(r33Ctx(context.Background()), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	}, true, true, true, false, false) // the pass of its own platform logs nothing; its context is r33Ctx above
	// Added (S-5 of lsn-main's verdict on 55de9219): the full platform world.
	check("r34World, managed", func() { r34World(t, "managed", lasuitev1alpha1.PlatformKubernetes, nil) },
		true, true, true, false, true)
}

// r34World is one full SuitePlatform world of the canary spec (M7 of lsn-main's verdict on 6270e979): a managed Keycloak whose database
// is managed (CloudNativePG), a CloudNativePG cluster of reference, or external, on Kubernetes or OpenShift, with a managed OpenSearch
// that a Suite with Messages needs. Four passes of Reconcile run through the net (r33Wrap, r33Ctx, r33Rec); between them the test plays
// CloudNativePG on the base client (its writes are not the operator's). seed, when set, wraps the client of the reconciler outside the
// net (the controls). It returns the kinds that the passes applied or created.
func r34World(t *testing.T, db string, det lasuitev1alpha1.PlatformType, seed func(client.WithWatch) client.WithWatch) map[string]int {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme, networkingv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	var database *lasuitev1alpha1.KeycloakDatabase
	switch db {
	case "external":
		database = &lasuitev1alpha1.KeycloakDatabase{External: &lasuitev1alpha1.ExternalPostgreSQL{Host: "pg.example.org",
			Database: "keycloak", CredentialsSecretRef: corev1.LocalObjectReference{Name: "fake-db"}}}
	case "ref":
		database = &lasuitev1alpha1.KeycloakDatabase{CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "fake-pg",
			Namespace: "fake-db-ns"}}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Hostname: "auth.example.org", Database: database}},
			Components: []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentOpenSearch, Managed: true,
				Provider: "opensearch-operator"}}}}
	refc := &unstructured.Unstructured{}
	refc.SetGroupVersionKind(infra.CNPGCluster)
	refc.SetNamespace("fake-db-ns")
	refc.SetName("fake-pg")
	refc.Object["spec"] = map[string]any{"managed": map[string]any{"roles": []any{}}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Namespace: "fake-team", Name: "fake-suite"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "dev"}, Apps: lasuitev1alpha1.SuiteApps{
			Messages: &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}}}
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, refc,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lasuite-dev", Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "dev"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fake-db-ns"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-db"},
			Data: map[string][]byte{"username": []byte("fake-db"), "password": []byte("fake-db-pw")}}).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	kinds := map[string]int{}
	var mu sync.Mutex
	count := func(obj any) {
		raw, _ := json.Marshal(obj)
		var h struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(raw, &h)
		if h.Kind == "" {
			h.Kind = fmt.Sprintf("%T", obj)
		}
		mu.Lock()
		kinds[h.Kind]++
		mu.Unlock()
	}
	cl := interceptor.NewClient(r33Wrap(base), interceptor.Funcs{
		Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			count(obj)
			return c.Apply(ctx, obj, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			count(obj)
			return c.Create(ctx, obj, opts...)
		},
	})
	if seed != nil {
		cl = seed(cl)
	}
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(det),
		Providers: platform.StaticProviders{"cnpg": true, "opensearch-operator": true}, Recorder: r33Rec(events.NewFakeRecorder(64)),
		Identity: revAIdentity{asked: &[]string{}},
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return r33Learn(keycloak.NewFake(), "lasuite-dev", identity.OperatorClientSecretName("dev")), nil
		},
		PostgreSQLLogin: func(context.Context, infra.PostgreSQLTarget) error { return nil },
		S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: true}, nil
		},
		RouteProbe: func(context.Context, string, string, []byte) error { return nil }}
	ctx := r33Ctx(context.Background())
	for range 4 {
		if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "dev"}}); err != nil {
			r33CanaryRun.scan("the error of a platform pass", err.Error(), nil)
		}
		r34PlayCNPG(t, base)
	}
	return kinds
}

// r34PlayCNPG plays CloudNativePG on the base client: the clusters ready with every role of their spec reconciled, the databases
// applied, and the app and CA Secrets of the managed cluster of Keycloak.
func r34PlayCNPG(t *testing.T, base client.Client) {
	t.Helper()
	ctx := context.Background()
	for _, gvk := range []schema.GroupVersionKind{infra.CNPGCluster, infra.CNPGDatabase} {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		if err := base.List(ctx, list); err != nil {
			continue
		}
		for i := range list.Items {
			u := &list.Items[i]
			status := map[string]any{"applied": true}
			if gvk == infra.CNPGCluster {
				var done []any
				roles, _, _ := unstructured.NestedSlice(u.Object, "spec", "managed", "roles")
				for _, role := range roles {
					if m, ok := role.(map[string]any); ok {
						done = append(done, m["name"])
					}
				}
				status = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
					"managedRolesStatus": map[string]any{"byStatus": map[string]any{"reconciled": done}}}
			}
			u.Object["status"] = status
			if err := base.Update(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, data := range map[string]map[string][]byte{
		"dev-keycloak-db-app": {"username": []byte("keycloak"), "password": []byte("fake-app-pw")},
		"dev-keycloak-db-ca":  {"ca.crt": []byte("fake-ca")},
	} {
		_ = base.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: name}, Data: data})
	}
}

// TestR34NoCanaryLeavesTheFullPlatformReconcile (M7): the full SuitePlatform Reconcile, every database and platform, through the net:
// no canary in any object that it writes (the Keycloak resource, CloudNativePG, OpenSearch, Routes, Ingresses, NetworkPolicies,
// ConfigMaps, Services), its status, its events, its log or its errors, past the Secrets that r33CanaryAllowed names. The control: the
// passes write those kinds, so the net looks at them.
func TestR34NoCanaryLeavesTheFullPlatformReconcile(t *testing.T) {
	c := r33Start(t)
	all := map[string]int{}
	for _, db := range []string{"managed", "ref", "external"} {
		for _, det := range []lasuitev1alpha1.PlatformType{lasuitev1alpha1.PlatformKubernetes, lasuitev1alpha1.PlatformOpenShift} {
			for k, n := range r34World(t, db, det, nil) {
				all[k] += n
			}
		}
	}
	c.scan("the log of the operator", c.logs.String(), nil)
	for _, kind := range []string{"Keycloak", "Cluster", "Database", "OpenSearchCluster", "Route", "Ingress", "NetworkPolicy", "ConfigMap",
		"Service"} {
		if all[kind] == 0 {
			t.Errorf("control: no pass wrote a %s, so the net never looked at one (written: %v)", kind, all)
		}
	}
	if len(c.source) < 2 {
		t.Errorf("setup: %d canaries", len(c.source))
	}
	sort.Strings(c.leaks)
	for _, l := range c.leaks {
		t.Errorf("a canary left the platform reconciler: %s", l)
	}
	t.Logf("%d canaries; written %v", len(c.source), all)
}

// TestR34TheFullPlatformNetSeesTheDatabasePassword (M7, the seeded control, R2's MC-d): a client that puts the password of the database
// that the pass reads into an annotation of the Keycloak resource that it applies is seen by the net, on every database.
func TestR34TheFullPlatformNetSeesTheDatabasePassword(t *testing.T) {
	for _, db := range []string{"managed", "external"} {
		c := r33Start(t)
		seed := func(next client.WithWatch) client.WithWatch {
			return interceptor.NewClient(next, interceptor.Funcs{Apply: func(ctx context.Context, cl client.WithWatch,
				obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				raw, err := json.Marshal(obj)
				u := &unstructured.Unstructured{}
				if err == nil && json.Unmarshal(raw, &u.Object) == nil && u.GetKind() == "Keycloak" {
					name := map[string]string{"managed": "dev-keycloak-db-app", "external": "fake-db"}[db]
					s := &corev1.Secret{}
					if cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: name}, s) == nil {
						u.SetAnnotations(map[string]string{"fake.example.org/db": string(s.Data["password"])})
						return cl.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), opts...)
					}
				}
				return cl.Apply(ctx, obj, opts...)
			}})
		}
		r34World(t, db, lasuitev1alpha1.PlatformKubernetes, seed)
		found := false
		for _, l := range c.leaks {
			found = found || strings.Contains(l, "apply") && strings.Contains(l, "password")
		}
		if !found {
			t.Errorf("%s: the password of the database in an annotation of the Keycloak resource is not seen: %v", db, c.leaks)
		}
	}
}
