/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// P1b (v0.11.4, user decision via lsn-main; requirements of lsn-security adopted by lsn-main): no read or write in a namespace whose
// live label LabelPlatform does not name the platform, at the three entry points that P1 left open: the pass of a Suite, the delete
// of a Suite, the CloudNativePG reference of a platform. In the shape of the probe of reviewer RC: a real conflicting platform, the
// owner's Secrets in the taken namespace, a fixed order of cases, non-nil Providers and Identity. Each case stops by its assertions
// (no object of the taken namespace read, listed or written; no login to an endpoint; no copy into a Secret of the team), and each
// has a positive control that proves the net sees those touches. Fake data only (example.org, fake-*).

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

const p1bTaken = "lasuite-fake-taken"

// p1bCase is how the taken namespace looks to the operator.
type p1bCase struct {
	name     string
	label    string // the value of LabelPlatform; "" with labelled false: no label
	labelled bool
	missing  bool  // the namespace does not exist
	readErr  error // the read of the namespace fails with this
	conflict bool  // the platform reports NamespaceConflict (the second trigger)
	refused  bool  // the platform is Degraded with NamespaceRefused: it cannot label its namespace
	waits    bool  // the stop is a wait, reported as Progressing (no label yet, the platform not Degraded)
}

// p1bStops are the cases where the Suite stops, in a fixed order; p1bOwn is the positive control.
var p1bStops = []p1bCase{
	{name: "another platform's label, NamespaceConflict on the platform", label: "fake-owner", labelled: true, conflict: true},
	{name: "another platform's label, no condition yet", label: "fake-owner", labelled: true},
	{name: "no label", labelled: false, waits: true},
	{name: "no label, the platform Degraded (it cannot label)", labelled: false, refused: true},
	{name: "an empty label", label: "", labelled: true},
	{name: "the namespace does not exist", missing: true},
	{name: "the read of the namespace is forbidden", label: "fake-taker", labelled: true,
		readErr: apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, p1bTaken, errors.New("fake: no right"))},
	{name: "the read of the namespace fails", label: "fake-taker", labelled: true, readErr: errors.New("fake: the API did not answer")},
	{name: "its own label, but NamespaceConflict on the platform", label: "fake-taker", labelled: true, conflict: true},
}

var p1bOwn = p1bCase{name: "its own label (positive control)", label: "fake-taker", labelled: true}

// p1bWant is the condition that a stop of case c sets True: Progressing for a wait (no label yet, the platform not Degraded, with
// reason PlatformNotReady), Degraded for every other stop (lsn-main's ruling on the empty label, with lsn-security's conditions).
func p1bWant(c p1bCase) string {
	if c.waits {
		return lasuitev1alpha1.ConditionProgressing
	}
	return lasuitev1alpha1.ConditionDegraded
}

// p1bStateOf is the condition p1bWant(c) of s, nil when the reason does not match a wait.
func p1bStateOf(s *lasuitev1alpha1.Suite, c p1bCase) *metav1.Condition {
	d := meta.FindStatusCondition(s.Status.Conditions, p1bWant(c))
	if d != nil && c.waits && (d.Reason != lasuitev1alpha1.ReasonPlatformNotReady || !strings.Contains(d.Message, "never label it by hand")) {
		return nil
	}
	return d
}

// p1bWorld is a fake client with a conflicting platform fake-taker, its taken namespace, the owner's Secret there, and a Suite of
// fake-taker in the team namespace fake-team; touches lists every read, list or write of an object in the taken namespace.
type p1bWorld struct {
	cl      client.WithWatch
	reader  client.WithWatch // the API reader: a client distinct from cl, which counts the reads of the taken namespace object
	liveNS  int
	sp      *lasuitev1alpha1.SuitePlatform
	suite   *lasuitev1alpha1.Suite
	creds   *corev1.Secret
	touches []string
}

func newP1bWorld(t *testing.T, c p1bCase, deleting bool) *p1bWorld {
	t.Helper()
	scheme := recordScheme(t)
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ext := func(kind lasuitev1alpha1.ComponentKind, endpoint string) lasuitev1alpha1.Component {
		return lasuitev1alpha1.Component{Kind: kind, External: &lasuitev1alpha1.ExternalComponent{Endpoint: endpoint,
			SSLMode: "require", Settings: map[string]string{"bucket": "fake-bucket"},
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "fake-owner-creds"}}}
	}
	w := &p1bWorld{}
	w.sp = &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u", Generation: 1},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken, Components: []lasuitev1alpha1.Component{
			ext(lasuitev1alpha1.ComponentPostgreSQL, "db.example.org:5432"),
			ext(lasuitev1alpha1.ComponentValkey, "kv.example.org:6379"),
			ext(lasuitev1alpha1.ComponentObjectStorage, "https://s3.example.org"),
		}}}
	w.sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformKubernetes
	off := false
	w.sp.Spec.Network.Policies.Enabled = &off
	switch {
	case c.conflict:
		setState(&w.sp.Status.Conditions, 1, stateDegraded, lasuitev1alpha1.ReasonNamespaceConflict,
			"namespace "+p1bTaken+" belongs to SuitePlatform fake-owner")
	case c.refused:
		setState(&w.sp.Status.Conditions, 1, stateDegraded, lasuitev1alpha1.ReasonNamespaceRefused,
			"fake: the operator may not write in namespace "+p1bTaken)
	default:
		setState(&w.sp.Status.Conditions, 1, stateAvailable, lasuitev1alpha1.ReasonReconciled, "fake: available")
	}
	objs := []client.Object{w.sp}
	if !c.missing {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken}}
		if c.labelled {
			ns.Labels = map[string]string{lasuitev1alpha1.LabelPlatform: c.label}
		}
		objs = append(objs, ns)
	}
	team := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "fake-team",
		Labels: map[string]string{access.LabelTenantOf: "fake-taker"}}}
	w.creds = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: p1bTaken, Name: "fake-owner-creds"},
		Data: map[string][]byte{"username": []byte("fake-user"), "password": []byte("fake-owner-pass"),
			"accessKey": []byte("fake-ak"), "secretKey": []byte("fake-sk"),
			"AWS_ACCESS_KEY_ID": []byte("fake-ak"), "AWS_SECRET_ACCESS_KEY": []byte("fake-sk")}}
	w.suite = &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-team", UID: "s1", Generation: 1},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "fake-taker"}, Domain: "example.com",
			DeletionPolicy: lasuitev1alpha1.DeletionPolicyDelete,
			Apps:           lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	if deleting {
		now := metav1.Now()
		w.suite.DeletionTimestamp = &now
		w.suite.Finalizers = []string{lasuitev1alpha1.Finalizer}
	}
	objs = append(objs, team, w.creds, w.suite)
	note := func(op, ns, name string) {
		if ns == p1bTaken {
			w.touches = append(w.touches, op+" "+ns+"/"+name)
		}
	}
	funcs := interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, isNS := obj.(*corev1.Namespace); isNS && key.Name == p1bTaken && c.readErr != nil {
				return c.readErr
			}
			note("get", key.Namespace, key.Name)
			return cl.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			note("list", lo.Namespace, "*")
			return cl.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			note("create", obj.GetNamespace(), obj.GetName())
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			note("update", obj.GetNamespace(), obj.GetName())
			return cl.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			note("patch", obj.GetNamespace(), obj.GetName())
			return cl.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			note("delete", obj.GetNamespace(), obj.GetName())
			return cl.Delete(ctx, obj, opts...)
		},
		// Server-side applies and collection deletes too (A-S1 of the v0.11.4 review): an apply whose namespace cannot be read
		// counts as one in the taken namespace.
		Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			namespace, ok := revAApplyNamespace(obj)
			if !ok {
				namespace = p1bTaken
			}
			note("apply", namespace, "?")
			return cl.Apply(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			lo := &client.DeleteAllOfOptions{}
			lo.ApplyOptions(opts)
			note("deleteallof", lo.Namespace, "*")
			return cl.DeleteAllOf(ctx, obj, opts...)
		},
	}
	w.cl = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}, &lasuitev1alpha1.Suite{}).WithInterceptorFuncs(funcs).Build()
	w.cl = r33Wrap(w.cl) // the canary spec of round 33 masks the Secrets read and scans the writes
	// The API reader is a client of its own (A4 of lsn-main's round-2 verdict): a verdict that reads the cache (cl) in its place
	// leaves liveNS at 0, which the specs check.
	w.reader = interceptor.NewClient(w.cl, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, isNS := obj.(*corev1.Namespace); isNS && key.Name == p1bTaken {
				w.liveNS++
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	})
	return w
}

// suiteReconciler is a SuiteReconciler on the world whose every way out to an endpoint is recorded in sent: the logins to
// PostgreSQL, Valkey, OpenSearch and S3, and Keycloak.
func (w *p1bWorld) suiteReconciler(sent *[]string, rec events.EventRecorder) *SuiteReconciler {
	return &SuiteReconciler{Client: w.cl, APIReader: w.reader, Scheme: w.cl.Scheme(), Access: access.Permissive(w.cl),
		Providers: allProviders, Recorder: rec,
		PostgreSQLLogin: func(_ context.Context, tg infra.PostgreSQLTarget) error {
			*sent = append(*sent, "postgresql "+tg.Host)
			return nil
		},
		ValkeyPing: func(context.Context, infra.ValkeyTarget) error {
			*sent = append(*sent, "valkey")
			return nil
		},
		OpenSearchPing: func(context.Context, string, string, string) error {
			*sent = append(*sent, "opensearch")
			return nil
		},
		S3Inspect: func(_ context.Context, _ infra.S3Target, bucket string, _ bool) (infra.S3Bucket, error) {
			*sent = append(*sent, "s3 "+bucket)
			return infra.S3Bucket{}, nil
		},
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			*sent = append(*sent, "keycloak")
			return keycloak.NewFake(), nil
		},
	}
}

// copied says whether a Secret of the team holds the owner's password.
func (w *p1bWorld) copied(t *testing.T) []string {
	t.Helper()
	secs := &corev1.SecretList{}
	if err := w.cl.List(context.Background(), secs, client.InNamespace("fake-team")); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range secs.Items {
		for k, v := range s.Data {
			if string(v) == string(w.creds.Data["password"]) {
				out = append(out, s.Name+"."+k)
			}
		}
	}
	return out
}

// TestP1bTheSuiteOfAConflictingPlatformStopsBeforeAnyStep (role 1, the pass): in every case of p1bStops the pass of the Suite reads,
// lists and writes nothing in the taken namespace, logs in nowhere, copies nothing into a Secret of the team, and says why in a
// Degraded condition. The positive control (its own label, no conflict) reads the owner's Secret there: the net sees the touches.
func TestP1bTheSuiteOfAConflictingPlatformStopsBeforeAnyStep(t *testing.T) {
	for _, c := range append(append([]p1bCase{}, p1bStops...), p1bOwn) {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c, false)
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			got := &lasuitev1alpha1.Suite{}
			if gerr := w.cl.Get(context.Background(), req.NamespacedName, got); gerr != nil {
				t.Fatal(gerr)
			}
			copied := w.copied(t)
			if c == p1bOwn {
				if len(w.touches) == 0 && len(sent) == 0 {
					t.Errorf("positive control: the pass of a Suite in its own platform namespace touched nothing there (err %v): "+
						"the net cannot see a touch", err)
				}
				return
			}
			if err != nil {
				t.Errorf("the pass returned %v", err)
			}
			if w.liveNS == 0 && !c.conflict {
				t.Errorf("the verdict did not read the namespace through the API reader")
			}
			if len(w.touches) > 0 || len(sent) > 0 || len(copied) > 0 {
				t.Errorf("touched %v, sent %v, copied %v", w.touches, sent, copied)
			}
			if d := p1bStateOf(got, c); d == nil || d.Status != metav1.ConditionTrue || !strings.Contains(d.Message, p1bTaken) {
				t.Errorf("no %s condition that names the namespace: %+v", p1bWant(c), got.Status.Conditions)
			} else if c.labelled && c.label == "" && !strings.Contains(d.Message, "with an empty value") {
				t.Errorf("an empty label value is not said to be empty (A5): %q", d.Message)
			}
			if controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
				t.Errorf("a Suite that never passed the check got the finalizer")
			}
		})
	}
}

// TestP1bTheDeleteOfASuiteOfAConflictingPlatformHolds (role 1, the delete; design (b') of lsn-main's round-2 verdict on the v0.11.4
// package): in every case of p1bStops the delete of the Suite reads, lists and writes nothing in the taken namespace and logs in
// nowhere. A namespace that is not found, another platform's label (an empty value included) or NamespaceConflict on the platform
// releases the Suite with a Warning that names what is left (valid client secrets included) and never a relabel; no label yet, or
// a read that is forbidden or fails, holds the finalizer and says so. The positive control goes on and removes the finalizer.
func TestP1bTheDeleteOfASuiteOfAConflictingPlatformHolds(t *testing.T) {
	for _, c := range append(append([]p1bCase{}, p1bStops...), p1bOwn) {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c, true)
			var sent []string
			rec := events.NewFakeRecorder(64)
			r := w.suiteReconciler(&sent, rec)
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			got := &lasuitev1alpha1.Suite{}
			gerr := w.cl.Get(context.Background(), req.NamespacedName, got)
			released := apierrors.IsNotFound(gerr) || gerr == nil && !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer)
			if c == p1bOwn {
				if !released {
					t.Errorf("positive control: the delete in its own platform namespace kept the finalizer (err %v)", err)
				}
				return
			}
			if len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("touched %v, sent %v (err %v)", w.touches, sent, err)
			}
			if w.liveNS == 0 && !c.conflict {
				t.Errorf("the verdict of the delete did not read the namespace through the API reader")
			}
			var events []string
			for len(rec.Events) > 0 {
				events = append(events, <-rec.Events)
			}
			hold := c.readErr != nil || !c.labelled && !c.missing
			if !hold {
				skipped := false
				for _, e := range events {
					skipped = skipped || strings.Contains(e, "PlatformCleanupSkipped") && strings.Contains(e, p1bTaken) &&
						strings.Contains(e, "secrets stay valid until someone removes them")
					if strings.Contains(e, "carries the label of SuitePlatform") || strings.Contains(e, "relabel") {
						t.Errorf("a message names a relabel as the way out: %q", e)
					}
				}
				if !released || !skipped {
					t.Errorf("not released with a Warning that names what is left (released %v): %q", released, events)
				}
				return
			}
			if gerr != nil || released {
				t.Fatalf("the Suite was released while it must hold: %v", gerr)
			}
			if d := p1bStateOf(got, c); d == nil || d.Status != metav1.ConditionTrue || !strings.Contains(d.Message, "finalizer stays") {
				t.Errorf("no %s condition that says what is left: %+v", p1bWant(c), got.Status.Conditions)
			}
			if c.readErr != nil && !strings.Contains(strings.Join(events, " "), "the operator needs get on namespaces") {
				t.Errorf("a read that fails holds with no Warning that names the right: %q", events)
			}
		})
	}
}

// p1bIdentity is a KeycloakChecker that fails the spec when it is asked about the taken namespace.
type p1bIdentity struct{ t *testing.T }

func (k p1bIdentity) KeycloakMissing(_ context.Context, namespace string) (string, time.Duration, error) {
	if namespace == p1bTaken {
		k.t.Errorf("the Keycloak checker was asked about the namespace of another platform")
	}
	return "", 0, nil
}

// TestP1bACNPGReferenceIntoAnotherPlatformsNamespaceWritesNothing (role 3): a platform whose Keycloak database references a
// CloudNativePG cluster in a namespace labelled for another platform, where that platform's role password Secret lives, reads and
// writes nothing there (not even the delete of the role password Secret of a namespace of teams), and IdentityReady says why. Read
// failures stop too. No label and its own label go on to the checks of checkRefNamespace (they read there: the positive controls).
func TestP1bACNPGReferenceIntoAnotherPlatformsNamespaceWritesNothing(t *testing.T) {
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, p1bTaken, errors.New("fake: no right"))
	for _, c := range []struct {
		p1bCase
		goesOn bool
		reason string
	}{
		{p1bCase{name: "another platform's label", label: "fake-owner", labelled: true}, false, lasuitev1alpha1.ReasonNamespaceConflict},
		{p1bCase{name: "the namespace does not exist", missing: true}, false, lasuitev1alpha1.ReasonNamespaceRefused},
		{p1bCase{name: "the read of the namespace is forbidden", readErr: forbidden}, false, lasuitev1alpha1.ReasonNamespaceRefused},
		{p1bCase{name: "the read of the namespace fails", readErr: errors.New("fake: the API did not answer")}, false,
			lasuitev1alpha1.ReasonNamespaceRefused},
		{p1bCase{name: "no label (a customer's namespace)"}, true, ""},
		{p1bCase{name: "its own label", label: "fake-taker", labelled: true}, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c.p1bCase, false)
			// The platform under test lives in its own namespace; its CloudNativePG reference points at the taken one.
			sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u"},
				Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-fake-own"}}
			sp.Spec.Identity.Keycloak.Managed = true
			sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{
				CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "fake-pg", Namespace: p1bTaken}}
			var sent []string
			r := &SuitePlatformReconciler{Client: w.cl, APIReader: w.reader, Scheme: w.cl.Scheme(),
				Providers: allProviders, Identity: p1bIdentity{t},
				PostgreSQLLogin: func(context.Context, infra.PostgreSQLTarget) error {
					sent = append(sent, "postgresql")
					return nil
				},
				NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
					sent = append(sent, "keycloak")
					return keycloak.NewFake(), nil
				},
			}
			_, _, err := r.reconcileRefDatabase(context.Background(), sp)
			cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			if c.goesOn {
				if cond != nil && strings.Contains(cond.Message, "where the operator may not write") {
					t.Errorf("refused: %+v", cond)
				}
				if len(w.touches) == 0 {
					t.Errorf("positive control: nothing was read or written in the namespace of the cluster (err %v)", err)
				}
				return
			}
			if err != nil {
				t.Errorf("returned %v", err)
			}
			if w.liveNS == 0 {
				t.Errorf("the verdict of the CNPG reference did not read the namespace through the API reader")
			}
			if len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("touched %v, sent %v", w.touches, sent)
			}
			if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != c.reason || !strings.Contains(cond.Message, p1bTaken) {
				t.Errorf("IdentityReady %+v, want %s naming the namespace", cond, c.reason)
			}
		})
	}
}

// p1bPlatformWorld is a fake client with an unlabelled platform namespace and the SuitePlatforms named in names.
func p1bPlatformWorld(t *testing.T, before func(ctx context.Context, cl client.WithWatch), names ...string) client.WithWatch {
	t.Helper()
	objs := make([]client.Object, 0, 1+len(names))
	objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken}})
	for _, n := range names {
		objs = append(objs, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: n, UID: types.UID("u-" + n), Generation: 1},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken}})
	}
	funcs := interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch,
		opts ...client.PatchOption) error {
		if _, isNS := obj.(*corev1.Namespace); isNS && before != nil {
			before(ctx, cl)
		}
		return cl.Patch(ctx, obj, patch, opts...)
	}}
	return fake.NewClientBuilder().WithScheme(recordScheme(t)).WithObjects(objs...).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(funcs).Build()
}

func p1bLabel(t *testing.T, cl client.Client) string {
	t.Helper()
	ns := &corev1.Namespace{}
	if err := cl.Get(context.Background(), client.ObjectKey{Name: p1bTaken}, ns); err != nil {
		t.Fatal(err)
	}
	return ns.Labels[lasuitev1alpha1.LabelPlatform]
}

// TestP1bThePlatformPassLabelsAnUnlabelledNamespace (role 2): an empty label does not stop the platform pass: ensureNamespace labels
// the namespace, the re-read finds that label, and the pass goes on.
func TestP1bThePlatformPassLabelsAnUnlabelledNamespace(t *testing.T) {
	cl := p1bPlatformWorld(t, nil, "fake-taker")
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(context.Background(), client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: cl.Scheme(), Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	_, refused, err := r.ensureNamespace(context.Background(), sp)
	if err != nil || refused {
		t.Fatalf("refused %v, err %v: %+v", refused, err, sp.Status.Conditions)
	}
	if got := p1bLabel(t, cl); got != "fake-taker" {
		t.Errorf("label %q, want fake-taker", got)
	}
}

// TestP1bOnlyOnePlatformWinsTheLabel (role 2, the race): two platforms read one unlabelled namespace, and the other labels it between
// the read and the patch of the first. The patch of the first carries the resourceVersion that it read, so it gets a Conflict: the
// label stays the other's, the first stops, and its next pass reports NamespaceConflict without touching anything else.
func TestP1bOnlyOnePlatformWinsTheLabel(t *testing.T) {
	raced := false
	cl := p1bPlatformWorld(t, func(ctx context.Context, cl client.WithWatch) {
		if raced {
			return
		}
		raced = true
		ns := &corev1.Namespace{}
		if err := cl.Get(ctx, client.ObjectKey{Name: p1bTaken}, ns); err != nil {
			t.Fatal(err)
		}
		ns.Labels = map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}
		if err := cl.Update(ctx, ns); err != nil {
			t.Fatal(err)
		}
	}, "fake-taker", "fake-owner")
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(context.Background(), client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: cl.Scheme(), Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	_, refused, err := r.ensureNamespace(context.Background(), sp)
	if !raced {
		t.Fatal("setup: the other platform did not label the namespace in between")
	}
	if !refused {
		t.Errorf("the first platform went on after a lost race (err %v): %+v", err, sp.Status.Conditions)
	}
	if got := p1bLabel(t, cl); got != "fake-owner" {
		t.Errorf("label %q: the last writer won, want fake-owner", got)
	}
	_, refused, err = r.ensureNamespace(context.Background(), sp)
	if err != nil || !refused {
		t.Fatalf("next pass: refused %v, err %v", refused, err)
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
		c.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
		t.Errorf("next pass: no NamespaceConflict: %+v", sp.Status.Conditions)
	}
}

// TestP1bThePlatformPassDecidesOnTheLiveLabel (role 2, the re-read): the copy that the platform pass reads first (the cache) still
// shows no label, while the live namespace carries the label of another platform. The pass labels its copy, then reads the namespace
// live, finds the other label, and stops: no identity, egress or provider work goes on.
func TestP1bThePlatformPassDecidesOnTheLiveLabel(t *testing.T) {
	cached := p1bPlatformWorld(t, nil, "fake-taker")
	live := fake.NewClientBuilder().WithScheme(recordScheme(t)).WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: p1bTaken, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}}).Build()
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := cached.Get(context.Background(), client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: cached, APIReader: live, Scheme: cached.Scheme(),
		Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	_, refused, err := r.ensureNamespace(context.Background(), sp)
	if err != nil || !refused {
		t.Fatalf("the pass went on on a stale copy: refused %v, err %v", refused, err)
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
		c.Reason != lasuitev1alpha1.ReasonNamespaceConflict || !strings.Contains(c.Message, "fake-owner") {
		t.Errorf("no NamespaceConflict that names the owner: %+v", sp.Status.Conditions)
	}
}
