/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	sigsyaml "sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The lows of the R11 review of lsn-security on e744060: the withdrawal on deletion for each kind of verdict and each kind of finalizer, the event of a failed re-read, the withdrawal
// after a panic, and the list type of the conditions of every app CRD.

func drainEvents(rec *events.FakeRecorder) []string {
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return out
}

// deletingApp stores an app with the given status and finalizers, deletes it (it stays, held by its finalizers) and returns a reconciler on it.
func deletingApp(t *testing.T, obj appObject, kind appKind, finalizers []string, patchErr error) (*appReconciler, client.Client, *events.FakeRecorder) {
	t.Helper()
	status := obj.GetAppStatus().DeepCopy()
	obj.SetFinalizers(finalizers)
	base := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(obj).WithStatusSubresource(obj).Build()
	ctx := context.Background()
	if err := base.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	*obj.GetAppStatus() = *status
	if err := base.Status().Update(ctx, obj); err != nil {
		t.Fatal(err)
	}
	if err := base.Delete(ctx, obj); err != nil {
		t.Fatal(err)
	}
	cl := interceptor.NewClient(base, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, o client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if patchErr != nil {
				return patchErr
			}
			return c.SubResource(sub).Patch(ctx, o, patch, opts...)
		}})
	rec := events.NewFakeRecorder(10)
	return &appReconciler{Client: cl, apiReader: cl, app: kind, recorder: rec}, base, rec
}

// C-L1, B-L1, C-L3: which verdicts are withdrawn when the app is being deleted, with which event.
func TestAVerdictIsWithdrawnOnDeletionForEachKindOfVerdict(t *testing.T) {
	available := func(st *lasuitev1alpha1.AppStatus, yes bool) {
		s := stateDegraded
		if yes {
			s = stateAvailable
		}
		setState(&st.Conditions, 1, s, "R", "")
	}
	docs := func(avail bool) appObject {
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme"}}
		available(&d.Status, avail)
		return d
	}
	grist := func(live string, avail bool) appObject {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
		g.Status.LiveState = live
		available(&g.Status, avail)
		return g
	}
	const team, fg = "team.example.com/hold", metav1.FinalizerDeleteDependents
	for name, c := range map[string]struct {
		obj        appObject
		kind       appKind
		finalizers []string
		patchErr   error
		withdrawn  bool
		event      string
	}{
		"a kind with no live check, Available only": {docs(true), docsApp{}, []string{team}, nil, true, "Warning VerdictWithdrawn"},
		"Grist RollingOut and not Available":        {grist(lasuitev1alpha1.LiveRollingOut, false), gristApp{enabled: true}, []string{team}, nil, true, "Warning VerdictWithdrawn"},
		"Grist Refused and not Available":           {grist(lasuitev1alpha1.LiveRefused, false), gristApp{enabled: true}, []string{team}, nil, false, ""},
		"a foreground deletion":                     {grist(lasuitev1alpha1.LiveEqual, true), gristApp{enabled: true}, []string{fg}, nil, true, "Normal VerdictWithdrawn"},
		"the withdrawal cannot be written":          {docs(true), docsApp{}, []string{team}, errors.New("the API server is gone"), false, "Warning StaleVerdictKept"},
	} {
		t.Run(name, func(t *testing.T) {
			r, base, rec := deletingApp(t, c.obj, c.kind, c.finalizers, c.patchErr)
			_, err := r.reconcile(context.Background(), ctrlRequest("acme", c.obj.GetName()))
			if (err != nil) != (c.patchErr != nil) {
				t.Errorf("reconcile: %v", err)
			}
			stored := c.kind.newObject()
			if err := base.Get(context.Background(), client.ObjectKeyFromObject(c.obj), stored); err != nil {
				t.Fatal(err)
			}
			st := stored.GetAppStatus()
			gone := st.LiveState == "" && meta.FindStatusCondition(st.Conditions, lasuitev1alpha1.ConditionAvailable) == nil
			if gone != c.withdrawn {
				t.Errorf("withdrawn %v, want %v: %+v", gone, c.withdrawn, st)
			}
			evs := strings.Join(drainEvents(rec), "\n")
			if (c.event == "") != (evs == "") || !strings.Contains(evs, c.event) {
				t.Errorf("events %q, want %q", evs, c.event)
			}
		})
	}
}

// B-L3: when the status can be neither written nor read again, StaleVerdictKept is sent only if the status said that the pods are the render when the pass began.
func TestAFailedReReadWarnsOnlyWhenTheStatusClaimedTheRender(t *testing.T) {
	for _, claimed := range []bool{true, false} {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "u"}}
		base := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(g).WithStatusSubresource(g).Build()
		gone := errors.New("the API server is gone")
		reads := 0
		cl := interceptor.NewClient(base, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				reads++
				if reads > 1 {
					return gone
				}
				return c.Get(ctx, key, obj, opts...)
			},
			SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
				return gone
			}})
		rec := events.NewFakeRecorder(10)
		r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}, recorder: rec}
		g.Status.LiveState = lasuitev1alpha1.LiveRefused
		ctx := context.WithValue(context.Background(), claimedAtStartKey{}, claimed)
		if err := r.storeStatus(ctx, g); err == nil {
			t.Fatal("the failed write is not returned")
		}
		evs := strings.Join(drainEvents(rec), "\n")
		if strings.Contains(evs, "StaleVerdictKept") != claimed {
			t.Errorf("claimed at start %v: events %q", claimed, evs)
		}
	}
}

// A-4: a pass that panics withdraws the stored verdict before the panic goes on.
func TestAPassThatPanicsWithdrawsTheVerdict(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	setState(&f.g.Status.Conditions, f.g.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled, "")
	f.persist()
	f.reload()
	f.g.Spec.Hostname = "grist.example.com" // the pass then reads the cluster through the client, which panics
	if err := f.cl.Update(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	rec := events.NewFakeRecorder(10)
	f.r.recorder = rec
	f.r.Client = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			panic("a bug")
		},
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			panic("a bug")
		},
		SubResourcePatch: func(ctx context.Context, _ client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			return f.cl.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not go on")
			}
		}()
		_, _ = f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name))
	}()
	f.reload()
	if f.g.Status.LiveState != "" || meta.FindStatusCondition(f.g.Status.Conditions, lasuitev1alpha1.ConditionAvailable) != nil {
		t.Errorf("a pass that panicked left the verdict: %q %+v", f.g.Status.LiveState, f.g.Status.Conditions)
	}
	if evs := drainEvents(rec); len(evs) != 0 {
		t.Errorf("the recovery wrote more than the removal: events %q", evs)
	}

	// The withdrawal itself panics: the panic of the pass is the one that goes on.
	f.g.Status.LiveState = lasuitev1alpha1.LiveEqual
	f.persist()
	reads := 0
	f.r.apiReader = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			reads++
			if reads > 1 {
				panic("a second bug")
			}
			return c.Get(ctx, key, obj, opts...)
		}})
	func() {
		defer func() {
			if p := recover(); p != "a bug" {
				t.Errorf("the panic that goes on is %v, want the one of the pass", p)
			}
		}()
		_, _ = f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name))
	}()
}

// A-2: the conditions of every app CRD are a list of type map keyed by type, which the withdrawal by removals relies on.
func TestAppCRDConditionsAreAMapList(t *testing.T) {
	for _, plural := range []string{"docs", "drives", "messages", "filescanners", "grists"} {
		raw, err := os.ReadFile("../../config/crd/bases/lasuite.startx.fr_" + plural + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := sigsyaml.Unmarshal(raw, crd); err != nil {
			t.Fatal(err)
		}
		for _, v := range crd.Spec.Versions {
			c := v.Schema.OpenAPIV3Schema.Properties["status"].Properties["conditions"]
			if c.XListType == nil || *c.XListType != "map" || len(c.XListMapKeys) != 1 || c.XListMapKeys[0] != "type" {
				t.Errorf("%s %s: status.conditions is not a list of type map keyed by type", plural, v.Name)
			}
		}
	}
}

// No record-on-equal for Grist (lsn-main, 2026-12-20): when the record of a Grist that the Suite has just created fails, the created Grist is deleted, so
// that the next pass creates it again and records it; it is never left for a later record on equal.
func TestAGristWhoseRecordFailsIsDeleted(t *testing.T) {
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "suite", Namespace: "acme", UID: "u-suite"}}
	base := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(s).WithStatusSubresource(s).Build()
	if err := base.Get(context.Background(), client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	cl := interceptor.NewClient(base, interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return errors.New("the API server is gone")
		}})
	r := &SuiteReconciler{Client: cl, APIReader: cl, Scheme: base.Scheme()}
	var grist suiteApp
	for _, a := range suiteApps {
		if a.name == "grist" {
			grist = a
		}
	}
	// The fake client gives no UID on create; the API server does.
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "u-grist"}}
	if err := r.createApp(context.Background(), s, grist, g); err == nil {
		t.Fatal("the failed record is not returned")
	}
	if err := base.Get(context.Background(), client.ObjectKeyFromObject(g), &lasuitev1alpha1.Grist{}); err == nil {
		t.Error("the Grist whose record failed is still there")
	}
	if !grist.recordsOnlyWhatItCreates() {
		t.Error("Grist is recorded on equal")
	}
}

// staleGristClaims (decision of lsn-main on residual 19): every ordinal that a Grist may reach is looked up by name, a claim of another name is not
// one of them, and an error other than NotFound is returned; the ordinals are those that the CRD allows.
func TestStaleGristClaimsAreTheOnesANewGristWouldMount(t *testing.T) {
	claim := func(name string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme"}}
	}
	cl := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(claim("persist-grist-doc-0"), claim("persist-grist-doc-19"),
		claim("persist-grist-doc-20"), claim("persist-other-doc-0"), claim("data-grist-doc-1")).Build()
	got, err := staleGristClaims(context.Background(), cl, "acme", "grist", time.Time{})
	if err != nil || strings.Join(got, ",") != "persist-grist-doc-0,persist-grist-doc-19" {
		t.Errorf("claims %v, err %v", got, err)
	}
	if got, err := staleGristClaims(context.Background(), cl, "acme", "none", time.Time{}); err != nil || len(got) != 0 {
		t.Errorf("no claim: %v %v", got, err)
	}
	failing := interceptor.NewClient(cl, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("the API server is gone")
	}})
	if _, err := staleGristClaims(context.Background(), failing, "acme", "grist", time.Time{}); err == nil {
		t.Error("an error of the read is not returned")
	}
	// With the time of the Grist: a claim made before it is stale, one made after it (by its own StatefulSet) is not.
	grist := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dated := func(name string, at time.Time) *corev1.PersistentVolumeClaim {
		c := claim(name)
		c.CreationTimestamp = metav1.NewTime(at)
		return c
	}
	cl2 := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(dated("persist-grist-doc-0", grist.Add(-time.Hour)),
		dated("persist-grist-doc-1", grist.Add(time.Minute)), dated("persist-grist-doc-2", grist)).Build()
	if got, err := staleGristClaims(context.Background(), cl2, "acme", "grist", grist); err != nil || strings.Join(got, ",") != "persist-grist-doc-0" {
		t.Errorf("claims older than the Grist: %v, err %v", got, err)
	}
	raw, err := os.ReadFile("../../config/crd/bases/lasuite.startx.fr_grists.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "maximum: 20") || maxDocWorkers != 20 {
		t.Error("maxDocWorkers is not the CRD maximum of spec.docWorkers.replicas")
	}
}

// Review of 78d5f3e (round 15): the refusal over stale claims is requeued and fails closed, the guard of the waiting branch, the identity filters of
// awaitedBySuite, and the exits of the conflicts of Grist.
func TestTheGristClaimRefusalIsRequeuedAndFailsClosed(t *testing.T) {
	made := metav1.NewTime(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "u", CreationTimestamp: made}}
	old := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "persist-grist-doc-0", Namespace: "acme",
		CreationTimestamp: metav1.NewTime(made.Add(-time.Hour))}}
	cl := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(old).Build()
	r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
	s := gristApp{enabled: true}.noStaleClaims(context.Background(), r, g)
	if s == nil || s.reason != lasuitev1alpha1.ReasonAppConflict || s.requeue != retryDelay {
		t.Errorf("an older claim: %+v, want AppConflict requeued after %s (the claims are not watched: B-F1)", s, retryDelay)
	}
	failing := interceptor.NewClient(cl, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
		return errors.New("the API server is gone")
	}})
	r = &appReconciler{Client: failing, apiReader: failing, app: gristApp{enabled: true}}
	if s := (gristApp{enabled: true}).noStaleClaims(context.Background(), r, g); s == nil || s.state != stateDegraded {
		t.Errorf("a read error of the claims lets the Grist go on: %+v (C-T3)", s)
	}
	suite := &SuiteReconciler{Client: failing, APIReader: failing, Scheme: cl.Scheme()}
	var gristEntry suiteApp
	for _, a := range suiteApps {
		if a.name == "grist" {
			gristEntry = a
		}
	}
	st := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "suite", Namespace: "acme", UID: "us"}}
	if _, err := suite.putApp(context.Background(), st, gristEntry, &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}},
		nil, &lasuitev1alpha1.Grist{}); err == nil {
		t.Error("the Suite creates a Grist when it cannot read the claims (C-T3)")
	}
	// C-T1: the waiting branch never records a Grist that the Suite did not create.
	conflict, err := suite.recordWaiting(context.Background(), st, gristEntry, g, g)
	if err != nil || !strings.Contains(conflict, "is not the one that the Suite created") || st.Status.CreatedApps["grist"] != "" {
		t.Errorf("recordWaiting on a Grist: %q, %v, record %v", conflict, err, st.Status.CreatedApps)
	}
}

func TestAwaitedBySuiteNamesOnlyTheSuiteOfTheControllerReference(t *testing.T) {
	enables := func(name, uid string, deleting bool) *lasuitev1alpha1.Suite {
		s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", UID: types.UID(uid)},
			Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}}}
		if deleting {
			now := metav1.Now()
			s.DeletionTimestamp, s.Finalizers = &now, []string{"example.com/hold"}
		}
		return s
	}
	cl := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(enables("with", "u-with", false), enables("going", "u-going", true)).Build()
	r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
	yes := true
	grist := func(edit func(o *metav1.OwnerReference)) *lasuitev1alpha1.Grist {
		o := metav1.OwnerReference{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}
		if edit != nil {
			edit(&o)
		}
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "g", OwnerReferences: []metav1.OwnerReference{o}}}
	}
	for name, c := range map[string]struct {
		g    *lasuitev1alpha1.Grist
		want string
	}{
		"the Suite that enables it":      {grist(nil), "with"},
		"another UID":                    {grist(func(o *metav1.OwnerReference) { o.UID = "u-other" }), ""},
		"another name":                   {grist(func(o *metav1.OwnerReference) { o.Name = "without" }), ""},
		"a Suite being deleted":          {grist(func(o *metav1.OwnerReference) { o.Name, o.UID = "going", "u-going" }), ""},
		"another kind":                   {grist(func(o *metav1.OwnerReference) { o.Kind = "Docs" }), ""},
		"another API group":              {grist(func(o *metav1.OwnerReference) { o.APIVersion = "example.com/v1" }), ""},
		"an owner that is no controller": {grist(func(o *metav1.OwnerReference) { no := false; o.Controller = &no }), ""},
	} {
		got, err := r.awaitedBySuite(context.Background(), c.g)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v, want %q", name, got, err, c.want)
		}
	}
}

func TestTheConflictsOfGristCarryTheirOwnExit(t *testing.T) {
	grist := notCreatedBySuite(suiteApp{name: "grist", kind: gristApp{}})
	if m := conflictMessage([]string{grist}); strings.Contains(m, "--cascade=orphan (never") || strings.Contains(m, "generated-for") {
		t.Errorf("the generic exit is given for a Grist: %s", m)
	}
	m := conflictMessage([]string{"Docs docs exists and was not created by the Suite", grist})
	if strings.Count(m, "--cascade=orphan (never") != 1 || !strings.Contains(m, "delete it with the default cascade") {
		t.Errorf("mixed conflicts: %s", m)
	}
}
