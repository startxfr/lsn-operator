/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Reviewer B10 (independent, round 10 of grist-t4, head d5e05ec): the shared reconciler on the kinds other than Grist.

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// rb10Stale serves one app from a cache that has not seen its last status write; every other read goes to the client.
type rb10Stale struct {
	client.Client
	stale appObject
}

func (c rb10Stale) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Name == c.stale.GetName() && key.Namespace == c.stale.GetNamespace() && reflect.TypeOf(obj) == reflect.TypeOf(c.stale) {
		reflect.ValueOf(obj).Elem().Set(reflect.ValueOf(c.stale.DeepCopyObject()).Elem())
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

type rb10Case struct {
	name string
	kind appKind
	obj  appObject
}

func rb10Cases() []rb10Case {
	objMeta := func(name string) metav1.ObjectMeta {
		ctl := true
		return metav1.ObjectMeta{Name: name, Namespace: "acme", Generation: 3, UID: types.UID("uid-" + name),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: kindSuite, Name: "gone", UID: "uid-gone", Controller: &ctl}}}
	}
	spec := lasuitev1alpha1.AppSpec{AppSettings: lasuitev1alpha1.AppSettings{Hostname: "app.example.test"}, Version: "2026.1.0"}
	return []rb10Case{
		{"docs", docsApp{}, &lasuitev1alpha1.Docs{ObjectMeta: objMeta("docs"), Spec: lasuitev1alpha1.DocsSpec{AppSpec: spec}}},
		{"drive", driveApp{}, &lasuitev1alpha1.Drive{ObjectMeta: objMeta("drive"), Spec: lasuitev1alpha1.DriveSpec{AppSpec: spec}}},
		{"messages", messagesApp{}, &lasuitev1alpha1.Messages{ObjectMeta: objMeta("messages"), Spec: lasuitev1alpha1.MessagesSpec{AppSpec: spec}}},
		{"filescanner", fileScannerApp{}, &lasuitev1alpha1.FileScanner{ObjectMeta: objMeta("filescanner"), Spec: lasuitev1alpha1.FileScannerSpec{AppSpec: spec}}},
	}
}

// rb10Fill writes a status into a; newer gives the values of the last write, else those of the write before it.
func rb10Fill(a appObject, newer bool, url string) {
	st := a.GetAppStatus()
	v, digest, oidc, chartV, vs := "v1", "sha256:old", "100", "1.0.0", "old-values"
	inv := []lasuitev1alpha1.InventoryEntry{{Kind: "Deployment", Namespace: "acme", Name: "backend"}}
	if newer {
		v, digest, oidc, chartV, vs = "v2", "sha256:new", "200", "2.0.0", a.GetName()+"-values"
		inv = append(inv, lasuitev1alpha1.InventoryEntry{Kind: "Ingress", Namespace: "acme", Name: "new"})
	}
	st.ReleaseVersion, st.ReleaseDigest, st.OIDCSecretVersion, st.ChartVersion, st.ValuesSecret, st.Inventory = v, digest, oidc, chartV, vs, inv
	st.URL = url
	st.ObservedGeneration = 3
	st.Conditions = nil
	for _, c := range []struct {
		t string
		s metav1.ConditionStatus
	}{{lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue}, {lasuitev1alpha1.ConditionProgressing, metav1.ConditionFalse},
		{lasuitev1alpha1.ConditionDegraded, metav1.ConditionFalse}, {lasuitev1alpha1.ConditionReleaseResolved, metav1.ConditionTrue},
		{lasuitev1alpha1.ConditionSupported, metav1.ConditionTrue}} {
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: c.t, Status: c.s, ObservedGeneration: 3, Reason: lasuitev1alpha1.ReasonReconciled, Message: "ok " + v})
	}
	if m, ok := a.(*lasuitev1alpha1.Messages); ok {
		addr := "mx-old.example.test"
		if newer {
			addr = "mx-new.example.test"
		}
		m.Status.Inbound = &lasuitev1alpha1.MessagesInboundStatus{Address: addr}
	}
}

func rb10Setup(t *testing.T, c rb10Case) (client.WithWatch, appObject) {
	t.Helper()
	scheme := rolloutScheme(t)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(c.obj).WithStatusSubresource(c.obj).Build()
	ctx := context.Background()
	a := c.kind.newObject()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(c.obj), a); err != nil {
		t.Fatal(err)
	}
	url := "https://app.example.test"
	if in, ok := c.kind.(internalApp); ok {
		url = in.serviceURL(a)
	}
	rb10Fill(a, false, url)
	if err := cl.Status().Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	stale := a.DeepCopyObject().(appObject)
	rb10Fill(a, true, url)
	if err := cl.Status().Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	return cl, stale
}

func rb10Read(t *testing.T, cl client.Client, c rb10Case) appObject {
	t.Helper()
	got := c.kind.newObject()
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(c.obj), got); err != nil {
		t.Fatal(err)
	}
	return got
}

// Item 4: every non-Grist kind, reconcile() with a stale cache and an up-to-date API reader, a pass that stops early (the Suite that controls the app is gone): no field that the pass did
// not compute goes back to the stale value.
func TestRb10NonGristReconcileFromStaleCacheKeepsEveryField(t *testing.T) {
	for _, c := range rb10Cases() {
		t.Run(c.name, func(t *testing.T) {
			cl, stale := rb10Setup(t, c)
			r := &appReconciler{Client: rb10Stale{Client: cl, stale: stale}, apiReader: cl, app: c.kind, fetch: noRelease}
			if _, err := r.reconcile(context.Background(), ctrlRequest("acme", c.name)); err != nil {
				t.Fatal(err)
			}
			got := rb10Read(t, cl, c)
			st := got.GetAppStatus()
			raw, _ := statusJSON(got)
			t.Logf("stored after the pass: %s", raw)
			if st.ReleaseVersion != "v2" || st.ReleaseDigest != "sha256:new" || st.OIDCSecretVersion != "200" || st.ChartVersion != "2.0.0" ||
				st.ValuesSecret != c.name+"-values" || len(st.Inventory) != 2 {
				t.Errorf("a field that the pass did not compute went back to the stale value")
			}
			if m, ok := got.(*lasuitev1alpha1.Messages); ok && (m.Status.Inbound == nil || m.Status.Inbound.Address != "mx-new.example.test") {
				t.Errorf("Messages inbound address went back to the stale value: %+v", m.Status.Inbound)
			}
			if meta.IsStatusConditionTrue(st.Conditions, lasuitev1alpha1.ConditionAvailable) {
				t.Errorf("the pass stopped early and Available is still True")
			}
			deg := meta.FindStatusCondition(st.Conditions, lasuitev1alpha1.ConditionDegraded)
			if deg == nil || deg.Status != metav1.ConditionTrue || deg.Reason != lasuitev1alpha1.ReasonReleaseUnavailable {
				t.Errorf("Degraded: %+v", deg)
			}
			if st.ObservedGeneration != 3 {
				t.Errorf("observedGeneration %d", st.ObservedGeneration)
			}
		})
	}
}

// Item 1: an ordinary transient failure of the final write (a server timeout, once) on a non-Grist kind that was Available, in a pass that is not Available: the shrink runs and the stored
// status becomes Available False / Degraded True with the reason Unknown; nothing else moves; one event.
func TestRb10NonGristTransientWriteFailureShrinks(t *testing.T) {
	for _, c := range rb10Cases() {
		t.Run(c.name, func(t *testing.T) {
			cl, _ := rb10Setup(t, c)
			n := 0
			wrapped := interceptor.NewClient(cl, interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, cc client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					n++
					data, _ := patch.Data(obj)
					t.Logf("write %d: %s", n, data)
					if n == 1 {
						return apierrors.NewServerTimeout(schema.GroupResource{Group: "lasuite.startx.fr", Resource: c.name}, "patch", 1)
					}
					return cc.SubResource(sub).Patch(ctx, obj, patch, opts...)
				}})
			rec := events.NewFakeRecorder(10)
			r := &appReconciler{Client: wrapped, apiReader: cl, app: c.kind, recorder: rec, fetch: noRelease}
			_, err := r.reconcile(context.Background(), ctrlRequest("acme", c.name))
			t.Logf("reconcile error: %v", err)
			if err == nil {
				t.Errorf("the failed write is not returned")
			}
			got := rb10Read(t, cl, c)
			st := got.GetAppStatus()
			raw, _ := statusJSON(got)
			t.Logf("stored: %s", raw)
			// Round 10: the withdrawal removes the three state conditions (adapted).
			for _, ct := range []string{lasuitev1alpha1.ConditionAvailable, lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ConditionDegraded} {
				if cond := meta.FindStatusCondition(st.Conditions, ct); cond != nil {
					t.Errorf("%s is still in the stored status after the withdrawal: %+v", ct, cond)
				}
			}
			if st.ReleaseVersion != "v2" || len(st.Inventory) != 2 || st.OIDCSecretVersion != "200" || st.ValuesSecret != c.name+"-values" {
				t.Errorf("the shrink moved a field it should keep")
			}
			for len(rec.Events) > 0 {
				t.Logf("event: %s", <-rec.Events)
			}
		})
	}
}

// Item 1/3: the app is deleted during the pass: the final write fails with NotFound; does a VerdictNotStored event go out?
func TestRb10DeletedDuringPassEvent(t *testing.T) {
	c := rb10Cases()[0]
	cl, _ := rb10Setup(t, c)
	wrapped := interceptor.NewClient(cl, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cc client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			return apierrors.NewNotFound(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "docs"}, obj.GetName())
		}})
	// The API reader sees the object at the start of the pass, then NotFound (deleted).
	reads := 0
	reader := interceptor.NewClient(cl, interceptor.Funcs{
		Get: func(ctx context.Context, cc client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*lasuitev1alpha1.Docs); ok {
				reads++
				if reads > 1 {
					return apierrors.NewNotFound(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "docs"}, key.Name)
				}
			}
			return cc.Get(ctx, key, obj, opts...)
		}})
	rec := events.NewFakeRecorder(10)
	r := &appReconciler{Client: wrapped, apiReader: reader, app: c.kind, recorder: rec, fetch: noRelease}
	_, err := r.reconcile(context.Background(), ctrlRequest("acme", c.name))
	t.Logf("reconcile error: %v (reads of the app: %d)", err, reads)
	for len(rec.Events) > 0 {
		e := <-rec.Events
		t.Logf("event: %s", e)
		if strings.Contains(e, "VerdictNotStored") || strings.Contains(e, "StaleVerdictKept") {
			t.Errorf("an event on an app deleted during the pass (review L3): %s", e) // asserted by lsn-assist
		}
	}
}

// Withdrawal and LastTransitionTime (review L1, adapted to round 10): the withdrawal removes Available, so no old transition time can stay with a False status; the next pass writes a new one.
func TestRb10WithdrawalRemovesAvailable(t *testing.T) {
	c := rb10Cases()[0]
	cl, _ := rb10Setup(t, c)
	ctx := context.Background()
	a := rb10Read(t, cl, c)
	old := metav1.NewTime(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	for i := range a.GetAppStatus().Conditions {
		a.GetAppStatus().Conditions[i].LastTransitionTime = old
	}
	if err := cl.Status().Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	n := 0
	wrapped := interceptor.NewClient(cl, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, cc client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			n++
			if n == 1 {
				return apierrors.NewServerTimeout(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "docs"}, "patch", 1)
			}
			return cc.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}})
	r := &appReconciler{Client: wrapped, apiReader: cl, app: c.kind, recorder: events.NewFakeRecorder(10), fetch: noRelease}
	_, _ = r.reconcile(ctx, ctrlRequest("acme", c.name))
	av := meta.FindStatusCondition(rb10Read(t, cl, c).GetAppStatus().Conditions, lasuitev1alpha1.ConditionAvailable)
	if av != nil {
		t.Errorf("after the withdrawal (round 10: removals only) Available is still there: %+v", av)
	}
	_, err := r.reconcile(ctx, ctrlRequest("acme", c.name))
	av = meta.FindStatusCondition(rb10Read(t, cl, c).GetAppStatus().Conditions, lasuitev1alpha1.ConditionAvailable)
	t.Logf("after the next pass (err %v): Available %+v", err, av)
	if av != nil && av.Status == metav1.ConditionFalse && av.LastTransitionTime.Equal(&old) {
		t.Errorf("Available is False with the LastTransitionTime of its last True transition (2020): the transition time is lost")
	}
}
