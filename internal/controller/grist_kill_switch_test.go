/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestTheFlagOffDeletesOnlyTheGristThatTheSuiteMade (D4, the user, 2026-12-22): the objects of a namespace are listed before and after the pass of a Suite whose operator runs without --enable-grist,
// and the difference is named: the Grist resource that the Suite controls, and nothing else. The Valkey of Grist with its volume, the claims of the doc workers, every Secret (the connections, the
// generated keys, the password of the Valkey), the Docs of the Suite, and a Grist that a team made with the same name in another namespace or that the Suite does not control, stay.
func TestTheFlagOffDeletesOnlyTheGristThatTheSuiteMade(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme, networkingv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	meta := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "acme"} }
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Apps: lasuitev1alpha1.SuiteApps{
			Docs:  &lasuitev1alpha1.SuiteApp{Enabled: true},
			Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
		Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": "g-uid", "docs": "d-uid"}}}
	grist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "g-uid", OwnerReferences: owner}}
	docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme", UID: "d-uid", OwnerReferences: owner}}
	objects := func() []client.Object {
		out := make([]client.Object, 0, 18)
		out = append(out, suite.DeepCopy(), grist.DeepCopy(), docs.DeepCopy())
		for _, name := range []string{infra.ValkeyName("with", infra.ValkeyGrist), infra.SecretName("with", "grist", infra.ConnectionDatabase),
			infra.SecretName("with", "grist", infra.ConnectionCache), infra.SecretName("with", "grist", infra.ConnectionObjectStorage), "grist-generated", "grist-values"} {
			out = append(out, &corev1.Secret{ObjectMeta: meta(name)})
		}
		out = append(out,
			&appsv1.StatefulSet{ObjectMeta: meta(infra.ValkeyName("with", infra.ValkeyGrist))},
			&corev1.Service{ObjectMeta: meta(infra.ValkeyName("with", infra.ValkeyGrist))},
			&corev1.PersistentVolumeClaim{ObjectMeta: meta("data-" + infra.ValkeyName("with", infra.ValkeyGrist) + "-0")},
			&corev1.PersistentVolumeClaim{ObjectMeta: meta("persist-grist-doc-0")},
			&corev1.PersistentVolumeClaim{ObjectMeta: meta("persist-grist-doc-1")},
			&corev1.ConfigMap{ObjectMeta: meta("grist-config")},
			&networkingv1.NetworkPolicy{ObjectMeta: meta("with-grist-valkey")},
			// A Grist of a team, in the namespace, that the Suite does not control: not the Suite's to delete (the name differs: the Suite's own is "grist").
			&lasuitev1alpha1.Grist{ObjectMeta: meta("team-grist")},
			// The same name in another namespace.
			&lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "other"}})
		return out
	}
	snapshot := func(c client.Client) []string {
		var out []string
		add := func(kind string, list client.ObjectList, names func() []string) {
			if err := c.List(context.Background(), list); err != nil {
				t.Fatal(err)
			}
			for _, n := range names() {
				out = append(out, kind+" "+n)
			}
		}
		grists, docsList, secrets, sets, services, claims, configs, policies :=
			&lasuitev1alpha1.GristList{}, &lasuitev1alpha1.DocsList{}, &corev1.SecretList{}, &appsv1.StatefulSetList{}, &corev1.ServiceList{},
			&corev1.PersistentVolumeClaimList{}, &corev1.ConfigMapList{}, &networkingv1.NetworkPolicyList{}
		add("Grist", grists, func() (n []string) {
			for _, o := range grists.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("Docs", docsList, func() (n []string) {
			for _, o := range docsList.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("Secret", secrets, func() (n []string) {
			for _, o := range secrets.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("StatefulSet", sets, func() (n []string) {
			for _, o := range sets.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("Service", services, func() (n []string) {
			for _, o := range services.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("PersistentVolumeClaim", claims, func() (n []string) {
			for _, o := range claims.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("ConfigMap", configs, func() (n []string) {
			for _, o := range configs.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		add("NetworkPolicy", policies, func() (n []string) {
			for _, o := range policies.Items {
				n = append(n, o.Namespace+"/"+o.Name)
			}
			return
		})
		slices.Sort(out)
		return out
	}
	removed := func(before, after []string) []string {
		var out []string
		for _, x := range before {
			if !slices.Contains(after, x) {
				out = append(out, x)
			}
		}
		return out
	}
	for _, tc := range []struct {
		name        string
		enableGrist bool
		want        []string
	}{
		{"the flag is off", false, []string{"Grist acme/grist"}},
		{"the flag is on", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects()...).WithStatusSubresource(&lasuitev1alpha1.Suite{}).Build()
			before := snapshot(c)
			rec := &fakeRecorder{}
			r := &SuiteReconciler{EnableGrist: tc.enableGrist, Client: c, Scheme: scheme, Recorder: rec}
			s := &lasuitev1alpha1.Suite{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(suite), s); err != nil {
				t.Fatal(err)
			}
			if err := r.deleteDisabledApps(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			got := removed(before, snapshot(c))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("deleted %v, want exactly %v", got, tc.want)
			}
			if len(tc.want) > 0 {
				if _, kept := s.Status.CreatedApps["grist"]; kept {
					t.Error("the record of the Grist is kept")
				}
				if _, kept := s.Status.CreatedApps["docs"]; !kept {
					t.Error("the record of Docs went with it")
				}
				if len(rec.events) != 1 {
					t.Errorf("events: %v", rec.events)
				}
			}
		})
	}
}

// TestTheKillSwitchThatIsForbiddenDoesNotHideTheRefusalOfTheNamespace (D4, the review of lsn-security): the operator deletes Grists only through the role of the tenant. In a namespace that was un-enrolled after its
// Grist was made, the delete is Forbidden; the pass says so in an event and goes on, so that the Suite writes why nothing is applied (the namespace is not enrolled). Any other error of the delete is returned.
func TestTheKillSwitchThatIsForbiddenDoesNotHideTheRefusalOfTheNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	for name, tc := range map[string]struct {
		deleteErr error
		wantErr   bool
		wantEvent bool
	}{
		"forbidden":              {apierrors.NewForbidden(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "grists"}, "grist", errors.New("denied")), false, true},
		"an error of the server": {apierrors.NewInternalError(errors.New("etcd")), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
				Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}, Apps: lasuitev1alpha1.SuiteApps{
					Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
				Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": "g-uid"}}}
			grist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "g-uid", OwnerReferences: owner}}
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "acme"}} // no label: the namespace is not enrolled
			sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite, grist, ns, sp).WithStatusSubresource(&lasuitev1alpha1.Suite{}).
				WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*lasuitev1alpha1.Grist); ok {
						return tc.deleteErr
					}
					return c.Delete(ctx, obj, opts...)
				}}).Build()
			rec := &fakeRecorder{}
			r := &SuiteReconciler{Client: c, Scheme: scheme, Recorder: rec,
				Access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa", TTL: time.Minute,
					Review: func(context.Context, string) (bool, error) { return true, nil }}}
			_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(suite)})
			if (err != nil) != tc.wantErr {
				t.Fatalf("error %v, want an error: %v", err, tc.wantErr)
			}
			event := slices.ContainsFunc(rec.events, func(e string) bool { return strings.HasPrefix(e, "GristKillSwitchForbidden: ") })
			if event != tc.wantEvent {
				t.Errorf("events %v, want the event: %v", rec.events, tc.wantEvent)
			}
			var stored lasuitev1alpha1.Suite
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(suite), &stored); err != nil {
				t.Fatal(err)
			}
			degraded := apimeta.FindStatusCondition(stored.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
			if tc.wantErr != (degraded == nil) {
				t.Errorf("the refusal of the namespace: condition %v, want it written: %v", degraded, !tc.wantErr)
			}
			if tc.wantEvent && (degraded == nil || !strings.Contains(degraded.Message, "keeps running")) {
				t.Errorf("the refusal does not say that the Grist keeps running: %v", degraded)
			}
		})
	}
}
