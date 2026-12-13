/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestDeleteOpenSearchAccessWithoutRight checks that a Suite is not stuck in deletion when the operator may no longer
// write in the platform namespace (ADR-0028), and that another error still stops the deletion.
func TestDeleteOpenSearchAccessWithoutRight(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}}}
	groupResource := schema.GroupResource{Resource: "secrets"}
	// The Secret that this Suite made in the platform namespace.
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "platform-ns",
		Name: infra.OpenSearchUserSecretName("acme", "s"), Labels: infra.Labels("s")}}
	for _, tc := range []struct {
		name      string
		err       error
		wantErr   bool
		wantEvent bool
	}{
		{"forbidden: the operator lost its right", apierrors.NewForbidden(groupResource, "x", errors.New("no right")), false, true},
		{"not found: nothing to delete", apierrors.NewNotFound(groupResource, "x"), false, false},
		{"another error stops the deletion", apierrors.NewInternalError(errors.New("boom")), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, secret.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{
				Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error { return tc.err },
			}).Build()
			recorder := events.NewFakeRecorder(10)
			err := (&SuiteReconciler{Client: c, Recorder: recorder}).deleteOpenSearchAccess(context.Background(), suite)
			if (err != nil) != tc.wantErr {
				t.Errorf("error = %v, want error %v", err, tc.wantErr)
			}
			// The leftovers are named in a Warning event: nobody reads the log of the operator.
			select {
			case event := <-recorder.Events:
				if !tc.wantEvent || !strings.Contains(event, "Warning") || !strings.Contains(event, "Secret "+
					infra.OpenSearchUserSecretName("acme", "s")) {
					t.Errorf("event %q (wanted one: %v)", event, tc.wantEvent)
				}
			default:
				if tc.wantEvent {
					t.Error("no event names what is left")
				}
			}
		})
	}
}

// TestDeleteOpenSearchAccessOnlyWhatTheSuiteMade checks that an object of the platform namespace that does not carry the
// labels of this Suite is left alone, whatever its name (lsn-security S1).
func TestDeleteOpenSearchAccessOnlyWhatTheSuiteMade(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}}}
	name := infra.OpenSearchUserSecretName("acme", "s")
	for _, tc := range []struct {
		name   string
		labels map[string]string
		gone   bool
	}{
		{"made by this Suite", infra.Labels("s"), true},
		{"made by another Suite", infra.Labels("other"), false},
		{"no label at all", nil, false},
	} {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "platform-ns", Name: name, Labels: tc.labels}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, secret).Build()
		if err := (&SuiteReconciler{Client: c}).deleteOpenSearchAccess(context.Background(), suite); err != nil {
			t.Fatal(err)
		}
		err := c.Get(context.Background(), client.ObjectKey{Namespace: "platform-ns", Name: name}, &corev1.Secret{})
		if gone := apierrors.IsNotFound(err); gone != tc.gone {
			t.Errorf("%s: deleted = %v, want %v", tc.name, gone, tc.gone)
		}
	}
}

// TestDeleteOfASuiteThatIsNotEnrolled checks the deletion of a Suite (lsn-security S1): while the namespace is enrolled for
// the platform that the Suite names, what the Suite made on the platform side is deleted; otherwise it is left alone, an
// event says so, and the Suite is released.
func TestDeleteOfASuiteThatIsNotEnrolled(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name := infra.OpenSearchUserSecretName("acme", "s")
	for _, tc := range []struct {
		name       string
		tenantOf   string
		wantGone   bool
		wantEvent  bool
		platformOf string
	}{
		{"enrolled for the platform it names", "p", true, false, "p"},
		{"enrolled for another platform", "other", false, true, "p"},
		{"not enrolled at all", "", false, true, "p"},
	} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: tc.platformOf},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
		now := metav1.Now()
		suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", DeletionTimestamp: &now,
			Finalizers: []string{lasuitev1alpha1.Finalizer}},
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"},
				DeletionPolicy: lasuitev1alpha1.DeletionPolicyDelete}}
		labels := map[string]string{}
		if tc.tenantOf != "" {
			labels[access.LabelTenantOf] = tc.tenantOf
		}
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "acme", Labels: labels}}
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "platform-ns", Name: name, Labels: infra.Labels("s")}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, ns, secret).Build()
		recorder := events.NewFakeRecorder(10)
		r := &SuiteReconciler{Client: c, Recorder: recorder, Access: &access.Checker{Reader: c, OperatorNamespace: "ops",
			ServiceAccount: "sa", TTL: time.Minute, Review: func(context.Context, string) (bool, error) { return true, nil }}}
		if _, err := r.reconcileDelete(context.Background(), suite); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		err := c.Get(context.Background(), client.ObjectKey{Namespace: "platform-ns", Name: name}, &corev1.Secret{})
		if gone := apierrors.IsNotFound(err); gone != tc.wantGone {
			t.Errorf("%s: the Secret of the platform side is gone = %v, want %v", tc.name, gone, tc.wantGone)
		}
		select {
		case event := <-recorder.Events:
			if !tc.wantEvent || !strings.Contains(event, "PlatformCleanupSkipped") {
				t.Errorf("%s: event %q", tc.name, event)
			}
		default:
			if tc.wantEvent {
				t.Errorf("%s: no event", tc.name)
			}
		}
		// The Suite is released in every case: the finalizer is gone, so the fake client deleted it.
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(suite), &lasuitev1alpha1.Suite{}); !apierrors.IsNotFound(err) {
			t.Errorf("%s: the Suite was not released: %v", tc.name, err)
		}
	}
}
