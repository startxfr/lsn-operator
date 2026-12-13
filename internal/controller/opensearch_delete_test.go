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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestDeleteOpenSearchAccessWithoutRight checks that a Suite is not stuck in deletion when the operator may no longer
// write in the platform namespace (ADR-0028), and that another error still stops the deletion.
func TestDeleteOpenSearchAccessWithoutRight(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}}}
	groupResource := schema.GroupResource{Resource: "secrets"}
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
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithInterceptorFuncs(interceptor.Funcs{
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
