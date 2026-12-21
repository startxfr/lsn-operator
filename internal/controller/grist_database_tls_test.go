/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestGristDatabaseOfTheSuiteNeedsTheSuiteTheUIDAndTheName (WP-0014 T13): the database Secret is "of the Suite", which makes the connection verify-full whatever its sslmode says, only when the Suite
// that made the Grist controls it by UID and its name is the one that the Suite records for the database of Grist. A label, a name alone, another owner or a Grist of a team are not.
func TestGristDatabaseOfTheSuiteNeedsTheSuiteTheUIDAndTheName(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec:   lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
		Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite).Build(), app: gristApp{enabled: true}}
	yes := true
	owner := func(uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: uid, Controller: &yes}}
	}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	secret := func(name string, owners []metav1.OwnerReference, labels map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owners, Labels: labels}}
	}
	grist := func(owners []metav1.OwnerReference) *lasuitev1alpha1.Grist {
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owners}}
	}
	labels := map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "with"}
	for _, tc := range []struct {
		name   string
		g      *lasuitev1alpha1.Grist
		secret *corev1.Secret
		want   bool
	}{
		{"the Secret that the Suite wrote for the Grist that it made", grist(owner("u-with")), secret(name, owner("u-with"), labels), true},
		{"the same, without the labels (a label decides nothing)", grist(owner("u-with")), secret(name, owner("u-with"), nil), true},
		{"the labels and the name, no owner", grist(owner("u-with")), secret(name, nil, labels), false},
		{"the owner, another name", grist(owner("u-with")), secret("with-grist-other", owner("u-with"), labels), false},
		{"the name, an owner with another UID", grist(owner("u-with")), secret(name, owner("someone-elses"), labels), false},
		{"the name, an owner that is not the controller", grist(owner("u-with")), func() *corev1.Secret {
			s := secret(name, owner("u-with"), labels)
			no := false
			s.OwnerReferences[0].Controller = &no
			return s
		}(), false},
		{"the name, an owner of another kind", grist(owner("u-with")), func() *corev1.Secret {
			s := secret(name, owner("u-with"), labels)
			s.OwnerReferences[0].Kind = "Docs"
			return s
		}(), false},
		{"a Grist of a team (no Suite made it)", grist(nil), secret(name, owner("u-with"), labels), false},
		{"a Grist that the Suite did not record", func() *lasuitev1alpha1.Grist {
			g := grist(owner("u-with"))
			g.UID = "made-by-a-user"
			return g
		}(), secret(name, owner("u-with"), labels), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.databaseOfTheSuite(context.Background(), tc.g, tc.secret)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("databaseOfTheSuite = %v, want %v", got, tc.want)
			}
		})
	}
}
