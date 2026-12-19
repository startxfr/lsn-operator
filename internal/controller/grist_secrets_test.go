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
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestGristOwnSecretsOnlyDoesNotTrustAnOwnerReference (review N2 of lsn-security): the check of the connection Secrets is skipped only for a Grist that a Suite of its namespace made: the Suite enables it
// and controls it, by name and UID. An owner reference that its user wrote decides nothing: a Grist that names a Suite that does not enable it, or an unrelated Suite, or a UID that is not the Suite's, is
// a Grist of a team, and the Secrets that the operator made for a Suite are refused to it.
func TestGristOwnSecretsOnlyDoesNotTrustAnOwnerReference(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	withGrist := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}}}
	withoutGrist := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "without", Namespace: "acme", UID: "u-without"},
		Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	// The secret that the operator made for a Suite, as the Secrets of its infrastructure carry the labels.
	made := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "suite-db", Namespace: "acme",
		Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "with"}}}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(withGrist, withoutGrist, made).Build(), app: gristApp{enabled: true}}

	grist := func(name string, owner *metav1.OwnerReference) *lasuitev1alpha1.Grist {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme"}}
		g.Spec.Connections.Database = &corev1.LocalObjectReference{Name: "suite-db"}
		if owner != nil {
			yes := true
			o := *owner
			o.APIVersion, o.Kind, o.Controller = lasuitev1alpha1.GroupVersion.String(), "Suite", &yes
			g.OwnerReferences = []metav1.OwnerReference{o}
		}
		return g
	}
	for _, tc := range []struct {
		name    string
		g       *lasuitev1alpha1.Grist
		refused bool
	}{
		{"a Grist of a team", grist("grist", nil), true},
		{"a forged owner: a Suite that does not enable Grist", grist("grist", &metav1.OwnerReference{Name: "without", UID: "u-without"}), true},
		{"a forged owner: a Suite that enables Grist, another name for the app", grist("mine", &metav1.OwnerReference{Name: "with", UID: "u-with"}), true},
		{"a forged owner: the right Suite, a UID that is not its", grist("grist", &metav1.OwnerReference{Name: "with", UID: "someone-elses"}), true},
		{"a forged owner: a Suite that does not exist", grist("grist", &metav1.OwnerReference{Name: "gone", UID: "u-gone"}), true},
		{"an owner that is not the controller", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			no := false
			g.OwnerReferences[0].Controller = &no
			return g
		}(), true},
		{"an owner of another kind with the name and the UID of the Suite", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			g.OwnerReferences[0].Kind = "Docs"
			return g
		}(), true},
		{"an owner of another API group with the name and the UID of the Suite", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			g.OwnerReferences[0].APIVersion = "example.com/v1"
			return g
		}(), true},
		{"the Grist that the Suite made: it enables it and controls it", grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := gristApp{enabled: true}.ownSecretsOnly(context.Background(), r, tc.g)
			if tc.refused && (s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused) {
				t.Fatalf("the Secret of a Suite is taken: %+v", s)
			}
			if !tc.refused && s != nil {
				t.Fatalf("refused: %+v", s)
			}
		})
	}
}
