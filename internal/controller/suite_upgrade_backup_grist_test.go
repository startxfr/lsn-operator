/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestTheBackupBeforeAnUpgradeIgnoresGristWhileTheKindIsOff (review of lsn-security, S1): a Suite that enables only Grist, with backup settings on its PostgreSQL, makes no database while the operator
// runs without --enable-grist (infraApps). The backup before an upgrade must see no database either: it went on waiting for a cluster that is never made, and the upgrade stayed at UpgradeBackupPending forever,
// with the flag off, for a kind that the operator does not run.
func TestTheBackupBeforeAnUpgradeIgnoresGristWhileTheKindIsOff(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	suite := func() *lasuitev1alpha1.Suite {
		s := newSuite("only-grist")
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
			Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b/p", CredentialsSecretRef: corev1.LocalObjectReference{Name: "creds"}}})
		s.ObjectMeta = metav1.ObjectMeta{Name: "only-grist", Namespace: "acme"}
		return s
	}
	for _, tc := range []struct {
		name        string
		enableGrist bool
		wantReason  string
	}{
		{"the kind is off: no database, the upgrade goes on", false, lasuitev1alpha1.ReasonResolved},
		{"the kind is on: the cluster of the Suite is waited for", true, lasuitev1alpha1.ReasonUpgradeBackupPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := suite()
			r := &SuiteReconciler{EnableGrist: tc.enableGrist, Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
			r.backupBeforeUpgrade(context.Background(), s, newSuitePlatform("prod"), []string{"2027.1.0-alpha.9"})
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
			if c == nil || c.Reason != tc.wantReason {
				t.Fatalf("ReleaseResolved = %v, want the reason %s", c, tc.wantReason)
			}
		})
	}
}
