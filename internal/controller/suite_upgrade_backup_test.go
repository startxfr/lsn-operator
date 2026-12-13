/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestBackupFailureSaysWhereTheCauseIs checks that the message of a failed backup points at the log of the
// plugin sidecar, where the cause is (the Backup only says "exit status 1"), and at the command to retry.
func TestBackupFailureSaysWhereTheCauseIs(t *testing.T) {
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns"}}
	s.Spec.Version, s.Status.Version = "2027.1.0-alpha.12", "2027.1.0-alpha.11"
	got := (&SuiteReconciler{}).backupFailure(s, "acme-pre-2027-1-0-alpha-12", "failed: rpc error: exit status 1")
	for _, want := range []string{"exit status 1", "kubectl -n ns logs -l cnpg.io/cluster=acme-postgresql -c plugin-barman-cloud",
		"kubectl -n ns delete backups.postgresql.cnpg.io acme-pre-2027-1-0-alpha-12", "the Suite keeps 2027.1.0-alpha.11"} {
		if !strings.Contains(got, want) {
			t.Errorf("message %q lacks %q", got, want)
		}
	}
}
