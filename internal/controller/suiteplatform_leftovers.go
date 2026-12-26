/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// setIdentityLeftovers says, in a Warning condition that changes nothing else, which Suites of the platform still have clients in
// realms that they left (their condition IdentityLeftover, revocations that wait included, and the clients that a team reuses), and
// how many entries status.identityResiduals has for deleted Suites (user decision A). The condition of a Suite is written by the
// operator only: a team has no right on the status. It names Suites only, at most maxNamedSuites (M9 of lsn-security).
func (r *SuitePlatformReconciler) setIdentityLeftovers(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return err
	}
	var names []string
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.Spec.PlatformRef.Name == sp.Name &&
			meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover) != nil {
			names = append(names, identity.Owner(s))
		}
	}
	slices.Sort(names)
	residuals, dropped := len(sp.Status.IdentityResiduals), sp.Status.IdentityResidualsDropped
	if len(names) == 0 && residuals == 0 && dropped == 0 {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers)
		return nil
	}
	msg := ""
	if len(names) > 0 {
		msg = "the Suites " + cappedNames(names) + " still have clients in realms that they left (their condition IdentityLeftover)"
	}
	changed := 0
	for _, e := range sp.Status.IdentityResiduals {
		if e.Reason == residualEndpointChanged {
			changed++
		}
	}
	if left := residuals - changed; left > 0 {
		if msg != "" {
			msg += "; "
		}
		msg += fmt.Sprintf("deleted Suites left clients in Keycloak: %d entries in status.identityResiduals; on the Keycloak "+
			"that the platform names now, revoke them by hand, then remove them; an entry RecordMismatch is a residual for the "+
			"owner of that other Keycloak, nothing through a former URL: remove it once its residual is noted for the owner of that "+
			"other Keycloak; on this Keycloak, step c when steps d and c allow (identity.md, Cleaning up by hand, and The step of "+
			"v0.5 on a former Keycloak)", left)
	}
	if changed > 0 {
		if msg != "" {
			msg += "; "
		}
		// Never "revoke by hand": a live Suite still uses that realm, maybe on the same Keycloak (lsn-main's decision on S5).
		msg += fmt.Sprintf("%d entries EndpointChanged: a live Suite on a changed URL of the Keycloak; its clients on the former "+
			"Keycloak are a residual for its owner, nothing through a former URL; remove each entry once it is noted (identity.md)",
			changed)
	}
	if dropped > 0 {
		if msg != "" {
			msg += "; "
		}
		// It stays until the cluster admin clears status.identityResidualsDropped (S5 of lsn-main's review of 11fc4df1).
		msg += fmt.Sprintf("%d entries were dropped from the full status.identityResiduals (the operator log has them): handle "+
			"them, then remove status.identityResidualsDropped (identity.md)", dropped)
	}
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityLeftovers,
		Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonLeftovers, Message: msg})
	return nil
}
