/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// namespaceRole is who asks platformNamespaceVerdict about a namespace: the answer to a namespace with no platform label depends on
// it (P1b, the scope of lsn-security adopted by lsn-main).
type namespaceRole int

const (
	// roleSuite: the pass and the delete of a Suite, about the namespace of its platform (sp.Spec.Namespace). Only the label of that
	// platform goes on: a namespace that it has not labelled yet stops the Suite too.
	roleSuite namespaceRole = iota
	// rolePlatform: the pass of the platform itself, about its namespace, on a re-read after ensureNamespace labelled it. Only its own
	// label goes on.
	rolePlatform
	// roleCNPGRef: the namespace of a CloudNativePG cluster that the platform references, which normally carries no platform label.
	// No label, or the label of this platform, goes on to the checks of checkRefNamespace; the label of another platform stops.
	roleCNPGRef
)

// platformNamespaceVerdict reads the namespace live (reader is the API reader, never the cache) and says whether the operator may read
// or write in it for the platform named platform. It returns "" when it may, and otherwise the reason and the message of a condition.
// Every answer that is not the label of this platform (or no label, for roleCNPGRef) stops: a namespace that is not found, a read that
// is forbidden or fails, no label, the label of another platform. No caller reads or writes in the namespace before this verdict.
func platformNamespaceVerdict(ctx context.Context, reader client.Reader, namespace, platform string, role namespaceRole) (string, string) {
	ns := &corev1.Namespace{}
	err := reader.Get(ctx, client.ObjectKey{Name: namespace}, ns)
	switch {
	case apierrors.IsNotFound(err):
		return lasuitev1alpha1.ReasonNamespaceRefused, "namespace " + namespace + " of SuitePlatform " + platform +
			" does not exist: the operator reads and writes nothing for that platform there"
	case apierrors.IsForbidden(err):
		return lasuitev1alpha1.ReasonNamespaceRefused, "the operator may not read namespace " + namespace + " of SuitePlatform " +
			platform + ", so it cannot tell whose it is: it reads and writes nothing there"
	case err != nil:
		logf.FromContext(ctx).Error(err, "read the namespace of a platform", "namespace", namespace)
		return lasuitev1alpha1.ReasonNamespaceRefused, "the operator cannot read namespace " + namespace + " of SuitePlatform " +
			platform + " (the operator log has the error), so it cannot tell whose it is: it reads and writes nothing there"
	}
	owner, labelled := ns.Labels[lasuitev1alpha1.LabelPlatform]
	switch {
	case labelled && owner == platform:
		return "", ""
	case labelled: // a label value is at most 63 bytes: no bound needed in the message
		return lasuitev1alpha1.ReasonNamespaceConflict, "namespace " + namespace + " belongs to SuitePlatform " + owner +
			", not to " + platform + ": the operator reads and writes nothing there for " + platform
	case role == roleCNPGRef:
		return "", ""
	}
	return lasuitev1alpha1.ReasonNamespaceRefused, "namespace " + namespace + " has no label " + lasuitev1alpha1.LabelPlatform +
		" of SuitePlatform " + platform + " yet: the operator reads and writes nothing there for it until the platform labels it"
}

// platformNamespaceStop is platformNamespaceVerdict for a Suite (roleSuite), with the second trigger: a platform that reports a
// NamespaceConflict stops its Suites too, whatever the label says now.
func platformNamespaceStop(ctx context.Context, reader client.Reader, sp *lasuitev1alpha1.SuitePlatform) (string, string) {
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil &&
		c.Reason == lasuitev1alpha1.ReasonNamespaceConflict {
		return lasuitev1alpha1.ReasonNamespaceConflict, "SuitePlatform " + sp.Name + " reports a NamespaceConflict on namespace " +
			sp.Spec.Namespace + ": the operator reads and writes nothing there for this Suite until the platform is Available again"
	}
	return platformNamespaceVerdict(ctx, reader, sp.Spec.Namespace, sp.Name, roleSuite)
}
