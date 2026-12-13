/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"sort"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// The egress policy of the operator (N2-min of WP-0013) allows every destination except the
// cloud metadata addresses. NetworkPolicies add up, so in a namespace where an administrator or a
// tenant restricts egress with a policy of their own, it would allow again what that policy
// forbids. The operator therefore applies it only in a namespace that has no egress policy that it
// does not own, and says so in the condition EgressPolicyByAdmin: the block of the metadata
// address then relies on the policy of the administrator, or on an AdminNetworkPolicy. A pod that
// the policy of the administrator does not select loses the block.

// restrictsEgress says whether a NetworkPolicy applies to egress: it lists the type, or it has
// egress rules (the type is then inferred).
func restrictsEgress(np *networkingv1.NetworkPolicy) bool {
	for _, t := range np.Spec.PolicyTypes {
		if t == networkingv1.PolicyTypeEgress {
			return true
		}
	}
	return len(np.Spec.PolicyTypes) == 0 && len(np.Spec.Egress) > 0
}

// ownedByOperator says whether a NetworkPolicy is one of those that the operator applies.
func ownedByOperator(np *networkingv1.NetworkPolicy) bool {
	return np.Labels[lasuitev1alpha1.LabelManagedBy] == lasuitev1alpha1.ManagedByValue
}

// foreignEgressPolicy returns the names of the egress NetworkPolicies of a namespace that the
// operator does not own, sorted and joined, or "" when there is none.
func foreignEgressPolicy(ctx context.Context, c client.Reader, namespace string) (string, error) {
	list := &networkingv1.NetworkPolicyList{}
	if err := c.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return "", fmt.Errorf("list the NetworkPolicies of %s: %w", namespace, err)
	}
	var names []string
	for i := range list.Items {
		if np := &list.Items[i]; restrictsEgress(np) && !ownedByOperator(np) {
			names = append(names, np.Name)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", "), nil
}

// egressDecision says whether the operator applies its egress policy in a namespace, and sets or
// removes the condition EgressPolicyByAdmin. The switch of the platform off, or an egress policy
// of the administrator, means no.
func egressDecision(ctx context.Context, c client.Reader, settings lasuitev1alpha1.NetworkPolicies, namespace string,
	conditions *[]metav1.Condition, generation int64) (bool, error) {
	if !settings.EgressNoMetadataEnabled() {
		meta.RemoveStatusCondition(conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
		return false, nil
	}
	by, err := foreignEgressPolicy(ctx, c, namespace)
	if err != nil {
		return false, err
	}
	if by == "" {
		meta.RemoveStatusCondition(conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
		return true, nil
	}
	meta.SetStatusCondition(conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionEgressPolicyByAdmin,
		Status: metav1.ConditionTrue, ObservedGeneration: generation, Reason: lasuitev1alpha1.ReasonAdminEgressPolicy,
		Message: fmt.Sprintf("the namespace %s has egress NetworkPolicies that the operator does not own (%s), so the "+
			"operator does not apply its own egress policy, which would allow again what they forbid: the block of the "+
			"cloud metadata address relies on your egress policies or on an AdminNetworkPolicy; a pod that they do not "+
			"select is not blocked", namespace, by)})
	return false, nil
}

// egressPolicyChanged maps a NetworkPolicy that restricts egress and is not the operator's to the
// requests of the objects that live in its namespace, found by list: a Suite of the namespace, or
// the SuitePlatform whose namespace it is. The operator applies its egress policy again once the
// last such policy is gone.
func egressPolicyChanged(list func(ctx context.Context, namespace string) []reconcile.Request) func(context.Context, client.Object) []reconcile.Request {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		np, ok := obj.(*networkingv1.NetworkPolicy)
		if !ok || ownedByOperator(np) || !restrictsEgress(np) {
			return nil
		}
		return list(ctx, np.Namespace)
	}
}

// reconcilePolicies applies the NetworkPolicy of the platform namespace, where the Keycloak that
// faces the internet runs: the egress policy of N2-min, by the same rule as in a Suite namespace.
// It deletes the policy when it is not wanted, and sets the conditions that say what is not in
// force: EgressPolicyByAdmin, and CloudNativePGNamespaceNotSet when the policies of the Suites
// match the CloudNativePG operator in any namespace (N1 of WP-0013).
func (r *SuitePlatformReconciler) reconcilePolicies(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	settings := sp.Spec.Network.Policies
	if settings.PoliciesEnabled() && settings.CloudNativePGNamespace == "" {
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet,
			Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonFieldEmpty,
			Message: "spec.network.policies.cloudNativePGNamespace is not set: the PostgreSQL pods of the Suites let in a pod " +
				"labelled as the CloudNativePG operator from any namespace (N1 of WP-0013 is not in force for CloudNativePG); " +
				"set the namespace where the operator runs (openshift-operators with OLM, cnpg-system with the upstream " +
				"manifest or chart, default-cloudnativedb with the Argo CD path of lsn-socle)"})
	} else {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet)
	}
	apply, err := egressDecision(ctx, r.Client, settings, sp.Spec.Namespace, &sp.Status.Conditions, sp.Generation)
	if err != nil {
		return err
	}
	name := infra.ShortName(sp.Name, infra.EgressNoMetadataSuffix, 63)
	if apply {
		np := infra.EgressNoMetadata(sp.Spec.Namespace, name, identity.Labels(sp.Name))
		if err := r.applyOwned(ctx, sp, toUnstructured(np)); err != nil {
			return fmt.Errorf("apply the egress NetworkPolicy of the platform namespace: %w", err)
		}
		return nil
	}
	existing := &networkingv1.NetworkPolicy{}
	err = r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: name}, existing)
	if apierrors.IsNotFound(err) || err == nil && !metav1.IsControlledBy(existing, sp) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the egress NetworkPolicy of the platform namespace: %w", err)
	}
	return client.IgnoreNotFound(r.Delete(ctx, existing))
}
