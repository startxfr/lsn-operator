/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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

// egressRetry is when the operator tries again to apply an egress policy that was refused.
const egressRetry = time.Minute

// ownedByOperator says whether a NetworkPolicy is one of those that the operator applies: it has
// the label of the operator and its controller is a Suite or a SuitePlatform. The label alone is
// not enough: a copy of one of our policies that keeps the label must not silently cancel a
// restriction of the administrator.
func ownedByOperator(np *networkingv1.NetworkPolicy) bool {
	if np.Labels[lasuitev1alpha1.LabelManagedBy] != lasuitev1alpha1.ManagedByValue {
		return false
	}
	ref := metav1.GetControllerOf(np)
	if ref == nil || ref.Kind != kindSuite && ref.Kind != "SuitePlatform" {
		return false
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	return err == nil && gv.Group == lasuitev1alpha1.GroupVersion.Group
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

// egressFailure is why the operator could not do what it wants with its egress policy.
type egressFailure struct {
	// reason is the reason of the condition EgressPolicyApplied.
	reason string
	err    error
	// stale: a version of the policy that the operator applied earlier is still enforced.
	stale bool
}

// egressState is what a reconcile found about the egress policy of a namespace. It is computed
// first and written once, by setEgress: the conditions are only set or removed from it, never
// removed and set again, so that a failure that lasts does not change the status at every pass.
type egressState struct {
	// byAdmin lists the egress policies that the operator does not own, which make it step aside.
	byAdmin string
	// failure is not nil when the operator wanted to act and could not.
	failure *egressFailure
}

// reconcileEgressPolicy decides, then applies or deletes the egress policy of one namespace, for
// an owner (a Suite or a SuitePlatform). It touches no condition and returns no error: a failure
// is part of the state, so that the rest of the reconcile goes on. apply writes the policy.
func reconcileEgressPolicy(ctx context.Context, c client.Client, owner client.Object, settings lasuitev1alpha1.NetworkPolicies,
	namespace, name string, build func() *networkingv1.NetworkPolicy, apply func(*networkingv1.NetworkPolicy) error) egressState {
	key := client.ObjectKey{Namespace: namespace, Name: name}
	existing := &networkingv1.NetworkPolicy{}
	getErr := c.Get(ctx, key, existing)
	if getErr != nil && !apierrors.IsNotFound(getErr) {
		// The state of the policy is unknown, so what is there may still be enforced: not "NOT in force".
		return egressState{failure: &egressFailure{reason: lasuitev1alpha1.ReasonApplyFailed, stale: true,
			err: fmt.Errorf("read the egress NetworkPolicy %s: %w", name, getErr)}}
	}
	exists := getErr == nil
	mine := exists && metav1.IsControlledBy(existing, owner)

	remove := func(st egressState) egressState {
		if mine {
			if err := c.Delete(ctx, existing); client.IgnoreNotFound(err) != nil {
				st.failure = &egressFailure{reason: lasuitev1alpha1.ReasonDeleteFailed, stale: true,
					err: fmt.Errorf("delete the egress NetworkPolicy %s: %w", name, err)}
			}
		}
		return st
	}
	if !settings.EgressNoMetadataEnabled() {
		return remove(egressState{})
	}
	by, err := foreignEgressPolicy(ctx, c, namespace)
	if err != nil {
		// Whether the policy is wanted is not known: what is there stays.
		return egressState{failure: &egressFailure{reason: lasuitev1alpha1.ReasonApplyFailed, stale: mine, err: err}}
	}
	if by != "" {
		return remove(egressState{byAdmin: by})
	}
	if exists && !mine {
		return egressState{failure: &egressFailure{reason: lasuitev1alpha1.ReasonNameTaken,
			err: fmt.Errorf("a NetworkPolicy named %s is controlled by another object, or by none", name)}}
	}
	if err := apply(build()); err != nil {
		return egressState{failure: &egressFailure{reason: lasuitev1alpha1.ReasonApplyFailed, stale: mine,
			err: fmt.Errorf("apply the egress NetworkPolicy %s: %w", name, err)}}
	}
	return egressState{}
}

// stableError is what the condition says about an error: the reason and the code of an answer of the
// API server (an admission webhook that refuses may put a request id or a time in its text, which would
// change the status at every pass, and the write of the status wakes the watch). The full text goes in
// the event and the log, not in the status. Another error (a timeout, a dial error) is said in a fixed
// text: its own text may carry an address or a duration.
func stableError(err error) string {
	var st apierrors.APIStatus
	if errors.As(err, &st) {
		return fmt.Sprintf("the API server answered %s (HTTP %d)", apierrors.ReasonForError(err), st.Status().Code)
	}
	return "the request failed (the event and the operator log have the cause)"
}

// setEgress writes the state in the two conditions EgressPolicyByAdmin and EgressPolicyApplied: each
// is set (SetStatusCondition keeps its transition time while its status does not change) or
// removed, once. It returns the message of the failure when the failure is new, for an event and a
// log line: one per transition into the failure, not one per pass.
func setEgress(conditions *[]metav1.Condition, generation int64, namespace string, st egressState) (announce string) {
	if st.byAdmin == "" {
		meta.RemoveStatusCondition(conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
	} else {
		meta.SetStatusCondition(conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionEgressPolicyByAdmin,
			Status: metav1.ConditionTrue, ObservedGeneration: generation, Reason: lasuitev1alpha1.ReasonAdminEgressPolicy,
			Message: fmt.Sprintf("the namespace %s has egress NetworkPolicies that the operator does not own (%s), so the "+
				"operator does not apply its own egress policy, which would allow again what they forbid: the block of the "+
				"cloud metadata address relies on your egress policies or on an AdminNetworkPolicy; a pod that they do not "+
				"select is not blocked", namespace, st.byAdmin)})
	}
	if st.failure == nil {
		meta.RemoveStatusCondition(conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
		return ""
	}
	f := st.failure
	reason := f.reason
	if f.stale && reason == lasuitev1alpha1.ReasonApplyFailed {
		reason = lasuitev1alpha1.ReasonApplyFailedStale
	}
	// msg is the stable form of the cause, for the status; the raw cause goes in the event and the log
	stable := stableError(f.err)
	if reason == lasuitev1alpha1.ReasonNameTaken {
		stable = f.err.Error() // our own text, which does not vary
	}
	msg := buildEgressMessage(reason, namespace, stable)
	if prev := meta.FindStatusCondition(*conditions, lasuitev1alpha1.ConditionEgressPolicyApplied); prev == nil ||
		prev.Status != metav1.ConditionFalse || prev.Reason != reason || prev.Message != msg {
		// A new failure, a change of kind (stale to NOT in force is a worsening), or a change of cause under the same
		// kind (a timeout, then a refusal of an admission policy) is announced: the status holds the stable form only.
		announce = eventNote(namespace, reason, f.err)
	}
	meta.SetStatusCondition(conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionEgressPolicyApplied,
		Status: metav1.ConditionFalse, ObservedGeneration: generation, Reason: reason, Message: msg})
	return announce
}

// eventNoteMax is the longest note of an event of events.k8s.io, which the recorder does not truncate.
const eventNoteMax = 1024

// eventNote is the text of the event and of the log line: the raw cause first, because it is what the status
// does not keep, then a short line that says which block is affected. It is cut to eventNoteMax bytes on a
// rune boundary.
func eventNote(namespace, reason string, cause error) string {
	return capNote(fmt.Sprintf("%v (egress NetworkPolicy of the operator, namespace %s, %s)", cause, namespace, reason))
}

// capNote cuts a note of an event to eventNoteMax bytes, on a rune boundary: events.k8s.io refuses a longer note, and the recorder
// does not cut it, so the event would be lost.
func capNote(note string) string {
	if len(note) <= eventNoteMax {
		return note
	}
	cut := eventNoteMax
	for cut > 0 && !utf8.RuneStart(note[cut]) {
		cut--
	}
	return note[:cut]
}

// buildEgressMessage says what failed, in which of the four cases, with errText as the cause.
func buildEgressMessage(reason, namespace, errText string) string {
	var msg string
	switch reason {
	case lasuitev1alpha1.ReasonNameTaken:
		msg = fmt.Sprintf("the operator does not apply its egress NetworkPolicy in namespace %s: %v. The block of the cloud "+
			"metadata address is NOT in force there unless that policy blocks it", namespace, errText)
	case lasuitev1alpha1.ReasonDeleteFailed:
		msg = fmt.Sprintf("the egress NetworkPolicy of the operator in namespace %s could not be removed: %v. It stays in force "+
			"although spec.network.policies, or an egress policy of the administrator, asks for it to go. The operator tries "+
			"again in a minute", namespace, errText)
	case lasuitev1alpha1.ReasonApplyFailedStale:
		msg = fmt.Sprintf("the egress NetworkPolicy of the operator in namespace %s could not be brought up to date: %v. A previous "+
			"version of the policy is still enforced (stale) and may differ from spec.network.policies. The operator tries "+
			"again in a minute", namespace, errText)
	default:
		msg = fmt.Sprintf("the egress NetworkPolicy of the operator is NOT applied in namespace %s, so the block of the cloud "+
			"metadata address is NOT in force there: %v. The rest of the reconcile goes on and the operator tries again in "+
			"a minute. If an admission policy refuses an ipBlock of 0.0.0.0/0, allow it, or set "+
			"spec.network.policies.egressNoMetadata to false and block the address at the cluster (IMDS hop limit of 1, "+
			"AdminNetworkPolicy)", namespace, errText)
	}
	return msg
}

// announceEgress says a new failure of the egress policy in a Warning event and an error log line,
// once, when the condition turns False: a failure that lasts is otherwise only in the status.
func announceEgress(ctx context.Context, recorder events.EventRecorder, obj, related client.Object, msg string) {
	if msg == "" {
		return
	}
	logf.FromContext(ctx).Error(errors.New(msg), "the egress NetworkPolicy of the operator is not in force",
		"object", obj.GetName())
	if recorder != nil {
		recorder.Eventf(obj, related, corev1.EventTypeWarning, lasuitev1alpha1.ReasonEgressPolicyNotApplied, "Reconcile", "%s", msg)
	}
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

// reconcilePolicyConditions sets the condition CloudNativePGNamespaceNotSet: the policies of the
// Suites match the CloudNativePG operator in any namespace while the field is empty (N1 of
// WP-0013). It does not depend on the namespace, so it is set even while the namespace is not ready.
func (r *SuitePlatformReconciler) reconcilePolicyConditions(sp *lasuitev1alpha1.SuitePlatform) {
	settings := sp.Spec.Network.Policies
	if !settings.PoliciesEnabled() || settings.CloudNativePGNamespace != "" {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet)
		return
	}
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet,
		Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonFieldEmpty,
		Message: "spec.network.policies.cloudNativePGNamespace is not set: the PostgreSQL pods of the Suites let in a pod " +
			"labelled as the CloudNativePG operator from any namespace (N1 of WP-0013 is not in force for CloudNativePG); " +
			"set the namespace where the operator runs (openshift-operators with OLM, cnpg-system with the upstream " +
			"manifest or chart, default-cloudnativedb with the Argo CD path of lsn-socle)"})
}

// forgetEgressConditions removes the conditions of the egress policy, which cannot be evaluated
// while the platform namespace is not ready.
func (r *SuitePlatformReconciler) forgetEgressConditions(sp *lasuitev1alpha1.SuitePlatform) {
	meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
	meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
}

// reconcileEgress applies the egress policy of the platform namespace, where the Keycloak that
// faces the internet runs (N2-min of WP-0013), by the same rule as in a Suite namespace, and writes
// the conditions. It never fails: the failure is in the condition EgressPolicyApplied. It returns
// whether it failed, for the retry.
func (r *SuitePlatformReconciler) reconcileEgress(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) bool {
	name := infra.ShortName(sp.Name, infra.EgressNoMetadataPlatformSuffix, 63)
	st := reconcileEgressPolicy(ctx, r.Client, sp, sp.Spec.Network.Policies, sp.Spec.Namespace, name,
		func() *networkingv1.NetworkPolicy {
			return infra.EgressNoMetadata(sp.Spec.Namespace, name, identity.Labels(sp.Name))
		},
		func(np *networkingv1.NetworkPolicy) error { return r.applyOwned(ctx, sp, toUnstructured(np)) })
	announceEgress(ctx, r.Recorder, sp, nil, setEgress(&sp.Status.Conditions, sp.Generation, sp.Spec.Namespace, st))
	return st.failure != nil
}
