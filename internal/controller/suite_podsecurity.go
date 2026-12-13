/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

const (
	labelPodSecurityEnforce = "pod-security.kubernetes.io/enforce"
	labelPodSecurityWarn    = "pod-security.kubernetes.io/warn"
	labelPodSecurityAudit   = "pod-security.kubernetes.io/audit"
	// annotationPodSecuritySetBy marks the namespaces whose Pod Security labels the operator wrote:
	// only those may be changed by a later release of the operator, which can raise them.
	annotationPodSecuritySetBy = "lsn.startx.fr/pod-security-set-by"
	podSecuritySetByValue      = "lsn-operator"
	podSecurityBaseline        = "baseline"
	podSecurityRestricted      = "restricted"
	// podSecurityWait is how long a Suite waits for the detection of its platform before it
	// looks again.
	podSecurityWait = 10 * time.Second
	// podSecurityWarnAfter is how long a Suite may wait for that detection before it says so in an event.
	podSecurityWarnAfter = 5 * time.Minute
)

// podSecurityLabels are the labels that the operator gives to the namespace of a Suite: the API
// server refuses what is root on the node (baseline), and says what the charts of the apps still
// lack to be restricted. Restricted becomes the enforced level once the charts comply
// (ADR-0023, amended on 2026-12-12: the Jobs of the Drive and Messages charts do not meet it on
// Kubernetes yet).
var podSecurityLabels = map[string]string{
	labelPodSecurityEnforce: podSecurityBaseline,
	labelPodSecurityWarn:    podSecurityRestricted,
	labelPodSecurityAudit:   podSecurityRestricted,
}

// reconcilePodSecurity gives the namespace of a Suite the Pod Security labels of
// podSecurityLabels, as a second line behind the check of the rendered workloads (ADR-0023,
// WP-0013 B1-psa): the API server refuses a privileged pod even if the operator has a bug.
//
// The operator marks the namespace with an annotation when it writes the labels. A namespace
// with the annotation is the operator's: it puts back any of the three labels that is missing or
// differs, which is how a later release raises them (to loosen them, remove the annotation). A
// namespace without the annotation that has an enforce label is the choice of its admin: it is
// never touched. One without either gets the three labels and the annotation: once it sets
// enforce, the operator owns all three, so a warn or audit label of an admin is replaced.
//
// It waits until the SuitePlatform has detected its platform (it returns how long to wait, and
// sets nothing): a label that went on an OpenShift namespace before the detection would stay,
// and would refuse for good the pods of the components that run under their own constraints. A
// platform of an unknown type counts as Kubernetes: it fails closed. OpenShift is left alone,
// where the security context constraints do that job.
func (r *SuiteReconciler) reconcilePodSecurity(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	switch sp.Status.DetectedPlatform {
	case "":
		// A detection that stays empty leaves the namespace without its second line, and nothing else
		// says it: after a while the Suite says it.
		if r.Recorder != nil && r.clock().Sub(s.CreationTimestamp.Time) > podSecurityWarnAfter {
			r.Recorder.Eventf(s, sp, corev1.EventTypeWarning, "PodSecurityPending", "Reconcile",
				"the Pod Security labels of the namespace wait for the SuitePlatform %s to detect its platform, which "+
					"it has not done in %d minutes: until then the namespace has no second line behind the check of the "+
					"rendered workloads; look at the conditions of the platform", sp.Name, int(podSecurityWarnAfter.Minutes()))
		}
		return podSecurityWait, nil
	case lasuitev1alpha1.PlatformOpenShift:
		return 0, nil
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Namespace}, ns); err != nil {
		return 0, fmt.Errorf("read the namespace of the Suite: %w", err)
	}
	_, ours := ns.Annotations[annotationPodSecuritySetBy]
	if _, set := ns.Labels[labelPodSecurityEnforce]; set && !ours {
		return 0, nil
	}
	patch := client.MergeFrom(ns.DeepCopy())
	changed := false
	if ns.Labels == nil {
		ns.Labels = map[string]string{}
	}
	for label, want := range podSecurityLabels {
		if ns.Labels[label] != want {
			ns.Labels[label] = want
			changed = true
		}
	}
	if !ours {
		if ns.Annotations == nil {
			ns.Annotations = map[string]string{}
		}
		ns.Annotations[annotationPodSecuritySetBy] = podSecuritySetByValue
		changed = true
	}
	if !changed {
		return 0, nil
	}
	if err := r.Patch(ctx, ns, patch); err != nil {
		return 0, fmt.Errorf("label the namespace of the Suite with its Pod Security levels: %w", err)
	}
	return 0, nil
}
