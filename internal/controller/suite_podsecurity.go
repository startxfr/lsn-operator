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
	// labelPodSecurityEnforce is the Pod Security Admission label that makes the API server
	// refuse the pods that break a Pod Security Standard.
	labelPodSecurityEnforce = "pod-security.kubernetes.io/enforce"
	// podSecurityRestricted is the strictest standard.
	podSecurityRestricted = "restricted"
)

// podSecurityWait is how long a Suite waits for the detection of its platform before it looks again.
const podSecurityWait = 10 * time.Second

// reconcilePodSecurity gives the namespace of a Suite the Pod Security label enforce=restricted, as
// a second line behind the check of the rendered workloads (ADR-0023, WP-0013 B1-psa): the API
// server refuses a privileged pod even if the operator has a bug.
//
// It waits until the SuitePlatform has detected its platform (it returns how long to wait, and
// sets nothing): a label that went on an OpenShift namespace before the detection would stay,
// since an existing label is kept, and would refuse for good the pods of the components that run
// under their own constraints. A platform of an unknown type counts as Kubernetes: it fails
// closed. A namespace that already has the label keeps its value, which is the choice of its
// admin. OpenShift is left alone, where the security context constraints do that job.
func (r *SuiteReconciler) reconcilePodSecurity(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	switch sp.Status.DetectedPlatform {
	case "":
		return podSecurityWait, nil
	case lasuitev1alpha1.PlatformOpenShift:
		return 0, nil
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Namespace}, ns); err != nil {
		return 0, fmt.Errorf("read the namespace of the Suite: %w", err)
	}
	if _, set := ns.Labels[labelPodSecurityEnforce]; set {
		return 0, nil
	}
	patch := client.MergeFrom(ns.DeepCopy())
	if ns.Labels == nil {
		ns.Labels = map[string]string{}
	}
	ns.Labels[labelPodSecurityEnforce] = podSecurityRestricted
	if err := r.Patch(ctx, ns, patch); err != nil {
		return 0, fmt.Errorf("label the namespace of the Suite with %s=%s: %w", labelPodSecurityEnforce,
			podSecurityRestricted, err)
	}
	return 0, nil
}
