/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// p1bOwnNamespace is the namespace of sp as its platform pass leaves it: labelled with its name. The specs that run a Suite of sp on
// a fake client add it, since the Suite now reads that label live before any step (P1b).
func p1bOwnNamespace(sp *lasuitev1alpha1.SuitePlatform) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: sp.Name}}}
}
