/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package platform detects whether the cluster is OpenShift or plain Kubernetes
// (ADR-0008).
package platform

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// RouteGroupVersion is served only by OpenShift.
const RouteGroupVersion = "route.openshift.io/v1"

// Detector tells which platform the cluster is.
type Detector interface {
	Detect(ctx context.Context) (lasuitev1alpha1.PlatformType, error)
}

// DiscoveryDetector detects the platform from the API groups the cluster serves.
type DiscoveryDetector struct {
	Discovery discovery.DiscoveryInterface
}

// Detect returns openshift when route.openshift.io/v1 is served, kubernetes otherwise.
func (d DiscoveryDetector) Detect(_ context.Context) (lasuitev1alpha1.PlatformType, error) {
	_, err := d.Discovery.ServerResourcesForGroupVersion(RouteGroupVersion)
	switch {
	case err == nil:
		return lasuitev1alpha1.PlatformOpenShift, nil
	case apierrors.IsNotFound(err):
		return lasuitev1alpha1.PlatformKubernetes, nil
	default:
		return "", fmt.Errorf("discover %s: %w", RouteGroupVersion, err)
	}
}

// Static always returns the same platform. Tests use it.
type Static lasuitev1alpha1.PlatformType

// Detect returns the static platform.
func (s Static) Detect(_ context.Context) (lasuitev1alpha1.PlatformType, error) {
	return lasuitev1alpha1.PlatformType(s), nil
}

// Resolve returns the platform a SuitePlatform uses: its spec.platform when it is not
// auto, the detected platform otherwise.
func Resolve(ctx context.Context, d Detector, spec lasuitev1alpha1.PlatformType) (lasuitev1alpha1.PlatformType, error) {
	if spec != "" && spec != lasuitev1alpha1.PlatformAuto {
		return spec, nil
	}
	return d.Detect(ctx)
}
