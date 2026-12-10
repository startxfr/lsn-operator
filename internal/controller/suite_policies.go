/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// EnvOperatorNamespace is the namespace of the operator, set by the manager Deployment
// from the downward API.
const EnvOperatorNamespace = "POD_NAMESPACE"

var routeList = schema.GroupVersionKind{Group: "route.openshift.io", Version: "v1", Kind: "RouteList"}

// reconcilePolicies applies the NetworkPolicies of the Suite namespace (ADR-0019) and
// deletes those it no longer wants, all of them when the platform turns them off.
func (r *SuiteReconciler) reconcilePolicies(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) error {
	var want []*networkingv1.NetworkPolicy
	if settings := sp.Spec.Network.Policies; settings.PoliciesEnabled() {
		openshift := sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift
		exposed, err := r.exposedPods(ctx, s.Namespace, openshift)
		if err != nil {
			return err
		}
		docs := ""
		if s.Spec.Apps.Docs != nil && s.Spec.Apps.Docs.Enabled {
			docs = release.AppDocs
		}
		want = infra.SuitePolicies(infra.SuitePolicyParams{
			Namespace: s.Namespace, Suite: s.Name, OpenShift: openshift,
			IngressNamespaceLabels:    settings.IngressNamespaceLabels,
			MonitoringNamespaceLabels: settings.MonitoringNamespaceLabels,
			OperatorNamespace:         os.Getenv(EnvOperatorNamespace),
			Exposed:                   exposed,
			Docs:                      docs,
		})
	}
	keep := map[string]bool{}
	for _, np := range want {
		if err := r.applyOwned(ctx, s, np); err != nil {
			return fmt.Errorf("apply NetworkPolicy %s: %w", np.Name, err)
		}
		keep[np.Name] = true
	}
	existing := &networkingv1.NetworkPolicyList{}
	if err := r.List(ctx, existing, client.InNamespace(s.Namespace),
		client.MatchingLabels(infra.PolicyLabels(s.Name))); err != nil {
		return err
	}
	for i := range existing.Items {
		np := &existing.Items[i]
		if keep[np.Name] || !metav1.IsControlledBy(np, s) {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, np)); err != nil {
			return fmt.Errorf("delete NetworkPolicy %s: %w", np.Name, err)
		}
	}
	return nil
}

// exposedPods returns the pods behind the Routes (OpenShift) or Ingresses (Kubernetes)
// that the operator applied for apps in the namespace, with the target ports of their
// Services.
func (r *SuiteReconciler) exposedPods(ctx context.Context, namespace string, openshift bool) ([]infra.ExposedPods, error) {
	managed := client.MatchingLabels{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
	services := map[string]bool{}
	if openshift {
		routes := &unstructured.UnstructuredList{}
		routes.SetGroupVersionKind(routeList)
		if err := r.List(ctx, routes, client.InNamespace(namespace), managed); err != nil &&
			!apimeta.IsNoMatchError(err) {
			return nil, err
		}
		for _, rt := range routes.Items {
			if name, _, _ := unstructured.NestedString(rt.Object, "spec", "to", "name"); name != "" {
				services[name] = true
			}
		}
	} else {
		ingresses := &networkingv1.IngressList{}
		if err := r.List(ctx, ingresses, client.InNamespace(namespace), managed); err != nil {
			return nil, err
		}
		for _, ing := range ingresses.Items {
			if b := ing.Spec.DefaultBackend; b != nil && b.Service != nil {
				services[b.Service.Name] = true
			}
			for _, rule := range ing.Spec.Rules {
				if rule.HTTP == nil {
					continue
				}
				for _, path := range rule.HTTP.Paths {
					if path.Backend.Service != nil {
						services[path.Backend.Service.Name] = true
					}
				}
			}
		}
	}
	var out []infra.ExposedPods
	for name := range services {
		svc := &corev1.Service{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, svc); err != nil {
			if client.IgnoreNotFound(err) == nil {
				continue
			}
			return nil, err
		}
		e := infra.ExposedPods{Service: name, Selector: svc.Spec.Selector}
		for _, port := range svc.Spec.Ports {
			target := port.TargetPort
			if target.Type == intstr.Int && target.IntVal == 0 {
				target = intstr.FromInt32(port.Port)
			}
			e.Ports = append(e.Ports, target)
		}
		out = append(out, e)
	}
	return out, nil
}
