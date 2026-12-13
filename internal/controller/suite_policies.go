/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"os"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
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
	egressName := infra.ShortName(s.Name, infra.EgressNoMetadataSuffix, 63)
	keepEgress := false
	settings := sp.Spec.Network.Policies
	if !settings.PoliciesEnabled() {
		apimeta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
		apimeta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
	} else {
		openshift := sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift
		exposed, err := r.exposedPods(ctx, s.Namespace, openshift)
		if err != nil {
			return err
		}
		docs, msgs := "", ""
		if s.Spec.Apps.Docs != nil && s.Spec.Apps.Docs.Enabled {
			docs = release.AppDocs
		}
		if s.Spec.Apps.Messages != nil && s.Spec.Apps.Messages.Enabled {
			msgs = release.AppMessages
		}
		balanced, err := r.loadBalancedPods(ctx, s)
		if err != nil {
			return err
		}
		apimeta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
		egress, err := egressDecision(ctx, r.Client, settings, s.Namespace, &s.Status.Conditions, s.Generation)
		if err != nil {
			// Whether the egress policy is wanted is not known: it is not applied, the one that is there stays,
			// and the rest of the policies go on.
			egressNotApplied(&s.Status.Conditions, s.Generation, s.Namespace, err)
			egress = false
			keepEgress = true
		}
		want = infra.SuitePolicies(infra.SuitePolicyParams{
			Namespace: s.Namespace, Suite: s.Name, OpenShift: openshift,
			IngressNamespaceLabels:      settings.IngressNamespaceLabels,
			MonitoringNamespaceLabels:   settings.MonitoringNamespaceLabels,
			OperatorNamespace:           os.Getenv(EnvOperatorNamespace),
			CloudNativePGNamespace:      settings.CloudNativePGNamespace,
			OpenSearchOperatorNamespace: settings.OpenSearchOperatorNamespace,
			EgressNoMetadata:            egress,
			Exposed:                     exposed,
			Docs:                        docs,
			LoadBalanced:                balanced,
			Messages:                    msgs,
		})
	}
	keep := map[string]bool{egressName: keepEgress}
	for _, np := range want {
		if err := r.applyOwned(ctx, s, np); err != nil {
			if np.Name == egressName {
				// An admission policy may refuse the egress policy: say that the block is not in force and
				// go on, the other policies and the rest of the Suite do not depend on it.
				egressNotApplied(&s.Status.Conditions, s.Generation, s.Namespace, err)
				keep[np.Name] = true
				continue
			}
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
	// The ports of each Service that a Route or an Ingress sends to; nil for all of them.
	services := map[string][]servicePortRef{}
	all := map[string]bool{}
	use := func(name string, ref *servicePortRef) {
		if ref == nil {
			all[name] = true
		}
		if _, ok := services[name]; !ok {
			services[name] = nil
		}
		if ref != nil {
			services[name] = append(services[name], *ref)
		}
	}
	if openshift {
		routes := &unstructured.UnstructuredList{}
		routes.SetGroupVersionKind(routeList)
		if err := r.List(ctx, routes, client.InNamespace(namespace), managed); err != nil &&
			!apimeta.IsNoMatchError(err) {
			return nil, err
		}
		for _, rt := range routes.Items {
			name, _, _ := unstructured.NestedString(rt.Object, "spec", "to", "name")
			if name == "" {
				continue
			}
			// spec.port.targetPort names a port of the Service, or a target port by number.
			// A Route without it reaches every port.
			target, _, _ := unstructured.NestedFieldNoCopy(rt.Object, "spec", "port", "targetPort")
			switch t := target.(type) {
			case string:
				use(name, &servicePortRef{name: t})
			case int64:
				use(name, &servicePortRef{number: int32(t)})
			default:
				use(name, nil)
			}
		}
	} else {
		ingresses := &networkingv1.IngressList{}
		if err := r.List(ctx, ingresses, client.InNamespace(namespace), managed); err != nil {
			return nil, err
		}
		backend := func(b *networkingv1.IngressServiceBackend) {
			if b == nil {
				return
			}
			use(b.Name, &servicePortRef{number: b.Port.Number, name: b.Port.Name})
		}
		for _, ing := range ingresses.Items {
			if b := ing.Spec.DefaultBackend; b != nil {
				backend(b.Service)
			}
			for _, rule := range ing.Spec.Rules {
				if rule.HTTP == nil {
					continue
				}
				for _, path := range rule.HTTP.Paths {
					backend(path.Backend.Service)
				}
			}
		}
	}
	var out []infra.ExposedPods
	for name, refs := range services {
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
			if !all[name] && !slices.ContainsFunc(refs, func(ref servicePortRef) bool { return ref.matches(port, target) }) {
				continue
			}
			if !slices.Contains(e.Ports, target) {
				e.Ports = append(e.Ports, target)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// loadBalancedPods returns the pods behind the inbound SMTP Service of Messages, which is the
// only Service of type LoadBalancer that the operator applies for an app, with its target
// port. The Service exists only while inbound mail is on, and so does its policy. The policy
// opens its pods to every source, so the Service must be the operator's: controlled by the
// Messages resource of the Suite, which the Suite controls, selecting the pymta pods of that
// Messages, and only the SMTP port is opened. A Service that a user made, with the label of the
// operator, opens nothing. An owner reference proves little, since it is the UID of an object that
// the user can read: what contains a forged one is the selector and the port, which only the
// pymta pods listen on (lsn-security C7).
func (r *SuiteReconciler) loadBalancedPods(ctx context.Context, s *lasuitev1alpha1.Suite) ([]infra.ExposedPods, error) {
	messages := &lasuitev1alpha1.Messages{}
	err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: release.AppMessages}, messages)
	if apierrors.IsNotFound(err) || (err == nil && !metav1.IsControlledBy(messages, s)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	services := &corev1.ServiceList{}
	if err := r.List(ctx, services, client.InNamespace(s.Namespace),
		client.MatchingLabels{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}); err != nil {
		return nil, err
	}
	var out []infra.ExposedPods
	for _, svc := range services.Items {
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer || !metav1.IsControlledBy(&svc, messages) ||
			!infra.InboundSMTPSelects(svc.Spec.Selector, messages.Name) {
			continue
		}
		e := infra.ExposedPods{Service: svc.Name, Selector: svc.Spec.Selector}
		for _, port := range svc.Spec.Ports {
			target := port.TargetPort
			if target.Type == intstr.Int && target.IntVal == 0 {
				target = intstr.FromInt32(port.Port)
			}
			smtp := intstr.FromInt32(infra.InboundSMTPPort)
			if slices.Contains(e.Ports, smtp) {
				continue
			}
			// The one port that is opened is the number 2525, whether the Service names it or not.
			named, err := r.resolvesToSMTP(ctx, messages, svc.Spec.Selector, target)
			if err != nil {
				return nil, err
			}
			if named {
				e.Ports = append(e.Ports, smtp)
			}
		}
		if len(e.Ports) > 0 {
			out = append(out, e)
		}
	}
	return out, nil
}

// resolvesToSMTP tells whether the target port of a Service is the inbound SMTP port: the number
// 2525, or a name that the pod template of a Deployment of the Messages resource, the one that
// the selector selects, gives to its container port 2525. The name is read from what the
// operator rendered, never from the Service alone and never from live pods, which a user can
// make and which come and go: no name opens a port that pymta does not listen on, and without
// the Deployment yet there is no policy yet.
func (r *SuiteReconciler) resolvesToSMTP(ctx context.Context, messages *lasuitev1alpha1.Messages,
	selector map[string]string, target intstr.IntOrString) (bool, error) {
	if target.Type == intstr.Int {
		return target.IntVal == infra.InboundSMTPPort, nil
	}
	deployments := &appsv1.DeploymentList{}
	if err := r.List(ctx, deployments, client.InNamespace(messages.Namespace)); err != nil {
		return false, err
	}
	found := false
	for i := range deployments.Items {
		d := &deployments.Items[i]
		if !metav1.IsControlledBy(d, messages) || !labels.SelectorFromSet(selector).Matches(labels.Set(d.Spec.Template.Labels)) {
			continue
		}
		for _, c := range d.Spec.Template.Spec.Containers {
			for _, p := range c.Ports {
				if p.Name != target.StrVal {
					continue
				}
				if p.ContainerPort != infra.InboundSMTPPort {
					return false, nil
				}
				found = true
			}
		}
	}
	return found, nil
}

// servicePortRef is a port of a Service that a Route or an Ingress sends to: by number or
// by name.
type servicePortRef struct {
	number int32
	name   string
}

// matches tells whether the reference names a port of a Service: an Ingress names the
// Service port by its number or name; a Route names it by name, or the target port by
// number.
func (ref servicePortRef) matches(port corev1.ServicePort, target intstr.IntOrString) bool {
	if ref.name != "" {
		return ref.name == port.Name
	}
	return ref.number == port.Port || (target.Type == intstr.Int && ref.number == target.IntVal)
}
