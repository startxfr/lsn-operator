/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package access checks that a namespace is enrolled before the operator writes in it (ADR-0028): the cluster
// admin labelled it for the platform and bound the tenant role to the operator, so the operator has the right to
// write there. Nothing here grants a right; it only reads what the cluster admin did, and says what is missing.
package access

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// LabelTenantOf is the label that the cluster admin puts on a namespace to give it to a SuitePlatform: its value is the
// name of the platform. The admin of a namespace cannot change the labels of the Namespace object, so the label is the
// cluster admin's act.
const LabelTenantOf = "lasuite.startx.fr/tenant-of"

// TenantRole is the ClusterRole of the writes of the operator, and the name of the RoleBinding that binds it.
const TenantRole = "lsn-operator-tenant"

// Refusal says why the operator does not write in a namespace.
type Refusal struct {
	Reason  string
	Message string
}

// Checker reads the enrolment of namespaces. A positive answer of the access review is kept for TTL.
type Checker struct {
	// Reader reads the Namespace objects.
	Reader client.Reader
	// Review asks the API server whether the operator may write in a namespace; New sets it to a SelfSubjectAccessReview.
	Review func(ctx context.Context, namespace string) (bool, error)
	// OperatorNamespace and ServiceAccount name the subject of the RoleBinding that the message tells the admin to make.
	OperatorNamespace, ServiceAccount string
	// TTL is how long a namespace that was allowed is not asked about again.
	TTL time.Duration
	// NegativeTTL is how long a namespace that was refused is not asked about again: short, so that a RoleBinding that the
	// cluster admin has just made is seen soon, and a namespace that keeps being refused does not make an access review
	// at every reconcile. Zero asks every time.
	NegativeTTL time.Duration

	now     func() time.Time
	mu      sync.Mutex
	allowed map[string]time.Time
	denied  map[string]time.Time
}

// New makes a Checker that asks the API server through c. A SelfSubjectAccessReview needs no right: it is the question of
// the operator about its own rights, and the operator can ask nothing about anyone else.
func New(c client.Client, operatorNamespace, serviceAccount string) *Checker {
	return &Checker{Reader: c, OperatorNamespace: operatorNamespace, ServiceAccount: serviceAccount, TTL: 5 * time.Minute, NegativeTTL: 10 * time.Second,
		Review: func(ctx context.Context, namespace string) (bool, error) {
			review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: reviewAttributes(namespace)}}
			if err := c.Create(ctx, review); err != nil {
				return false, fmt.Errorf("ask whether the operator may write in %s: %w", namespace, err)
			}
			return review.Status.Allowed, nil
		}}
}

// reviewAttributes is the right that the access review asks about: to patch the Namespace object of the namespace. Only
// the tenant role, or a cluster admin, gives it. The admin of a namespace cannot, since they do not hold it and cannot
// bind a role that holds it, whereas they can give the operator any right they have themselves, such as creating
// Secrets: a review of that kind would be answered yes for a namespace that the cluster admin never enrolled.
func reviewAttributes(namespace string) *authorizationv1.ResourceAttributes {
	return &authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "patch", Resource: "namespaces", Name: namespace}
}

// Permissive is a Checker that asks nothing of the API server and allows every namespace that is not a system one. It
// serves the tests of the reconcilers, which run with the rights of an administrator.
func Permissive(r client.Reader) *Checker {
	return &Checker{Reader: r, OperatorNamespace: "lsn-operator-system", ServiceAccount: "lsn-operator-controller-manager",
		TTL: time.Minute, Review: func(context.Context, string) (bool, error) { return true, nil }}
}

// System tells whether a namespace belongs to the cluster: the operator never writes there, whatever the labels say.
func System(name string) bool {
	return name == "default" || name == "openshift" || strings.HasPrefix(name, "kube-") || strings.HasPrefix(name, "openshift-")
}

// Tenant checks the namespace of a Suite for the platform it names: it is not a system namespace, it carries the
// label of the platform, and the operator may write in it.
func (c *Checker) Tenant(ctx context.Context, namespace, platform string) (*Refusal, error) {
	if r := c.system(namespace); r != nil {
		return r, nil
	}
	ns := &corev1.Namespace{}
	if err := c.Reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return nil, err
	}
	if _, isPlatform := ns.Labels[lasuitev1alpha1.LabelPlatform]; isPlatform {
		return &Refusal{lasuitev1alpha1.ReasonNamespaceRefused, fmt.Sprintf(
			"the namespace %s is the namespace of a SuitePlatform (it carries %s): a Suite never runs there, where the "+
				"admin credentials of the external components are", namespace, lasuitev1alpha1.LabelPlatform)}, nil
	}
	if got := ns.Labels[LabelTenantOf]; got != platform {
		have := "no label " + LabelTenantOf
		if got != "" {
			have = fmt.Sprintf("%s=%s", LabelTenantOf, got)
		}
		return &Refusal{lasuitev1alpha1.ReasonNamespaceNotEnrolled, fmt.Sprintf(
			"the namespace %s is not enrolled for the SuitePlatform %s (it has %s): the cluster admin enrols it with "+
				"`kubectl label namespace %s %s=%s` and the RoleBinding below, and nothing is applied until then. %s",
			namespace, platform, have, namespace, LabelTenantOf, platform, c.binding(namespace))}, nil
	}
	return c.managed(ctx, namespace)
}

// Managed checks a namespace that has no platform to name, such as the one of an app without a Suite: it is not a
// system namespace and the operator may write in it.
func (c *Checker) Managed(ctx context.Context, namespace string) (*Refusal, error) {
	if r := c.system(namespace); r != nil {
		return r, nil
	}
	return c.managed(ctx, namespace)
}

func (c *Checker) system(namespace string) *Refusal {
	if namespace == c.OperatorNamespace {
		return &Refusal{lasuitev1alpha1.ReasonNamespaceRefused, fmt.Sprintf(
			"the namespace %s is the one where the operator runs: the operator never writes there", namespace)}
	}
	if System(namespace) {
		return &Refusal{lasuitev1alpha1.ReasonNamespaceRefused, fmt.Sprintf(
			"the namespace %s belongs to the cluster (default, kube-* and openshift-*): the operator never writes there", namespace)}
	}
	return nil
}

func (c *Checker) managed(ctx context.Context, namespace string) (*Refusal, error) {
	c.mu.Lock()
	at, ok := c.allowed[namespace]
	c.mu.Unlock()
	if ok && c.clock().Sub(at) < c.TTL {
		return nil, nil
	}
	refused := &Refusal{lasuitev1alpha1.ReasonNamespaceNotManaged, fmt.Sprintf(
		"the operator has no right to write in the namespace %s: the cluster admin binds the tenant role there, "+
			"and nothing is applied until then. %s", namespace, c.binding(namespace))}
	c.mu.Lock()
	at, ok = c.denied[namespace]
	c.mu.Unlock()
	if ok && c.clock().Sub(at) < c.NegativeTTL {
		return refused, nil
	}
	allowed, err := c.Review(ctx, namespace)
	if err != nil {
		return nil, err
	}
	if !allowed {
		c.mu.Lock()
		if c.denied == nil {
			c.denied = map[string]time.Time{}
		}
		c.denied[namespace] = c.clock()
		c.mu.Unlock()
		return refused, nil
	}
	c.mu.Lock()
	delete(c.denied, namespace)
	if c.allowed == nil {
		c.allowed = map[string]time.Time{}
	}
	c.allowed[namespace] = c.clock()
	c.mu.Unlock()
	return nil, nil
}

// Platform checks the namespace of a SuitePlatform: it exists (the operator does not create it), it is not a system
// namespace, and the operator may write in it. It returns the Namespace for the caller to look at its labels.
func (c *Checker) Platform(ctx context.Context, namespace string) (*corev1.Namespace, *Refusal, error) {
	if r := c.system(namespace); r != nil {
		return nil, r, nil
	}
	ns := &corev1.Namespace{}
	switch err := c.Reader.Get(ctx, client.ObjectKey{Name: namespace}, ns); {
	case apierrors.IsNotFound(err):
		return nil, &Refusal{lasuitev1alpha1.ReasonNamespaceNotManaged, fmt.Sprintf(
			"the namespace %s of the platform does not exist, and the operator does not create it: the cluster admin "+
				"creates it (`kubectl create namespace %s`) and binds the tenant role there. %s",
			namespace, namespace, c.binding(namespace))}, nil
	case err != nil:
		return nil, nil, err
	}
	if platform, tenant := ns.Labels[LabelTenantOf]; tenant {
		return ns, &Refusal{lasuitev1alpha1.ReasonNamespaceRefused, fmt.Sprintf(
			"the namespace %s is enrolled for the platform %s (it carries %s): a namespace of Suites is never the namespace "+
				"of a SuitePlatform", namespace, platform, LabelTenantOf)}, nil
	}
	r, err := c.managed(ctx, namespace)
	return ns, r, err
}

func (c *Checker) binding(namespace string) string {
	return fmt.Sprintf("kubectl -n %s create rolebinding %s --clusterrole=%s --serviceaccount=%s:%s",
		namespace, TenantRole, TenantRole, c.OperatorNamespace, c.ServiceAccount)
}

func (c *Checker) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}
