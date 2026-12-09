/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery/cached/memory"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// keycloakAPI is what a Keycloak operator serves: the Red Hat build of Keycloak operator
// and the community Keycloak operator serve the same API.
var keycloakAPI = providerAPI{
	name:         "a Keycloak operator (Red Hat build of Keycloak or the community operator)",
	groupVersion: "k8s.keycloak.org/v2alpha1", resources: []string{"keycloaks"},
}

// keycloakCRD is the CustomResourceDefinition that a Keycloak operator owns.
const keycloakCRD = "keycloaks.k8s.keycloak.org"

// KeycloakPackages are the OLM packages of the Keycloak operators.
var KeycloakPackages = []string{"rhbk-operator", "keycloak-operator"}

// keycloakRetry is when to check the Keycloak operator again while it is missing on OLM:
// the operator does not watch the OLM objects, so no event tells when it is installed.
const keycloakRetry = time.Minute

// olmGroup is the API group of OLM.
const olmGroup = "operators.coreos.com"

// OLM objects, read as unstructured: the operator does not depend on the OLM API types.
var (
	csvList           = schema.GroupVersionKind{Group: olmGroup, Version: "v1alpha1", Kind: "ClusterServiceVersionList"}
	subscriptionList  = schema.GroupVersionKind{Group: olmGroup, Version: "v1alpha1", Kind: "SubscriptionList"}
	operatorGroupList = schema.GroupVersionKind{Group: olmGroup, Version: "v1", Kind: "OperatorGroupList"}
	olmConfig         = schema.GroupVersionKind{Group: olmGroup, Version: "v1", Kind: "OLMConfig"}
)

// KeycloakChecker tells whether a Keycloak operator can manage a Keycloak resource in a
// namespace. retry is when to check again while it cannot (0 when a watch event will
// come, or when it can).
type KeycloakChecker interface {
	KeycloakMissing(ctx context.Context, namespace string) (msg string, retry time.Duration, err error)
}

// KeycloakMissing implements KeycloakChecker. The Keycloak API must be served. On OLM,
// an operator must also watch the namespace: a ClusterServiceVersion that owns the
// Keycloak CRD in phase Succeeded in the namespace, since OLM copies the CSV of an
// operator into every namespace it watches. When copied CSVs are disabled (OLMConfig
// disableCopiedCSVs), a Subscription to a Keycloak package whose OperatorGroup targets
// the namespace, or all namespaces, is enough. Without OLM the API is enough; a Keycloak
// resource that does not become ready tells the rest.
func (d DiscoveryProviders) KeycloakMissing(ctx context.Context, namespace string) (string, time.Duration, error) {
	msg, err := d.apiMissing(ctx, "identity", keycloakAPI)
	var pe *PendingError
	switch {
	case errors.As(err, &pe):
		return pe.Message, pe.RetryAfter, nil
	case err != nil || msg != "":
		return msg, 0, err
	case d.OLM == nil:
		return "", 0, nil
	}
	olm, err := d.served(csvList.GroupVersion().String(), "clusterserviceversions")
	if err != nil || !olm {
		return "", 0, err
	}
	ok, phase, err := d.keycloakCSV(ctx, namespace)
	switch {
	case err != nil:
		return "", 0, err
	case ok:
		return "", 0, nil
	case phase != "":
		return fmt.Sprintf("identity: the Keycloak operator in namespace %s is not ready (ClusterServiceVersion %s)",
			namespace, phase), keycloakRetry, nil
	}
	copied, err := d.copiedCSVs(ctx)
	if err != nil {
		return "", 0, err
	}
	if !copied {
		ok, err := d.keycloakSubscription(ctx, namespace)
		if err != nil || ok {
			return "", 0, err
		}
	}
	return fmt.Sprintf("identity: no Keycloak operator watches namespace %s: create an OLM Subscription to %s, "+
		"with an OperatorGroup that targets %s, or all namespaces", namespace, strings.Join(KeycloakPackages, " or "),
		namespace), keycloakRetry, nil
}

// served tells whether discovery lists resource in groupVersion.
func (d DiscoveryProviders) served(groupVersion, resource string) (bool, error) {
	list, err := d.Discovery.ServerResourcesForGroupVersion(groupVersion)
	switch {
	case apierrors.IsNotFound(err), errors.Is(err, memory.ErrCacheNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("discover %s: %w", groupVersion, err)
	}
	return slices.ContainsFunc(list.APIResources, func(r metav1.APIResource) bool { return r.Name == resource }), nil
}

// keycloakCSV looks in namespace for a ClusterServiceVersion that owns the Keycloak CRD:
// ok when one is Succeeded, otherwise the "name phase" of one that is not.
func (d DiscoveryProviders) keycloakCSV(ctx context.Context, namespace string) (ok bool, phase string, err error) {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(csvList)
	if err := d.OLM.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return false, "", fmt.Errorf("list the ClusterServiceVersions of namespace %s: %w", namespace, err)
	}
	for _, csv := range list.Items {
		owned, _, _ := unstructured.NestedSlice(csv.Object, "spec", "customresourcedefinitions", "owned")
		if !slices.ContainsFunc(owned, func(o any) bool {
			m, _ := o.(map[string]any)
			return m["name"] == keycloakCRD
		}) {
			continue
		}
		p, _, _ := unstructured.NestedString(csv.Object, "status", "phase")
		if p == "Succeeded" {
			return true, "", nil
		}
		if p == "" {
			p = "without a phase"
		} else {
			p = "in phase " + p
		}
		phase = csv.GetName() + " " + p
	}
	return false, phase, nil
}

// copiedCSVs tells whether OLM copies the CSVs into the watched namespaces, its default.
func (d DiscoveryProviders) copiedCSVs(ctx context.Context) (bool, error) {
	cfg := &unstructured.Unstructured{}
	cfg.SetGroupVersionKind(olmConfig)
	switch err := d.OLM.Get(ctx, client.ObjectKey{Name: "cluster"}, cfg); {
	case apierrors.IsNotFound(err), meta.IsNoMatchError(err):
		return true, nil
	case err != nil:
		return false, fmt.Errorf("read the OLMConfig: %w", err)
	}
	disabled, _, _ := unstructured.NestedBool(cfg.Object, "spec", "features", "disableCopiedCSVs")
	return !disabled, nil
}

// keycloakSubscription tells whether a Subscription to a Keycloak package has installed
// an operator whose OperatorGroup targets namespace or all namespaces.
func (d DiscoveryProviders) keycloakSubscription(ctx context.Context, namespace string) (bool, error) {
	subs := &unstructured.UnstructuredList{}
	subs.SetGroupVersionKind(subscriptionList)
	if err := d.OLM.List(ctx, subs); err != nil {
		return false, fmt.Errorf("list the Subscriptions: %w", err)
	}
	for _, sub := range subs.Items {
		pkg, _, _ := unstructured.NestedString(sub.Object, "spec", "name")
		installed, _, _ := unstructured.NestedString(sub.Object, "status", "installedCSV")
		if !slices.Contains(KeycloakPackages, pkg) || installed == "" {
			continue
		}
		groups := &unstructured.UnstructuredList{}
		groups.SetGroupVersionKind(operatorGroupList)
		if err := d.OLM.List(ctx, groups, client.InNamespace(sub.GetNamespace())); err != nil {
			return false, fmt.Errorf("list the OperatorGroups of namespace %s: %w", sub.GetNamespace(), err)
		}
		for _, og := range groups.Items {
			targets, _, _ := unstructured.NestedStringSlice(og.Object, "spec", "targetNamespaces")
			_, selector, _ := unstructured.NestedMap(og.Object, "spec", "selector")
			if (len(targets) == 0 && !selector) || slices.Contains(targets, namespace) {
				return true, nil
			}
		}
	}
	return false, nil
}
