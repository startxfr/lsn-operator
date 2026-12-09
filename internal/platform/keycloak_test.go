/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// The installed ClusterServiceVersions of the Subscriptions in the tests.
const (
	rhbkCSV      = "rhbk-operator.v26.6.9"
	communityCSV = "keycloak-operator.v26.6.0"
)

func olmObject(apiVersion, kind, namespace, name string, fields map[string]any) client.Object {
	u := &unstructured.Unstructured{Object: fields}
	if u.Object == nil {
		u.Object = map[string]any{}
	}
	u.SetAPIVersion(apiVersion)
	u.SetKind(kind)
	u.SetNamespace(namespace)
	u.SetName(name)
	return u
}

func keycloakCSV(namespace, phase string) client.Object {
	return olmObject("operators.coreos.com/v1alpha1", "ClusterServiceVersion", namespace, rhbkCSV, map[string]any{
		"spec": map[string]any{"customresourcedefinitions": map[string]any{"owned": []any{
			map[string]any{"name": "keycloakrealmimports.k8s.keycloak.org"},
			map[string]any{"name": "keycloaks.k8s.keycloak.org"},
		}}},
		"status": map[string]any{"phase": phase},
	})
}

func subscription(namespace, pkg, installed string) client.Object {
	return olmObject("operators.coreos.com/v1alpha1", "Subscription", namespace, pkg, map[string]any{
		"spec":   map[string]any{"name": pkg},
		"status": map[string]any{"installedCSV": installed},
	})
}

func operatorGroup(namespace string, targets ...any) client.Object {
	spec := map[string]any{}
	if len(targets) > 0 {
		spec["targetNamespaces"] = targets
	}
	return olmObject("operators.coreos.com/v1", "OperatorGroup", namespace, "og", map[string]any{"spec": spec})
}

func noCopiedCSVs() client.Object {
	return olmObject("operators.coreos.com/v1", "OLMConfig", "", "cluster", map[string]any{
		"spec": map[string]any{"features": map[string]any{"disableCopiedCSVs": true}},
	})
}

func TestKeycloakMissing(t *testing.T) {
	const ns = "lasuite-dev"
	keycloak := &metav1.APIResourceList{GroupVersion: "k8s.keycloak.org/v2alpha1",
		APIResources: []metav1.APIResource{{Name: "keycloaks"}, {Name: "keycloakrealmimports"}}}
	olmAPI := &metav1.APIResourceList{GroupVersion: "operators.coreos.com/v1alpha1",
		APIResources: []metav1.APIResource{{Name: "clusterserviceversions"}, {Name: "subscriptions"}}}
	noWatch := "identity: no Keycloak operator watches namespace lasuite-dev: create an OLM Subscription to " +
		"rhbk-operator or keycloak-operator, with an OperatorGroup that targets lasuite-dev, or all namespaces"
	cases := []struct {
		name      string
		apis      []*metav1.APIResourceList
		olm       bool
		objects   []client.Object
		want      string
		wantRetry time.Duration
	}{
		{name: "no Keycloak API", want: "identity: a Keycloak operator (Red Hat build of Keycloak or the community " +
			"operator) is not installed (API k8s.keycloak.org/v2alpha1 is not served)"},
		{name: "Kubernetes: the API is enough", apis: []*metav1.APIResourceList{keycloak}, olm: true},
		{name: "CSV succeeded in the namespace", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{keycloakCSV(ns, "Succeeded")}},
		{name: "CSV installing", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{keycloakCSV(ns, "Installing")}, wantRetry: time.Minute,
			want: "identity: the Keycloak operator in namespace lasuite-dev is not ready " +
				"(ClusterServiceVersion rhbk-operator.v26.6.9 in phase Installing)"},
		{name: "CSV in another namespace only", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{keycloakCSV("lasuite-prod", "Succeeded")}, want: noWatch, wantRetry: time.Minute},
		{name: "copied CSVs disabled, global operator", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{noCopiedCSVs(), subscription("openshift-operators", "keycloak-operator", communityCSV),
				operatorGroup("openshift-operators")}},
		{name: "copied CSVs disabled, operator for another namespace", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{noCopiedCSVs(), subscription("lasuite-prod", "rhbk-operator", rhbkCSV),
				operatorGroup("lasuite-prod", "lasuite-prod")}, want: noWatch, wantRetry: time.Minute},
		{name: "copied CSVs disabled, operator for this namespace", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{noCopiedCSVs(), subscription(ns, "rhbk-operator", rhbkCSV),
				operatorGroup(ns, ns)}},
		{name: "copied CSVs disabled, subscription not installed", apis: []*metav1.APIResourceList{keycloak, olmAPI}, olm: true,
			objects: []client.Object{noCopiedCSVs(), subscription(ns, "rhbk-operator", ""), operatorGroup(ns, ns)},
			want:    noWatch, wantRetry: time.Minute},
	}
	for _, c := range cases {
		d := fakeDiscovery()
		d.Resources = c.apis
		p := DiscoveryProviders{Discovery: d}
		if c.olm {
			p.OLM = fake.NewClientBuilder().WithScheme(runtime.NewScheme()).WithObjects(c.objects...).Build()
		}
		got, retry, err := p.KeycloakMissing(context.Background(), ns)
		if err != nil || got != c.want || retry != c.wantRetry {
			t.Errorf("%s: got %q, %v, %v; want %q, %v", c.name, got, retry, err, c.want, c.wantRetry)
		}
	}
}

func TestKeycloakMissingNamesTheOperators(t *testing.T) {
	if got := strings.Join(KeycloakPackages, ","); got != "rhbk-operator,keycloak-operator" {
		t.Errorf("packages %s", got)
	}
}
