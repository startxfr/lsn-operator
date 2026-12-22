/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// The decision of gristApp.noLeftoverOIDC on the Secret <suite>-grist-oidc (lsn-security's R11 on ebd49f24, item 1): which Suites and platforms hold the Grist that a Suite owns, and which Secrets are
// leftovers. A fake client, no API server: every row names the state of the identity (a platform that manages the realms or not, a provider or clients of the Suite) and the shape of the Secret.
func TestGristWaitsOnALeftoverOIDCSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const secretName = "acme-grist-oidc"
	yes := true
	suiteOwner := func(uid string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: types.UID(uid), Controller: &yes}}
	}
	owner := func(apiVersion, kind string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: "x", UID: "u9", Controller: &yes}}
	}
	managed := lasuitev1alpha1.KeycloakSpec{Managed: true}
	externalManaged := lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged}}
	none := lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
	external := &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.com/realms/team"}
	clients := &lasuitev1alpha1.SuiteClients{}
	made := func(sec *corev1.Secret) { sec.OwnerReferences = suiteOwner("u1") }

	type tc struct {
		name      string
		keycloak  lasuitev1alpha1.KeycloakSpec
		external  *lasuitev1alpha1.ExternalOIDC
		clients   *lasuitev1alpha1.SuiteClients
		noSuite   bool
		noSecret  bool
		shape     func(*corev1.Secret)
		wait      bool
		wantState state
	}
	rows := []tc{
		// The identity of the Suite, with a Secret that the Suite made.
		{name: "a managed platform: the Secret is the operator's own", keycloak: managed, shape: made},
		{name: "an external Keycloak whose realms the operator manages: the same", keycloak: externalManaged, shape: made},
		{name: "a platform that stops managing the realms (None): a leftover", keycloak: none, shape: made, wait: true},
		{name: "an external provider of the Suite on a MANAGED platform (the main F24 route): a leftover", keycloak: managed, external: external, shape: made, wait: true},
		{name: "an external provider on a platform whose realms the operator manages: a leftover", keycloak: externalManaged, external: external, shape: made, wait: true},
		{name: "clients on a managed platform (ClientsRefused): left to clientsRefused", keycloak: managed, clients: clients, shape: made},
		{name: "clients on a platform that does not manage the realms: a leftover", keycloak: none, clients: clients, shape: made, wait: true},
		{name: "no Suite owns the Grist: its own Secret", keycloak: none, noSuite: true, shape: made},
		{name: "no Secret: the business of the connection check", keycloak: none, noSecret: true},
		// The shape of the Secret, where the Suite does not use the identity of the operator.
		{name: "controlled by a Suite of another UID (made again)", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = suiteOwner("u-old") }, wait: true},
		{name: "owned, not controlling, by a Suite", keycloak: none, shape: func(s *corev1.Secret) {
			s.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "other", UID: "u7"}}
		}, wait: true},
		{name: "the label of this Suite", keycloak: none, shape: func(s *corev1.Secret) { s.Labels = map[string]string{infra.LabelSuite: "acme"} }, wait: true},
		{name: "the label of another Suite", keycloak: none, shape: func(s *corev1.Secret) { s.Labels = map[string]string{infra.LabelSuite: "foo"} }, wait: true},
		{name: "the label of a Suite with an empty value", keycloak: none, shape: func(s *corev1.Secret) { s.Labels = map[string]string{infra.LabelSuite: ""} }, wait: true},
		{name: "managed-by lsn-operator", keycloak: none, shape: func(s *corev1.Secret) {
			s.Labels = map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
		}, wait: true},
		{name: "an owner of CloudNativePG", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = owner("postgresql.cnpg.io/v1", "Cluster") }, wait: true},
		{name: "an owner of OpenSearch", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = owner("opensearch.org/v1", "OpenSearchCluster") }, wait: true},
		{name: "an owner of Keycloak", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = owner("k8s.keycloak.org/v2alpha1", "Keycloak") }, wait: true},
		{name: "being deleted", keycloak: none, shape: func(s *corev1.Secret) {
			now := metav1.NewTime(time.Now())
			s.DeletionTimestamp, s.Finalizers = &now, []string{"example.com/hold"}
		}, wait: true},
		// What is the team's.
		{name: "no label, no owner: the team's", keycloak: none, shape: func(*corev1.Secret) {}},
		{name: "a label of another key", keycloak: none, shape: func(s *corev1.Secret) { s.Labels = map[string]string{"team": "x"} }},
		{name: "owned by External Secrets", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = owner("external-secrets.io/v1beta1", "ExternalSecret") }},
		{name: "owned by Sealed Secrets", keycloak: none, shape: func(s *corev1.Secret) { s.OwnerReferences = owner("bitnami.com/v1alpha1", "SealedSecret") }},
	}
	for _, tc := range rows {
		suite := newSuite("acme")
		suite.Namespace, suite.UID = "ns", "u1"
		suite.Spec.PlatformRef.Name = "p"
		suite.Spec.Identity = lasuitev1alpha1.SuiteIdentity{External: tc.external, Clients: tc.clients}
		suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		sp := newSuitePlatform("p")
		sp.Spec.Identity.Keycloak = tc.keycloak
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "ns"}}
		if !tc.noSuite {
			yes := true
			g.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: "u1", Controller: &yes}}
		}
		g.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: secretName}
		objs := []runtime.Object{suite, sp}
		if !tc.noSecret {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "ns"}, Data: map[string][]byte{"clientId": []byte("grist")}}
			tc.shape(sec)
			objs = append(objs, sec)
		}
		rec := &fakeRecorder{}
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build(), app: gristApp{enabled: true}, recorder: rec}
		stop := gristApp{enabled: true}.noLeftoverOIDC(context.Background(), r, g)
		if tc.wait {
			if stop == nil || stop.state != stateWaiting || stop.reason != lasuitev1alpha1.ReasonComponentNotReady || stop.requeue != trustWait {
				t.Errorf("%s: got %+v, want Waiting ComponentNotReady with requeue %v", tc.name, stop, trustWait)
				continue
			}
			if !strings.Contains(stop.message, secretName) || strings.Contains(stop.message, "grist\"") {
				t.Errorf("%s: the message %q must name the Secret and show no value", tc.name, stop.message)
			}
			if len(rec.events) != 1 || !strings.HasPrefix(rec.events[0], "OIDCSecretWaiting: ") {
				t.Errorf("%s: events %v, want one OIDCSecretWaiting", tc.name, rec.events)
			}
			continue
		}
		if stop != nil {
			t.Errorf("%s: got %+v, want no step", tc.name, stop)
		}
		if len(rec.events) != 0 {
			t.Errorf("%s: events %v, want none", tc.name, rec.events)
		}
	}
}

// The values check the Secret that they render (lsn-security's R11 on ebd49f24, item 5): the gate read one object, the values read another, and the decision about the Suite is taken again on the
// object that is rendered. Here the gate is never called: the values alone hold the Grist on a leftover, with the issuer of the old realm in it, and render nothing.
func TestGristValuesHoldTheLeftoverTheyRead(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	suite := newSuite("acme")
	suite.Namespace, suite.UID = "ns", "u1"
	suite.Spec.PlatformRef.Name = "p"
	suite.Spec.Identity = lasuitev1alpha1.SuiteIdentity{External: &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.com/realms/team"}}
	suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
	sp := newSuitePlatform("p")
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true}
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "ns", OwnerReferences: []metav1.OwnerReference{{
		APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: "u1", Controller: &yes}}}}
	g.Spec.Edition = lasuitev1alpha1.GristEditionCommunity
	openshift := false
	g.Spec.OpenShift = &openshift
	g.Spec.Hostname, g.Spec.UntrustedHostname, g.Spec.WorkersDomain = "grist.example.com", "content.example.net", "example.com"
	g.Spec.Connections = lasuitev1alpha1.AppConnections{Database: ref("db"), Cache: ref("cache"), ObjectStorage: ref("s3"), OIDC: ref("acme-grist-oidc")}
	secret := func(name string, data map[string]string, mod func(*corev1.Secret)) *corev1.Secret {
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns"}, StringData: data, Data: map[string][]byte{}}
		for k, v := range data {
			sec.Data[k] = []byte(v)
		}
		if mod != nil {
			mod(sec)
		}
		return sec
	}
	app := release.App{AllowedValues: []string{}, Images: []string{"registry.example.com/grist/grist@sha256:" + strings.Repeat("a", 64)}}
	for _, tc := range []struct {
		name string
		mod  func(*corev1.Secret)
		hold bool
	}{
		{"a Secret that the Suite made, on a Suite that gives its own provider", func(s *corev1.Secret) { s.OwnerReferences = suiteOwnerRef("u1") }, true},
		{"the team's Secret", nil, false},
	} {
		rec := &fakeRecorder{}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite, sp, secret("s3", map[string]string{"endpoint": "https://s3.example.com"}, nil),
			secret("acme-grist-oidc", map[string]string{"issuer": "https://sso.example.com/realms/old", "clientId": "grist", "clientSecret": "s"}, tc.mod)).Build()
		r := &appReconciler{Client: c, apiReader: c, app: gristApp{enabled: true}, recorder: rec}
		_, stop := gristApp{enabled: true}.valuesWithRelease(context.Background(), r, g, nil, app)
		held := stop != nil && stop.state == stateWaiting && strings.Contains(stop.message, "was made by the operator")
		if held != tc.hold {
			t.Errorf("%s: got %+v, want held %v", tc.name, stop, tc.hold)
		}
		if tc.hold && (len(rec.events) != 1 || !strings.HasPrefix(rec.events[0], "OIDCSecretWaiting: ")) {
			t.Errorf("%s: events %v, want one OIDCSecretWaiting", tc.name, rec.events)
		}
	}
}

func suiteOwnerRef(uid string) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: types.UID(uid), Controller: &yes}}
}
