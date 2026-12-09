/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func platform() *lasuitev1alpha1.SuitePlatform {
	return &lasuitev1alpha1.SuitePlatform{
		ObjectMeta: metav1.ObjectMeta{Name: "dev"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{
			Namespace: "lasuite-dev",
			Identity: lasuitev1alpha1.PlatformIdentity{Keycloak: lasuitev1alpha1.KeycloakSpec{
				Managed: true, Hostname: "auth-dev.apps.example.com", Instances: 2,
			}},
		},
	}
}

func field(t *testing.T, u *unstructured.Unstructured, path ...string) any {
	t.Helper()
	v, found, err := unstructured.NestedFieldNoCopy(u.Object, path...)
	if err != nil || !found {
		t.Fatalf("%v: not found (%v)", path, err)
	}
	return v
}

func TestKeycloakIngressTrust(t *testing.T) {
	u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{Secret: "dev-keycloak-ingress-trust", Hash: "abc"})
	if field(t, u, "spec", "truststores", "ingress", "secret", "name") != "dev-keycloak-ingress-trust" ||
		field(t, u, "spec", "truststores", "database", "secret", "name") != "dev-keycloak-db-trust" {
		t.Errorf("truststores %v", field(t, u, "spec", "truststores"))
	}
	env := field(t, u, "spec", "env").([]any)
	if !slices.ContainsFunc(env, func(e any) bool {
		m := e.(map[string]any)
		return m["name"] == "LSN_INGRESS_TRUST_HASH" && m["value"] == "abc"
	}) {
		t.Errorf("env %v", env)
	}
}

func TestKeycloak(t *testing.T) {
	u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{})
	if u.GetName() != "dev-keycloak" || u.GetNamespace() != "lasuite-dev" || u.GetKind() != "Keycloak" ||
		u.GetAPIVersion() != "k8s.keycloak.org/v2beta1" {
		t.Fatalf("object %s %s/%s", u.GetAPIVersion(), u.GetNamespace(), u.GetName())
	}
	for path, want := range map[string]any{
		"instances":                   int64(2),
		"hostname.hostname":           "https://auth-dev.apps.example.com",
		"hostname.backchannelDynamic": true,
		"http.httpEnabled":            true,
		"proxy.headers":               "xforwarded",
		"ingress.enabled":             false,
		"db.url": "jdbc:postgresql://dev-keycloak-db-rw:5432/keycloak?sslmode=verify-full" +
			"&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
		"db.usernameSecret.name":           "dev-keycloak-db-app",
		"db.passwordSecret.key":            "password",
		"truststores.database.secret.name": "dev-keycloak-db-trust",
		"resources.limits.memory":          "1536Mi",
		"resources.requests.memory":        "768Mi",
	} {
		got := field(t, u, append([]string{"spec"}, strings.Split(path, ".")...)...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("spec.%s = %v, want %v", path, got, want)
		}
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", "scheduling"); found {
		t.Error("no placement, no scheduling")
	}
	if u.GetLabels()[lasuitev1alpha1.LabelPlatform] != "dev" {
		t.Errorf("labels %v", u.GetLabels())
	}
	// The object must survive a JSON round trip, as server-side apply sends it.
	if _, err := json.Marshal(u.Object); err != nil {
		t.Fatal(err)
	}
}

func TestScheduling(t *testing.T) {
	sp := platform()
	sp.Spec.Placement = &lasuitev1alpha1.Placement{
		NodeSelector: map[string]string{"zone": "a", "node-role.kubernetes.io/lasuite": ""},
		Tolerations:  []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpExists}},
		Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{
				{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpIn, Values: []string{"ssd"}}}},
				{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpIn, Values: []string{"nvme"}}}},
			}},
		}},
		PriorityClassName: "lasuite",
	}
	u := Keycloak(sp, ManagedConnection(sp), IngressTrust{})
	terms := field(t, u, "spec", "scheduling", "affinity", "nodeAffinity",
		"requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms").([]any)
	if len(terms) != 2 {
		t.Fatalf("%d terms, want the 2 of the placement", len(terms))
	}
	// Each ORed term gets the node selector, ANDed, in key order.
	for i, term := range terms {
		exprs := term.(map[string]any)["matchExpressions"].([]any)
		keys := make([]string, 0, len(exprs))
		for _, e := range exprs {
			keys = append(keys, e.(map[string]any)["key"].(string))
		}
		if !reflect.DeepEqual(keys, []string{"disk", "node-role.kubernetes.io/lasuite", "zone"}) {
			t.Errorf("term %d keys %v", i, keys)
		}
	}
	if field(t, u, "spec", "scheduling", "priorityClassName") != "lasuite" {
		t.Error("priorityClassName")
	}
	if len(field(t, u, "spec", "scheduling", "tolerations").([]any)) != 1 {
		t.Error("tolerations")
	}
	// The placement of the platform is not changed.
	if n := len(sp.Spec.Placement.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.
		NodeSelectorTerms[0].MatchExpressions); n != 1 {
		t.Errorf("the platform placement was changed: %d expressions", n)
	}

	// A node selector alone makes one term.
	sp.Spec.Placement = &lasuitev1alpha1.Placement{NodeSelector: map[string]string{"zone": "a"}}
	terms = field(t, Keycloak(sp, ManagedConnection(sp), IngressTrust{}), "spec", "scheduling", "affinity", "nodeAffinity",
		"requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms").([]any)
	if len(terms) != 1 {
		t.Errorf("%d terms, want 1", len(terms))
	}
}

func TestExposure(t *testing.T) {
	r := Route(platform())
	if r.GetName() != "dev-keycloak" || field(t, r, "spec", "host") != "auth-dev.apps.example.com" ||
		field(t, r, "spec", "to", "name") != "dev-keycloak-service" ||
		field(t, r, "spec", "tls", "termination") != "edge" ||
		field(t, r, "spec", "tls", "insecureEdgeTerminationPolicy") != "Redirect" {
		t.Errorf("route %v", r.Object)
	}
	i := Ingress(platform())
	rule := field(t, i, "spec", "rules").([]any)[0].(map[string]any)
	path := rule["http"].(map[string]any)["paths"].([]any)[0].(map[string]any)
	svc := path["backend"].(map[string]any)["service"].(map[string]any)
	if rule["host"] != "auth-dev.apps.example.com" || svc["name"] != "dev-keycloak-service" ||
		svc["port"].(map[string]any)["number"] != int64(8080) {
		t.Errorf("ingress %v", i.Object)
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(i.Object, "spec", "tls"); found || len(i.GetAnnotations()) > 0 {
		t.Errorf("TLS without issuerRef: %v", i.Object)
	}

	for kind, annotation := range map[string]string{"": "cert-manager.io/cluster-issuer", "Issuer": "cert-manager.io/issuer"} {
		sp := platform()
		sp.Spec.Network.TLS.IssuerRef = &lasuitev1alpha1.IssuerReference{Name: "acme", Kind: kind}
		i = Ingress(sp)
		tls := field(t, i, "spec", "tls").([]any)[0].(map[string]any)
		if i.GetAnnotations()[annotation] != "acme" || tls["secretName"] != "dev-keycloak-tls" ||
			tls["hosts"].([]any)[0] != "auth-dev.apps.example.com" {
			t.Errorf("TLS with issuerRef of kind %q: %v", kind, i.Object)
		}
	}
}

func TestKeycloakReady(t *testing.T) {
	kc := func(conds ...map[string]any) *unstructured.Unstructured {
		u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{})
		list := make([]any, 0, len(conds))
		for _, c := range conds {
			list = append(list, c)
		}
		if len(list) > 0 {
			_ = unstructured.SetNestedSlice(u.Object, list, "status", "conditions")
		}
		return u
	}
	cases := []struct {
		u     *unstructured.Unstructured
		ready bool
		msg   string
	}{
		{kc(), false, "Keycloak dev-keycloak is starting"},
		{kc(map[string]any{"type": "Ready", "status": "True"}), true, "Keycloak dev-keycloak is ready"},
		{kc(map[string]any{"type": "Ready", "status": "False", "message": "Waiting for more replicas"},
			map[string]any{"type": "HasErrors", "status": "False", "message": ""}),
			false, "Keycloak dev-keycloak is not ready: Waiting for more replicas"},
		{kc(map[string]any{"type": "Ready", "status": "False"},
			map[string]any{"type": "HasErrors", "status": "True", "message": "Secret dev-keycloak-db-app not found"}),
			false, "Keycloak dev-keycloak has errors: Secret dev-keycloak-db-app not found"},
	}
	for i, c := range cases {
		ready, msg := KeycloakReady(c.u)
		if ready != c.ready || msg != c.msg {
			t.Errorf("case %d: %v %q, want %v %q", i, ready, msg, c.ready, c.msg)
		}
	}
}
