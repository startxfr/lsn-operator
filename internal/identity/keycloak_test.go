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
	u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{Secret: "dev-keycloak-ingress-trust", Hash: "abc"}, KeycloakTLS{})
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
	u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{}, KeycloakTLS{})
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
	u := Keycloak(sp, ManagedConnection(sp), IngressTrust{}, KeycloakTLS{})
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
	terms = field(t, Keycloak(sp, ManagedConnection(sp), IngressTrust{}, KeycloakTLS{}), "spec", "scheduling", "affinity", "nodeAffinity",
		"requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms").([]any)
	if len(terms) != 1 {
		t.Errorf("%d terms, want 1", len(terms))
	}
}

func TestExposure(t *testing.T) {
	r := Route(platform(), "")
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
		u := Keycloak(platform(), ManagedConnection(platform()), IngressTrust{}, KeycloakTLS{})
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

// TestTheServiceOfTheCertificate checks the Service of our own: the annotation that has OpenShift make the certificate, a
// selector of exactly the two labels of the pods of Keycloak, and the HTTPS port (ADR-0030).
func TestTheServiceOfTheCertificate(t *testing.T) {
	sp := platform()
	svc := TLSService(sp)
	if svc.GetName() != "dev-keycloak-serving" || svc.GetNamespace() != "lasuite-dev" ||
		svc.GetAnnotations()["service.beta.openshift.io/serving-cert-secret-name"] != "dev-keycloak-serving" {
		t.Errorf("service %v", svc.Object)
	}
	selector := field(t, svc, "spec", "selector").(map[string]any)
	if len(selector) != 2 || selector["app"] != "keycloak" || selector["app.kubernetes.io/instance"] != "dev-keycloak" {
		t.Errorf("the selector selects more than the pods of Keycloak: %v", selector)
	}
	ports := field(t, svc, "spec", "ports").([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["port"] != int64(8443) || ports[0].(map[string]any)["name"] != "https" {
		t.Errorf("ports %v", ports)
	}
	if svc.GetName() == IngressTLSSecretName(sp.Name) {
		t.Error("the Service has the name of the Secret of the Ingress certificate")
	}
}

// TestTheTransport checks which URL the operator and the apps use: HTTP until HTTPS is recorded, then HTTPS, and the issuer of the
// tokens is the public URL in both.
func TestTheTransport(t *testing.T) {
	sp := platform()
	if got := AdminURL(sp); got != "http://dev-keycloak-service.lasuite-dev.svc:8080" {
		t.Errorf("before HTTPS: %s", got)
	}
	issuer, internal := Issuer(sp, "docs"), InternalIssuer(sp, "docs")
	if OverHTTPS(sp) {
		t.Error("a managed Keycloak is over HTTPS before it is recorded")
	}
	sp.Status.IdentityTransport = TransportHTTPS
	if got := AdminURL(sp); got != "https://dev-keycloak-serving.lasuite-dev.svc:8443" || got != TLSURL(sp) {
		t.Errorf("after HTTPS: %s", got)
	}
	if Issuer(sp, "docs") != issuer || issuer != "https://auth-dev.apps.example.com/realms/docs" {
		t.Errorf("the issuer of the tokens moved with the transport: %s", Issuer(sp, "docs"))
	}
	if got := InternalIssuer(sp, "docs"); got == internal || got != "https://dev-keycloak-serving.lasuite-dev.svc:8443/realms/docs" {
		t.Errorf("the internal issuer after HTTPS: %s", got)
	}
	if OverHTTPS(sp) {
		t.Error("over HTTPS only while its HTTP port is still open: ProConnect must not be connected yet (N4)")
	}
	sp.Status.IdentityTransport = TransportHTTPSOnly
	if got := AdminURL(sp); got != TLSURL(sp) || !OverHTTPS(sp) || !HTTPSRecorded(sp) {
		t.Errorf("once the HTTP port is closed: %s, over HTTPS %v, recorded %v", got, OverHTTPS(sp), HTTPSRecorded(sp))
	}
	// A Keycloak that the customer runs is not the operator's to say.
	sp.Spec.Identity.Keycloak.Managed = false
	sp.Status.IdentityTransport = ""
	if !OverHTTPS(sp) {
		t.Error("an external Keycloak is refused as plain HTTP")
	}
}

// TestKeycloakWithTheCertificate checks the resource with TLS: the certificate Secret, HTTP open until HTTPS is recorded and
// closed after, a fixed and strict hostname, the trusted addresses, the hash that restarts it, and the ports of the policy.
func TestKeycloakWithTheCertificate(t *testing.T) {
	sp := platform()
	tls := KeycloakTLS{Secret: "dev-keycloak-serving", Hash: "h1", TrustedProxies: []string{"10.128.0.0/14", "192.168.0.5/32"}}
	u := Keycloak(sp, ManagedConnection(sp), IngressTrust{}, tls)
	if field(t, u, "spec", "http", "tlsSecret") != "dev-keycloak-serving" || field(t, u, "spec", "http", "httpEnabled") != true {
		t.Errorf("http %v", field(t, u, "spec", "http"))
	}
	hostname := field(t, u, "spec", "hostname").(map[string]any)
	if hostname["hostname"] != "https://auth-dev.apps.example.com" || hostname["strict"] != true || hostname["backchannelDynamic"] != true {
		t.Errorf("the hostname is not fixed: %v", hostname)
	}
	opts := field(t, u, "spec", "additionalOptions").([]any)
	if opt := opts[0].(map[string]any); opt["name"] != "proxy-trusted-addresses" || opt["value"] != "10.128.0.0/14,192.168.0.5/32" {
		t.Errorf("trusted addresses %v", opts)
	}
	if field(t, u, "spec", "proxy", "headers") != "xforwarded" {
		t.Error("the forwarded headers are not xforwarded only")
	}
	hasHash := func(u *unstructured.Unstructured, want string) bool {
		env, _, _ := unstructured.NestedSlice(u.Object, "spec", "env")
		for _, e := range env {
			if m := e.(map[string]any); m["name"] == "LSN_TLS_HASH" && m["value"] == want {
				return true
			}
		}
		return false
	}
	if !hasHash(u, "h1") {
		t.Error("a new certificate does not restart Keycloak")
	}
	tls.HTTPOff, tls.Hash = true, "h2"
	u = Keycloak(sp, ManagedConnection(sp), IngressTrust{}, tls)
	if field(t, u, "spec", "http", "httpEnabled") != false || !hasHash(u, "h2") {
		t.Errorf("HTTP is not closed once HTTPS is recorded: %v", field(t, u, "spec", "http"))
	}
	// Without TLS nothing of this is set: Keycloak behind a router that ends TLS, over HTTP, as before.
	plain := Keycloak(sp, ManagedConnection(sp), IngressTrust{}, KeycloakTLS{})
	if _, found, _ := unstructured.NestedString(plain.Object, "spec", "http", "tlsSecret"); found {
		t.Error("tlsSecret without TLS")
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(plain.Object, "spec", "additionalOptions"); found {
		t.Error("trusted addresses without TLS")
	}
	if field(t, plain, "spec", "http", "httpEnabled") != true {
		t.Error("HTTP is closed without TLS")
	}
	// The policy opens the HTTPS port as the HTTP one, and the management port to the monitoring only.
	peers := []any{map[string]any{"podSelector": map[string]any{}}}
	SetNetworkPolicy(u, peers, true)
	policy := field(t, u, "spec", "networkPolicy").(map[string]any)
	managementPeers := policy["management"].([]any)
	monitoring := make([]any, 0, len(managementPeers))
	for _, peer := range managementPeers {
		monitoring = append(monitoring, peer.(map[string]any)["namespaceSelector"].(map[string]any)["matchLabels"].(map[string]any)["kubernetes.io/metadata.name"])
	}
	if len(policy["https"].([]any)) != 1 || len(monitoring) != 2 || monitoring[0] != "openshift-monitoring" ||
		monitoring[1] != "openshift-user-workload-monitoring" {
		t.Errorf("policy %v: the management port is for the monitoring of the cluster and of the user workloads (S6)", policy)
	}
	SetNetworkPolicy(plain, peers, false)
	if _, found := field(t, plain, "spec", "networkPolicy").(map[string]any)["management"]; found {
		t.Error("a management rule without TLS")
	}
}

// TestTheRouteReencrypts checks the Route with the CA of the service certificates: reencrypt to the Service of the certificate,
// the CA that the router verifies, and the replaced X-Forwarded-For.
func TestTheRouteReencrypts(t *testing.T) {
	r := Route(platform(), "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n")
	if field(t, r, "spec", "tls", "termination") != "reencrypt" || field(t, r, "spec", "to", "name") != "dev-keycloak-serving" ||
		field(t, r, "spec", "port", "targetPort") != "https" ||
		field(t, r, "spec", "tls", "destinationCACertificate") != "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n" ||
		field(t, r, "spec", "tls", "insecureEdgeTerminationPolicy") != "Redirect" {
		t.Errorf("route %v", r.Object)
	}
	if r.GetAnnotations()["haproxy.router.openshift.io/set-forwarded-headers"] != "replace" {
		t.Errorf("the router keeps the X-Forwarded-For of the client: %v", r.GetAnnotations())
	}
	if plain := Route(platform(), ""); len(plain.GetAnnotations()) != 0 || field(t, plain, "spec", "tls", "termination") != "edge" {
		t.Errorf("without the CA the Route changed: %v", plain.Object)
	}
}

// TestAKeycloakWithNoTrustedAddressIsNeverGivenNone checks S2 at the render: a Keycloak that is given no
// proxy-trusted-addresses trusts every address, so the resource never goes without it, and the fallback is the loopback alone.
func TestAKeycloakWithNoTrustedAddressIsNeverGivenNone(t *testing.T) {
	sp := platform()
	for _, proxies := range [][]string{nil, {}} {
		u := Keycloak(sp, ManagedConnection(sp), IngressTrust{}, KeycloakTLS{Secret: "dev-keycloak-serving", TrustedProxies: proxies})
		opts, found, _ := unstructured.NestedSlice(u.Object, "spec", "additionalOptions")
		if !found || len(opts) != 1 || opts[0].(map[string]any)["value"] != "127.0.0.1/32" {
			t.Errorf("trusted addresses %v for %v, want the loopback alone", opts, proxies)
		}
	}
}

// The apply that closes the HTTP port says so on the resource, for this platform: the evidence that a restore keeps. The apply that does
// not close it carries none, so that server-side apply removes it from a resource that is applied open again.
func TestTheApplyThatClosesHTTPNamesThePlatformOnTheResource(t *testing.T) {
	sp := platform()
	for name, tc := range map[string]struct {
		tls  KeycloakTLS
		want string
	}{
		"closed":                   {KeycloakTLS{Secret: "dev-keycloak-serving", HTTPOff: true}, sp.Name},
		"open, with a certificate": {KeycloakTLS{Secret: "dev-keycloak-serving"}, ""},
		"no certificate":           {KeycloakTLS{HTTPOff: true}, ""},
	} {
		u := Keycloak(sp, ManagedConnection(sp), IngressTrust{}, tc.tls)
		if got := u.GetAnnotations()[AnnotationHTTPClosedBy]; got != tc.want {
			t.Errorf("%s: annotation %q, want %q", name, got, tc.want)
		}
	}
	if got := Keycloak(sp, DBConnection{Hash: "h"}, IngressTrust{}, KeycloakTLS{Secret: "s", HTTPOff: true}).GetAnnotations()[AnnotationDatabaseHash]; got != "h" {
		t.Errorf("the hash of the database is lost beside it: %q", got)
	}
}

// The Ready condition of the Keycloak operator is the one of the generation that runs only when it says so.
func TestKeycloakRolledOutMeasuresTheGeneration(t *testing.T) {
	kc := func(generation int64, ready map[string]any) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{}}
		u.SetGeneration(generation)
		if ready != nil {
			_ = unstructured.SetNestedSlice(u.Object, []any{ready}, "status", "conditions")
		}
		return u
	}
	for name, tc := range map[string]struct {
		u    *unstructured.Unstructured
		want bool
	}{
		"no condition":                   {kc(2, nil), false},
		"ready of the generation before": {kc(2, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}), false},
		"ready of this generation":       {kc(2, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)}), true},
		"ready of a later one":           {kc(2, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)}), true},
		"ready as a float":               {kc(2, map[string]any{"type": "Ready", "status": "True", "observedGeneration": float64(1)}), false},
		"not ready":                      {kc(2, map[string]any{"type": "Ready", "status": "False", "observedGeneration": int64(2)}), false},
		"ready with no generation":       {kc(2, map[string]any{"type": "Ready", "status": "True"}), false},
	} {
		if got := KeycloakRolledOut(tc.u); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
