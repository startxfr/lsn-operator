/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func policyByName(t *testing.T, policies []*networkingv1.NetworkPolicy, name string) *networkingv1.NetworkPolicy {
	t.Helper()
	for _, p := range policies {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no NetworkPolicy %s", name)
	return nil
}

func policyNames(policies []*networkingv1.NetworkPolicy) []string {
	names := make([]string, 0, len(policies))
	for _, p := range policies {
		names = append(names, p.Name)
	}
	return names
}

func TestSuitePoliciesOpenShift(t *testing.T) {
	policies := SuitePolicies(SuitePolicyParams{
		Namespace: "acme", Suite: "acme", OpenShift: true, OperatorNamespace: "lsn-operator-system",
		CloudNativePGNamespace: "openshift-operators", OpenSearchOperatorNamespace: "opensearch-operator",
		EgressNoMetadata: true, Docs: "docs",
		Exposed: []ExposedPods{
			{Service: "docs-media-proxy", Selector: map[string]string{"app.kubernetes.io/component": "media-proxy"},
				Ports: []intstr.IntOrString{intstr.FromInt32(8080)}},
			{Service: "docs-frontend", Selector: map[string]string{"app.kubernetes.io/component": "frontend"},
				Ports: []intstr.IntOrString{intstr.FromString("http")}},
		},
	})
	want := []string{
		"acme-deny-ingress", "acme-allow-same-namespace", "acme-router-docs-frontend",
		"acme-router-docs-media-proxy", "acme-allow-monitoring", "acme-allow-operator",
		"acme-allow-cloudnative-pg", "acme-allow-opensearch-operator", "acme-docs-media-proxy-internal",
		"acme-egress-no-metadata",
	}
	if got := policyNames(policies); !reflect.DeepEqual(got, want) {
		t.Fatalf("policies = %v, want %v", got, want)
	}
	for _, p := range policies {
		if p.Labels["app.kubernetes.io/managed-by"] != "lsn-operator" || p.Labels[LabelSuite] != "acme" {
			t.Errorf("%s: labels %v", p.Name, p.Labels)
		}
		want := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
		if p.Name == "acme-egress-no-metadata" {
			want = []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
		}
		if !reflect.DeepEqual(p.Spec.PolicyTypes, want) {
			t.Errorf("%s: policy types %v, want %v", p.Name, p.Spec.PolicyTypes, want)
		}
	}

	deny := policyByName(t, policies, "acme-deny-ingress")
	if len(deny.Spec.Ingress) != 0 || len(deny.Spec.PodSelector.MatchLabels)+len(deny.Spec.PodSelector.MatchExpressions) != 0 {
		t.Errorf("deny-ingress: %+v", deny.Spec)
	}
	same := policyByName(t, policies, "acme-allow-same-namespace")
	if got := same.Spec.PodSelector.MatchExpressions; len(got) != 1 || got[0].Operator != metav1.LabelSelectorOpNotIn ||
		!reflect.DeepEqual(got[0].Values, []string{"media-proxy", "mpa-valkey"}) {
		t.Errorf("same-namespace leaves the media proxies and the Valkey of the spam filter out: %+v", got)
	}

	router := policyByName(t, policies, "acme-router-docs-frontend")
	from := router.Spec.Ingress[0].From
	if len(from) != 2 || from[0].NamespaceSelector.MatchLabels[OpenShiftIngressPolicyGroup] != "" ||
		from[1].NamespaceSelector.MatchLabels == nil {
		t.Errorf("router peers: %+v", from)
	}
	if port := router.Spec.Ingress[0].Ports[0].Port; port.String() != "http" {
		t.Errorf("router port = %v, want the named target port http", port)
	}

	internal := policyByName(t, policies, "acme-docs-media-proxy-internal")
	rule := internal.Spec.Ingress[0]
	if rule.Ports[0].Port.IntValue() != 8081 || len(rule.From) != 1 || rule.From[0].NamespaceSelector != nil ||
		!reflect.DeepEqual(rule.From[0].PodSelector.MatchExpressions[0].Values, []string{"yhub", "yProvider"}) {
		t.Errorf("docs media proxy 8081: %+v", rule)
	}

	operator := policyByName(t, policies, "acme-allow-operator")
	expr := operator.Spec.Ingress[0].From[0].NamespaceSelector.MatchExpressions[0]
	if expr.Key != LabelNamespaceName || !reflect.DeepEqual(expr.Values, []string{"lsn-operator-system"}) {
		t.Errorf("operator peer: %+v", expr)
	}
}

func TestSuitePoliciesKubernetes(t *testing.T) {
	exposed := []ExposedPods{{Service: "drive-frontend", Selector: map[string]string{"a": "b"},
		Ports: []intstr.IntOrString{intstr.FromInt32(8080)}}}
	policies := SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme", Exposed: exposed})
	names := policyNames(policies)
	for _, n := range names {
		switch n {
		case "acme-allow-monitoring", "acme-allow-operator", "acme-docs-media-proxy-internal":
			t.Errorf("unexpected %s without its settings", n)
		}
	}
	router := policyByName(t, policies, "acme-router-drive-frontend")
	if sel := router.Spec.Ingress[0].From[0].NamespaceSelector; sel == nil || len(sel.MatchLabels) != 0 {
		t.Errorf("without ingress labels every namespace reaches the public ports: %+v", sel)
	}

	policies = SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme", Exposed: exposed,
		IngressNamespaceLabels:    map[string]string{"name": "ingress-nginx"},
		MonitoringNamespaceLabels: map[string]string{"name": "monitoring"}})
	router = policyByName(t, policies, "acme-router-drive-frontend")
	if got := router.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels; !reflect.DeepEqual(got, map[string]string{"name": "ingress-nginx"}) {
		t.Errorf("ingress labels: %v", got)
	}
	mon := policyByName(t, policies, "acme-allow-monitoring")
	if got := mon.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels; !reflect.DeepEqual(got, map[string]string{"name": "monitoring"}) {
		t.Errorf("monitoring labels: %v", got)
	}
}

// TestSuitePoliciesInboundMail checks the policies of the inbound mail of Messages: every
// source reaches the target port of the LoadBalancer Service, and only rspamd reaches its
// Valkey.
func TestSuitePoliciesInboundMail(t *testing.T) {
	pymta := map[string]string{"app.kubernetes.io/instance": "messages", "app.kubernetes.io/component": "pymta"}
	policies := SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme", Messages: "messages",
		LoadBalanced: []ExposedPods{{Service: "messages-pymta", Selector: pymta,
			Ports: []intstr.IntOrString{intstr.FromInt32(2525)}}}})

	lb := policyByName(t, policies, "acme-loadbalancer-messages-pymta")
	if !reflect.DeepEqual(lb.Spec.PodSelector.MatchLabels, pymta) {
		t.Errorf("loadbalancer policy selects %v", lb.Spec.PodSelector.MatchLabels)
	}
	if rule := lb.Spec.Ingress; len(rule) != 1 || len(rule[0].From) != 0 || len(rule[0].Ports) != 1 ||
		rule[0].Ports[0].Port.IntValue() != 2525 {
		t.Errorf("loadbalancer policy: every source on 2525 only, got %+v", rule)
	}

	valkey := policyByName(t, policies, "acme-messages-mpa-valkey")
	if got := valkey.Spec.PodSelector.MatchLabels; got["app.kubernetes.io/component"] != "mpa-valkey" ||
		got["app.kubernetes.io/instance"] != "messages" {
		t.Errorf("mpa valkey policy selects %v", got)
	}
	rule := valkey.Spec.Ingress[0]
	if len(rule.From) != 1 || rule.From[0].NamespaceSelector != nil ||
		rule.From[0].PodSelector.MatchLabels["app.kubernetes.io/component"] != "mpa" ||
		rule.Ports[0].Port.IntValue() != 6379 {
		t.Errorf("mpa valkey policy: only rspamd on 6379, got %+v", rule)
	}

	for _, n := range policyNames(SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme"})) {
		if strings.Contains(n, "loadbalancer") || strings.Contains(n, "mpa") {
			t.Errorf("%s without inbound mail or Messages", n)
		}
	}
}

func TestKeycloakPolicyPeers(t *testing.T) {
	peers := KeycloakPolicyPeers(KeycloakPolicyParams{
		OpenShift: true, OperatorNamespace: "lsn-operator-system",
		SuiteNamespaces: []string{"tenant-b", "tenant-a", "tenant-a"},
	})
	if len(peers) != 4 {
		t.Fatalf("peers = %+v, want the namespace, the two router groups and the named namespaces", peers)
	}
	if peers[0].PodSelector == nil || peers[0].NamespaceSelector != nil {
		t.Errorf("first peer is the namespace of Keycloak: %+v", peers[0])
	}
	if peers[1].NamespaceSelector.MatchLabels[OpenShiftIngressPolicyGroup] != "" {
		t.Errorf("router peer: %+v", peers[1])
	}
	expr := peers[3].NamespaceSelector.MatchExpressions[0]
	if want := []string{"lsn-operator-system", "tenant-a", "tenant-b"}; !reflect.DeepEqual(expr.Values, want) {
		t.Errorf("named namespaces = %v, want %v (sorted, once each)", expr.Values, want)
	}
}

func TestOpenSearchPolicy(t *testing.T) {
	np := OpenSearchPolicy(OpenSearchPolicyParams{
		Namespace: "lasuite-dev", Cluster: "dev-opensearch", OpenShift: true,
		Labels:                      map[string]string{"lasuite.startx.fr/platform": "dev"},
		OperatorNamespace:           "lsn-operator-system",
		OpenSearchOperatorNamespace: "opensearch-operator",
		MessagesNamespaces:          []string{"tenant-b", "tenant-a"},
	})
	if np.Name != "dev-opensearch-ingress" || np.Namespace != "lasuite-dev" {
		t.Errorf("name = %s/%s", np.Namespace, np.Name)
	}
	if got := np.Spec.PodSelector.MatchLabels; !reflect.DeepEqual(got, map[string]string{"opensearch.org/opensearch-cluster": "dev-opensearch"}) {
		t.Errorf("pod selector = %v", got)
	}
	rules := np.Spec.Ingress
	if len(rules) != 3 {
		t.Fatalf("rules = %+v, want the namespace, the HTTP port and monitoring", rules)
	}
	if len(rules[0].Ports) != 0 || rules[0].From[0].PodSelector == nil || rules[0].From[0].NamespaceSelector != nil {
		t.Errorf("first rule lets the whole namespace in on every port: %+v", rules[0])
	}
	if rules[1].Ports[0].Port.IntValue() != 9200 {
		t.Errorf("second rule is the HTTP port: %+v", rules[1].Ports)
	}
	if got := rules[1].From[0].PodSelector.MatchLabels["app.kubernetes.io/name"]; got != "opensearch-operator" {
		t.Errorf("the OpenSearch operator peer: %+v", rules[1].From[0])
	}
	// N1 of WP-0013: the operator is matched in its own namespace, not in any namespace.
	if ns := rules[1].From[0].NamespaceSelector; ns == nil || !reflect.DeepEqual(ns.MatchLabels,
		map[string]string{LabelNamespaceName: "opensearch-operator"}) {
		t.Errorf("the OpenSearch operator peer must select its namespace by name: %+v", ns)
	}
	if got := rules[1].From[1].NamespaceSelector.MatchExpressions[0].Values; !reflect.DeepEqual(got,
		[]string{"lsn-operator-system", "tenant-a", "tenant-b"}) {
		t.Errorf("named namespaces = %v", got)
	}
}

// N1 of WP-0013: the CloudNativePG operator and the OpenSearch operator are matched in their own
// namespace, by name, and not as a pod label in any namespace.
func TestSuitePoliciesOperatorPeersSelectTheirNamespace(t *testing.T) {
	policies := SuitePolicies(SuitePolicyParams{
		Namespace: "acme", Suite: "acme", CloudNativePGNamespace: "cnpg-system", OpenSearchOperatorNamespace: "search-ops",
	})
	for name, want := range map[string]struct{ namespace, app string }{
		"acme-allow-cloudnative-pg":      {"cnpg-system", "cloudnative-pg"},
		"acme-allow-opensearch-operator": {"search-ops", "opensearch-operator"},
	} {
		from := policyByName(t, policies, name).Spec.Ingress[0].From
		if len(from) != 1 || from[0].NamespaceSelector == nil || from[0].PodSelector == nil {
			t.Fatalf("%s: peers %+v", name, from)
		}
		ns := from[0].NamespaceSelector
		if len(ns.MatchExpressions) != 0 || !reflect.DeepEqual(ns.MatchLabels, map[string]string{LabelNamespaceName: want.namespace}) {
			t.Errorf("%s: namespace selector %+v, want %s=%s only", name, ns, LabelNamespaceName, want.namespace)
		}
		if got := from[0].PodSelector.MatchLabels["app.kubernetes.io/name"]; got != want.app {
			t.Errorf("%s: pod selector app = %q, want %q", name, got, want.app)
		}
	}
}

// An operator namespace that is not named keeps the peer that matches the pod label in any
// namespace: a name that is not known must not cut the operator off from the pods it manages.
func TestSuitePoliciesOperatorPeersWithoutNamespace(t *testing.T) {
	policies := SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme"})
	for name, app := range map[string]string{
		"acme-allow-cloudnative-pg": "cloudnative-pg", "acme-allow-opensearch-operator": "opensearch-operator",
	} {
		from := policyByName(t, policies, name).Spec.Ingress[0].From[0]
		ns := from.NamespaceSelector
		if ns == nil || len(ns.MatchLabels)+len(ns.MatchExpressions) != 0 {
			t.Errorf("%s: namespace selector %+v, want every namespace", name, ns)
		}
		if got := from.PodSelector.MatchLabels["app.kubernetes.io/name"]; got != app {
			t.Errorf("%s: pod selector app = %q, want %q", name, got, app)
		}
	}
}

// N2-min of WP-0013: one egress policy, on every pod, that lets out everything except the metadata
// addresses.
func TestSuitePoliciesEgressNoMetadata(t *testing.T) {
	if got := SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme"}); len(got) != 4 ||
		slices.Contains(policyNames(got), "acme-egress-no-metadata") {
		t.Errorf("without the switch there is no egress policy: %v", policyNames(got))
	}
	policies := SuitePolicies(SuitePolicyParams{Namespace: "acme", Suite: "acme", EgressNoMetadata: true})
	np := policyByName(t, policies, "acme-egress-no-metadata")
	spec := np.Spec
	if len(spec.PodSelector.MatchLabels)+len(spec.PodSelector.MatchExpressions) != 0 {
		t.Errorf("pod selector %+v, want every pod", spec.PodSelector)
	}
	if !reflect.DeepEqual(spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}) || len(spec.Ingress) != 0 {
		t.Errorf("types %v, ingress %v: want egress only", spec.PolicyTypes, spec.Ingress)
	}
	if len(spec.Egress) != 1 || len(spec.Egress[0].Ports) != 0 {
		t.Fatalf("egress %+v, want one rule with no port restriction", spec.Egress)
	}
	var pods bool
	blocked := map[string]string{}
	for _, to := range spec.Egress[0].To {
		switch {
		case to.IPBlock != nil:
			blocked[to.IPBlock.CIDR] = strings.Join(to.IPBlock.Except, " ")
		case to.NamespaceSelector != nil && to.PodSelector == nil:
			pods = len(to.NamespaceSelector.MatchLabels)+len(to.NamespaceSelector.MatchExpressions) == 0
		default:
			t.Errorf("unexpected peer %+v", to)
		}
	}
	if !pods {
		t.Errorf("the pods of every namespace must be let out by a namespace selector: %+v", spec.Egress[0].To)
	}
	// The link-local range is not blocked as a whole: 169.254.20.10 is the node-local DNS cache.
	want := map[string]string{
		"0.0.0.0/0": "169.254.169.254/32 169.254.169.252/32 168.63.129.16/32 100.100.100.200/32",
		"::/0":      "fd00:ec2::254/128 fd20:ce::254/128 fe80::a9fe:a9fe/128",
	}
	if !reflect.DeepEqual(blocked, want) {
		t.Errorf("ipBlocks %v, want %v", blocked, want)
	}
}
