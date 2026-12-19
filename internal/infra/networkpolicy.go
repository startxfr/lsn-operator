/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"sort"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/startxfr/lsn-operator/internal/release"
)

// Labels of the OpenShift namespaces that the NetworkPolicies of a Suite let in
// (ADR-0019): the router, on the pod network or on the host network, and monitoring.
const (
	OpenShiftIngressPolicyGroup     = "policy-group.network.openshift.io/ingress"
	OpenShiftHostNetworkPolicyGroup = "policy-group.network.openshift.io/host-network"
	OpenShiftMonitoringPolicyGroup  = "policy-group.network.openshift.io/monitoring"
	// LabelNamespaceName is set by Kubernetes on every namespace to its name.
	LabelNamespaceName = "kubernetes.io/metadata.name"
)

// InboundSMTPPort is the target port of the inbound SMTP Service of Messages (pymta, behind
// port 25): the only port that a LoadBalancer policy opens to every source.
const InboundSMTPPort = 2525

// InboundSMTPSelects tells whether a pod selector selects the pymta pods of the Messages named
// instance: it holds both labels with those values.
func InboundSMTPSelects(selector map[string]string, instance string) bool {
	return selector[labelInstance] == instance && selector[labelComponent] == "pymta"
}

// Pod labels that the NetworkPolicies of a Suite select.
const (
	labelComponent = "app.kubernetes.io/component"
	labelInstance  = "app.kubernetes.io/instance"
	labelName      = "app.kubernetes.io/name"
	// cnpgClusterLabel is on every pod of a CloudNativePG cluster.
	cnpgClusterLabel = "cnpg.io/cluster"
	// cnpgOperatorName is the app.kubernetes.io/name of the CloudNativePG operator pods.
	cnpgOperatorName = "cloudnative-pg"
	// mediaProxyComponent is the component of the media proxies of Docs and Drive.
	mediaProxyComponent = "media-proxy"
	// mpaComponent and mpaValkeyComponent are the spam filter of Messages (rspamd) and its
	// Valkey, which has no password.
	mpaComponent       = "mpa"
	mpaValkeyComponent = "mpa-valkey"
	mpaValkeyPort      = 6379
	valkeyPolicyPort   = 6379
	// GristValkeyComponent is the component label of the pod of the Valkey of Grist.
	GristValkeyComponent = "grist-valkey"
	// docsMediaProxyInternalPort is the plain-HTTP port of the Docs media proxy that the
	// collaboration server and the document converter call.
	docsMediaProxyInternalPort = 8081
	// cnpgStatusPort is the port of the instance manager of a CloudNativePG pod.
	cnpgStatusPort = 8000
	postgreSQLPort = 5432
	// openSearchClusterLabel is set by the OpenSearch operator on the pods of a cluster,
	// to the cluster name; it selects its StatefulSets.
	openSearchClusterLabel = "opensearch.org/opensearch-cluster"
	// openSearchOperatorName is the app.kubernetes.io/name of the OpenSearch operator pods.
	openSearchOperatorName = "opensearch-operator"
)

// docsMediaProxyCallers are the Docs components that call the internal port of its media
// proxy.
var docsMediaProxyCallers = []string{"yhub", "yProvider"}

// ExposedPods are the pods behind a Route or an Ingress of an app, and their ports.
type ExposedPods struct {
	// Name of the Service, which names the policy.
	Service string
	// Selector of the Service.
	Selector map[string]string
	// Ports are the target ports of the Service, by number or by name.
	Ports []intstr.IntOrString
}

// SuitePolicyParams are what the NetworkPolicies of a Suite namespace depend on.
type SuitePolicyParams struct {
	Namespace string
	Suite     string
	OpenShift bool
	// IngressNamespaceLabels and MonitoringNamespaceLabels select the namespaces of the
	// ingress controller and of monitoring on Kubernetes.
	IngressNamespaceLabels    map[string]string
	MonitoringNamespaceLabels map[string]string
	// OperatorNamespace is the namespace of the operator, which checks the external
	// components that may run in the Suite namespace. Empty: no policy for it.
	OperatorNamespace string
	// CloudNativePGNamespace and OpenSearchOperatorNamespace are the namespaces of the
	// CloudNativePG operator and of the OpenSearch operator, whose pods are let in to the
	// PostgreSQL and OpenSearch pods of the Suite (N1 of WP-0013). Empty: a pod with the label
	// of the operator is let in from any namespace, as before N1.
	CloudNativePGNamespace      string
	OpenSearchOperatorNamespace string
	// Exposed are the pods behind the Routes and Ingresses of the apps of the Suite.
	Exposed []ExposedPods
	// Docs is the name of the Docs resource of the Suite, empty without Docs.
	Docs string
	// LoadBalanced are the pods behind the Services of type LoadBalancer of the apps of
	// the Suite, such as the inbound SMTP of Messages: every source may reach their ports.
	LoadBalanced []ExposedPods
	// Messages is the name of the Messages resource of the Suite, empty without Messages.
	Messages string
	// Grist is the name of the Grist resource of the Suite, empty without Grist: its pods alone reach the Valkey of Grist.
	Grist string
}

// PolicyLabels are the labels of the NetworkPolicies of a Suite: the operator lists and
// prunes them by these.
func PolicyLabels(suite string) map[string]string {
	return Labels(suite)
}

// SuitePolicies returns the NetworkPolicies of a Suite namespace (ADR-0019), ingress only:
// a default deny, the same namespace (except the media proxies and the Valkey of the spam
// filter of Messages), the router to the exposed pods, every source to the pods behind a
// LoadBalancer Service, monitoring, the operator, the CloudNativePG operator to the
// PostgreSQL pods, the callers of the internal port of the Docs media proxy, and rspamd to
// its Valkey.
func SuitePolicies(p SuitePolicyParams) []*networkingv1.NetworkPolicy {
	var out []*networkingv1.NetworkPolicy
	add := func(suffix string, selector metav1.LabelSelector, rules ...networkingv1.NetworkPolicyIngressRule) {
		out = append(out, &networkingv1.NetworkPolicy{
			TypeMeta:   metaType("networking.k8s.io/v1", "NetworkPolicy"),
			ObjectMeta: objectMeta(p.Namespace, ShortName(p.Suite, suffix, 63), PolicyLabels(p.Suite)),
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: selector,
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress:     rules,
			},
		})
	}
	all := metav1.LabelSelector{}

	add("deny-ingress", all)
	add("allow-same-namespace", metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: labelComponent, Operator: metav1.LabelSelectorOpNotIn, Values: []string{mediaProxyComponent, mpaValkeyComponent, GristValkeyComponent}},
	}}, networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &all}}})

	router := routerPeers(p)
	exposed := append([]ExposedPods(nil), p.Exposed...)
	sort.Slice(exposed, func(i, j int) bool { return exposed[i].Service < exposed[j].Service })
	for _, e := range exposed {
		if len(e.Selector) == 0 || len(e.Ports) == 0 {
			continue
		}
		add("router-"+e.Service, metav1.LabelSelector{MatchLabels: e.Selector},
			networkingv1.NetworkPolicyIngressRule{From: router, Ports: policyPorts(e.Ports...)})
	}

	// A LoadBalancer Service is not behind a Route or an Ingress: its clients come from
	// anywhere, such as the mail servers that send to the inbound SMTP of Messages.
	balanced := append([]ExposedPods(nil), p.LoadBalanced...)
	sort.Slice(balanced, func(i, j int) bool { return balanced[i].Service < balanced[j].Service })
	for _, e := range balanced {
		if len(e.Selector) == 0 || len(e.Ports) == 0 {
			continue
		}
		add("loadbalancer-"+e.Service, metav1.LabelSelector{MatchLabels: e.Selector},
			networkingv1.NetworkPolicyIngressRule{Ports: policyPorts(e.Ports...)})
	}

	if monitoring := monitoringPeers(p); len(monitoring) > 0 {
		add("allow-monitoring", all, networkingv1.NetworkPolicyIngressRule{From: monitoring})
	}
	if p.OperatorNamespace != "" {
		add("allow-operator", all, networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{
			namespaceByName(p.OperatorNamespace),
		}})
	}
	add("allow-cloudnative-pg", metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: cnpgClusterLabel, Operator: metav1.LabelSelectorOpExists},
	}}, networkingv1.NetworkPolicyIngressRule{
		From:  []networkingv1.NetworkPolicyPeer{operatorPeer(p.CloudNativePGNamespace, cnpgOperatorName)},
		Ports: policyPorts(intstr.FromInt32(postgreSQLPort), intstr.FromInt32(cnpgStatusPort)),
	})
	// A dedicated OpenSearch cluster runs in the Suite namespace: its operator manages it.
	add("allow-opensearch-operator", metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: openSearchClusterLabel, Operator: metav1.LabelSelectorOpExists},
	}}, networkingv1.NetworkPolicyIngressRule{
		From:  []networkingv1.NetworkPolicyPeer{operatorPeer(p.OpenSearchOperatorNamespace, openSearchOperatorName)},
		Ports: policyPorts(intstr.FromInt32(OpenSearchPort)),
	})
	if p.Messages != "" {
		// The Valkey of the spam filter has no password: only rspamd may reach it.
		add("messages-mpa-valkey", metav1.LabelSelector{MatchLabels: map[string]string{
			labelInstance: p.Messages, labelComponent: mpaValkeyComponent,
		}}, networkingv1.NetworkPolicyIngressRule{
			From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{labelInstance: p.Messages, labelComponent: mpaComponent},
			}}},
			Ports: policyPorts(intstr.FromInt32(mpaValkeyPort)),
		})
	}
	if p.Grist != "" {
		// The Valkey of Grist holds which worker serves which document: only the pods of Grist reach it, and the other apps of the Suite
		// do not, though they are in the same namespace. The operator and monitoring policies above are not narrower than for the other pods.
		add("grist-valkey", metav1.LabelSelector{MatchLabels: map[string]string{labelComponent: GristValkeyComponent}},
			networkingv1.NetworkPolicyIngressRule{
				From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{labelName: release.AppGrist, labelInstance: p.Grist}}}},
				Ports: policyPorts(intstr.FromInt32(valkeyPolicyPort)),
			})
	}
	if p.Docs != "" {
		add("docs-media-proxy-internal", metav1.LabelSelector{MatchLabels: map[string]string{
			labelInstance: p.Docs, labelComponent: mediaProxyComponent,
		}}, networkingv1.NetworkPolicyIngressRule{
			From: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{labelInstance: p.Docs},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: labelComponent, Operator: metav1.LabelSelectorOpIn, Values: docsMediaProxyCallers},
				},
			}}},
			Ports: policyPorts(intstr.FromInt32(docsMediaProxyInternalPort)),
		})
	}
	return out
}

// Addresses of the cloud instance metadata services, from which a compromised pod could read the
// credentials of the node (N2-min of WP-0013): 169.254.169.254 on AWS, Azure, GCP, OpenStack and
// most clouds, the GKE metadata server of Workload Identity, the wire server of Azure, the service
// of Alibaba Cloud (inside 100.64.0.0/10, the shared address space: only this /32 is listed), the one of
// Oracle Cloud (192.0.0.192, as in the dial guard of the operator), and
// the IPv6 addresses of AWS, GCP and OpenStack. Only these addresses are listed,
// not the link-local range: 169.254.20.10 is the address of the node-local DNS cache.
var metadataAddresses = struct{ IPv4, IPv6 []string }{
	IPv4: []string{"169.254.169.254/32", "169.254.169.252/32", "168.63.129.16/32", "100.100.100.200/32", "192.0.0.192/32"}, // lsn-allow-ip: the metadata addresses of the clouds, which the policy blocks
	IPv6: []string{"fd00:ec2::254/128", "fd20:ce::254/128", "fe80::a9fe:a9fe/128"},
}

// EgressNoMetadataSuffix is the suffix of the egress NetworkPolicy of a Suite namespace, and
// EgressNoMetadataPlatformSuffix the one of the platform namespace: a Suite that has the name of its
// platform, in the platform namespace, would otherwise get the same policy name.
const (
	EgressNoMetadataSuffix         = "egress-no-metadata"
	EgressNoMetadataPlatformSuffix = "platform-egress-no-metadata"
)

// EgressNoMetadata is the only egress policy of a namespace of the operator (N2-min of WP-0013):
// every pod may reach every pod of the cluster and every address outside it, except the
// addresses of the cloud instance metadata services. It closes the most valuable target of a
// compromised pod on a cloud cluster, and on a CNI that applies it as written it breaks no app that
// does not read the credentials of the node. Cilium, with its default policy-cidr-match-mode, does
// not match the API server, the host and the other nodes with an ipBlock of 0.0.0.0/0: set
// policy-cidr-match-mode to nodes, or turn this policy off. Pods are let out by a namespace selector, not by an ipBlock, because a CNI may or may
// not apply an ipBlock to the addresses of pods. Policies add up: it also allows everything that
// a stricter egress policy of the namespace forbids, which is why it can be turned off. The rest
// of N2 (egress limited to what each app needs) is not here.
func EgressNoMetadata(namespace, name string, labels map[string]string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		TypeMeta:   metaType("networking.k8s.io/v1", "NetworkPolicy"),
		ObjectMeta: objectMeta(namespace, name, labels),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{
				{NamespaceSelector: &metav1.LabelSelector{}},
				{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: metadataAddresses.IPv4}},
				{IPBlock: &networkingv1.IPBlock{CIDR: "::/0", Except: metadataAddresses.IPv6}},
			}}},
		},
	}
}

// routerPeers are the sources of the public traffic: the router namespaces on OpenShift,
// the namespaces with IngressNamespaceLabels on Kubernetes, or every namespace without
// them.
func routerPeers(p SuitePolicyParams) []networkingv1.NetworkPolicyPeer {
	if p.OpenShift {
		return []networkingv1.NetworkPolicyPeer{
			namespaceWithLabel(OpenShiftIngressPolicyGroup, ""),
			namespaceWithLabel(OpenShiftHostNetworkPolicyGroup, ""),
		}
	}
	if len(p.IngressNamespaceLabels) > 0 {
		return []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: p.IngressNamespaceLabels}}}
	}
	return []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}}
}

// monitoringPeers are the monitoring namespaces, none on Kubernetes without
// MonitoringNamespaceLabels.
func monitoringPeers(p SuitePolicyParams) []networkingv1.NetworkPolicyPeer {
	if p.OpenShift {
		return []networkingv1.NetworkPolicyPeer{namespaceWithLabel(OpenShiftMonitoringPolicyGroup, "")}
	}
	if len(p.MonitoringNamespaceLabels) > 0 {
		return []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: p.MonitoringNamespaceLabels}}}
	}
	return nil
}

func namespaceWithLabel(key, value string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{key: value}}}
}

func namespaceByName(names ...string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: LabelNamespaceName, Operator: metav1.LabelSelectorOpIn, Values: names},
		},
	}}
}

func policyPorts(ports ...intstr.IntOrString) []networkingv1.NetworkPolicyPort {
	tcp := corev1.ProtocolTCP
	out := make([]networkingv1.NetworkPolicyPort, 0, len(ports))
	for i := range ports {
		out = append(out, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &ports[i]})
	}
	return out
}

// KeycloakPolicyParams are what the sources of a managed Keycloak depend on.
type KeycloakPolicyParams struct {
	OpenShift              bool
	IngressNamespaceLabels map[string]string
	OperatorNamespace      string
	// SuiteNamespaces are the namespaces of the Suites of the platform, whose apps call
	// Keycloak by its Service.
	SuiteNamespaces []string
}

// KeycloakPolicyPeers are the sources that may reach the HTTP port of a managed Keycloak
// (ADR-0019), for the networkPolicy field of the Keycloak resource: its own namespace, the
// router, the operator and the Suite namespaces of the platform.
func KeycloakPolicyPeers(p KeycloakPolicyParams) []networkingv1.NetworkPolicyPeer {
	all := metav1.LabelSelector{}
	peers := []networkingv1.NetworkPolicyPeer{{PodSelector: &all}}
	peers = append(peers, routerPeers(SuitePolicyParams{OpenShift: p.OpenShift,
		IngressNamespaceLabels: p.IngressNamespaceLabels})...)
	names := map[string]bool{}
	if p.OperatorNamespace != "" {
		names[p.OperatorNamespace] = true
	}
	for _, ns := range p.SuiteNamespaces {
		names[ns] = true
	}
	if len(names) > 0 {
		sorted := make([]string, 0, len(names))
		for ns := range names {
			sorted = append(sorted, ns)
		}
		sort.Strings(sorted)
		peers = append(peers, namespaceByName(sorted...))
	}
	return peers
}

// operatorPeer is the pods of an operator (the app.kubernetes.io/name label) in the namespace
// that runs it, selected by its name. A pod label alone, with a namespace selector for every
// namespace, would let in a pod of any namespace that carries it (N1 of WP-0013). Without a
// namespace name that is what it does: a name that is not known must not cut the operator off
// from the pods it manages.
func operatorPeer(namespace, appName string) networkingv1.NetworkPolicyPeer {
	if namespace == "" {
		return networkingv1.NetworkPolicyPeer{
			NamespaceSelector: &metav1.LabelSelector{},
			PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{labelName: appName}},
		}
	}
	return networkingv1.NetworkPolicyPeer{
		NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{LabelNamespaceName: namespace},
		},
		PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{labelName: appName}},
	}
}

// OpenSearchPolicyParams are what the NetworkPolicy of a shared OpenSearch depends on.
type OpenSearchPolicyParams struct {
	Namespace string
	Cluster   string
	Labels    map[string]string
	OpenShift bool
	// MonitoringNamespaceLabels select the monitoring namespaces on Kubernetes.
	MonitoringNamespaceLabels map[string]string
	OperatorNamespace         string
	// OpenSearchOperatorNamespace is the namespace of the OpenSearch operator (N1 of WP-0013).
	OpenSearchOperatorNamespace string
	// MessagesNamespaces are the namespaces of the Suites whose Messages uses the cluster.
	MessagesNamespaces []string
}

// OpenSearchPolicy is the NetworkPolicy of the shared OpenSearch of a platform (ADR-0019),
// on the pods of its cluster: everything from its own namespace (the nodes, the security
// configuration Job), the HTTP port from the operator, the Messages Suites and the
// OpenSearch operator, and monitoring.
func OpenSearchPolicy(p OpenSearchPolicyParams) *networkingv1.NetworkPolicy {
	all := metav1.LabelSelector{}
	rules := []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{PodSelector: &all}}}}
	http := []networkingv1.NetworkPolicyPeer{operatorPeer(p.OpenSearchOperatorNamespace, openSearchOperatorName)}
	names := map[string]bool{}
	if p.OperatorNamespace != "" {
		names[p.OperatorNamespace] = true
	}
	for _, ns := range p.MessagesNamespaces {
		names[ns] = true
	}
	if len(names) > 0 {
		sorted := make([]string, 0, len(names))
		for ns := range names {
			sorted = append(sorted, ns)
		}
		sort.Strings(sorted)
		http = append(http, namespaceByName(sorted...))
	}
	rules = append(rules, networkingv1.NetworkPolicyIngressRule{From: http,
		Ports: policyPorts(intstr.FromInt32(OpenSearchPort))})
	if monitoring := monitoringPeers(SuitePolicyParams{OpenShift: p.OpenShift,
		MonitoringNamespaceLabels: p.MonitoringNamespaceLabels}); len(monitoring) > 0 {
		rules = append(rules, networkingv1.NetworkPolicyIngressRule{From: monitoring})
	}
	return &networkingv1.NetworkPolicy{
		TypeMeta:   metaType("networking.k8s.io/v1", "NetworkPolicy"),
		ObjectMeta: objectMeta(p.Namespace, OpenSearchPolicyName(p.Cluster), p.Labels),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{openSearchClusterLabel: p.Cluster}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:     rules,
		},
	}
}

// OpenSearchPolicyName is the NetworkPolicy of an OpenSearch cluster.
func OpenSearchPolicyName(cluster string) string { return ShortName(cluster, "ingress", 63) }
