# Network policies

What the operator fences around a `Suite`, how to tell it where your router and monitoring are on
Kubernetes, and how to turn it off.

> Status, `v0.8`: released in `v0.8.0`, proven on kind with kindnet and on OpenShift with OVN-Kubernetes
> (the `v0.8` gate). Decisions: [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md).

## What it does

Without it, any pod of the cluster reaches the PostgreSQL, the Valkey and the apps of a `Suite`, the internal
port of the Docs media proxy, and the Keycloak and OpenSearch of the platform. With it:

- **Ingress, and one egress policy.** The operator writes NetworkPolicies that say who may *connect to* the pods.
  It does **not** restrict what the pods connect out to, but for one egress policy that blocks the cloud metadata
  addresses (`egress-no-metadata`, below; see also [What it does not do](#what-it-does-not-do)).
- **A `Suite` namespace is closed by default** and opened for the flows below.
- **The Keycloak and the OpenSearch of the platform** are fenced too, through their own resources.
- Everything is **derived from what the operator renders**: a Route or an Ingress of an app opens its port, and a
  new app is covered without a table that you maintain.

NetworkPolicies are labelled `app.kubernetes.io/managed-by: lsn-operator` and owned by the `Suite` (the one of the
platform namespace, by the `SuitePlatform`), so they go with it. A policy counts as the operator's only with the label
**and** a `Suite` or `SuitePlatform` as its controller: a copy that keeps the label is a policy of the administrator. They **take effect only where the CNI of the cluster enforces NetworkPolicy** ([below](#enforcement-is-the-cni)).

## In a `Suite` namespace

One NetworkPolicy per row, named `<suite>-<suffix>` (a long `Suite` name is shortened with a hash to stay
within 63 characters).

| Suffix | Pods | Let in from | Ports |
|---|---|---|---|
| `deny-ingress` | every pod | nobody | none: the default deny |
| `allow-same-namespace` | every pod **except the media proxies and the Valkey of the spam filter of Messages** | the pods of the same namespace | all: the apps, their workers and Jobs, PostgreSQL and Valkey reach each other |
| `router-<service>` | the pods behind the Route or Ingress of each app | the router (see below) | the Service ports that the Route or Ingress names (all of them when a Route names none), as their target ports. The Docs media proxy Service has the public port 8080, behind its Route or Ingress, and the internal port 8081: only 8080 opens to the router |
| `allow-monitoring` | every pod | the monitoring namespaces (see below) | all. Not created on Kubernetes without `monitoringNamespaceLabels` |
| `allow-operator` | every pod | the namespace of `lsn-operator`, which checks an external PostgreSQL, Valkey or S3 that may run in the namespace | all |
| `allow-cloudnative-pg` | the pods of a CloudNativePG cluster | the CloudNativePG operator pods, **in its namespace** once `cloudNativePGNamespace` names it, in any namespace until then (see below) | 5432 and 8000 (the instance manager) |
| `allow-opensearch-operator` | the pods labelled `opensearch.org/opensearch-cluster`. The policy is always created and has no effect when no OpenSearch runs in this namespace | the OpenSearch operator pods, **in its namespace** once `openSearchOperatorNamespace` names it, in any namespace until then (see below) | 9200 |
| `docs-media-proxy-internal` | the Docs media proxy, **only when the `Suite` has Docs** | the Docs `yhub` and `yProvider` pods only | 8081, the internal plain-HTTP port |
| `loadbalancer-<service>` | the pods behind a Service of type LoadBalancer of an app: from `v0.9`, the inbound SMTP of Messages (`messages-pymta`), **only while inbound mail is on** | **every source**: the mail servers of the Internet | the target port 2525 of the Service, behind port 25. Only the Service that the operator made for the `Messages` of the `Suite` counts: a Service of your own with the label of the operator gets no policy |
| `messages-mpa-valkey` | the Valkey of the spam filter of Messages, **only when the `Suite` has Messages** | the spam filter (`mpa`) pods only | 6379. That Valkey has no password |
| `egress-no-metadata` | every pod | **egress** policy: every pod of the cluster and every address outside it, except the addresses of the cloud instance metadata services (`169.254.169.254`, `169.254.169.252`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`, and `fd00:ec2::254`, `fd20:ce::254` and `fe80::a9fe:a9fe` for IPv6) | all. On a CNI that applies it as written it breaks no app that does not read the credentials of the node (Cilium: see below), and it closes the most valuable target of a compromised pod on a cloud cluster. The rest of the egress (limited to what each app needs) is not done. Not created in a namespace that has an egress policy of its own, see below. The `Suite` namespace and the platform namespace (Keycloak, `<platform>-platform-egress-no-metadata`) both get it <!-- lsn-allow-ip: the metadata addresses of the clouds --> |

**The operators of CloudNativePG and OpenSearch.** The two policies match the operator pods by their `app.kubernetes.io/name` label. When the platform names the namespace that runs the operator, the pods are matched **in that namespace only**, selected by `kubernetes.io/metadata.name`: a pod of another namespace that carries the same label is not let in. The namespaces are fields of `spec.network.policies` of the `SuitePlatform`:

| Field | Where it points | Left empty |
|---|---|---|
| `cloudNativePGNamespace` | `openshift-operators` (OLM on OpenShift), `cnpg-system` (the upstream manifest and chart, and OKD), `default-cloudnativedb` (the Argo CD path of `lsn-socle`) | a pod labelled as the operator is let in **from any namespace**, as before `v0.11`; the `SuitePlatform` gets the condition `CloudNativePGNamespaceNotSet` (`True`, a warning) that names the field |
| `openSearchOperatorNamespace` | `opensearch-operator` | a pod labelled as the operator is let in from any namespace |

There is no default: the operator cannot know where you installed CloudNativePG, and a wrong name cuts the operator off from the PostgreSQL pods (the status, the failover, the backup before an upgrade stop, and the apps keep working, so nothing says it). Neither the platform type nor the cluster is used to guess the namespace. Name it to close the peer, and read it from an object that only the cluster admin or OLM writes, not from the pods (any pod can carry the label of the operator): the namespace of the webhook of the operator, `kubectl get validatingwebhookconfigurations -o json | jq -r '.items[].webhooks[] | select((.name | test("cnpg")) or (.clientConfig.service.name // "" | test("cnpg|cloudnative"))) | .clientConfig.service.namespace' | sort -u` (`opensearch` for the OpenSearch operator). Under OLM the CSV that is not a copy gives the same, `kubectl get csv -A -l '!olm.copiedFrom' | grep -i cloudnative`; if it lists the operator in more than one namespace, trust the webhook, because a namespace admin can create a CSV of their own.

**`egress-no-metadata` and the policies of the administrator.** NetworkPolicies add up: an egress policy that allows `0.0.0.0/0` in the same namespace (one that a chart brings, or that a namespace administrator or a tenant creates) opens the metadata address again, and the policy of the operator, which allows everything but the metadata addresses, would also open what a stricter egress policy forbids. So the operator creates `egress-no-metadata` **only in a namespace that has no egress `NetworkPolicy` that it does not own** (a policy whose types include `Egress`, or that has egress rules). When it finds one, it does not create its policy (or deletes the one it had), and the `Suite` (or the `SuitePlatform`, for its own namespace) gets the condition `EgressPolicyByAdmin`, `True`, that names the policies: the block of the metadata address then relies on your egress policies, or on an `AdminNetworkPolicy`. A pod that your policies do not select is not blocked. The operator looks again when such a policy is created, changed or deleted. To stop the operator from creating the policy at all, set `spec.network.policies.egressNoMetadata: false` on the `SuitePlatform`; the default is `true`.

**What the egress policy protects against.** A **compromised app pod**, not the administrator of the namespace: that administrator can delete the policy, or add any egress policy (even one that selects no pod) so that the operator steps aside, and then run a pod that reads the metadata service. Against them only the cluster answers work (below). Two limits first:

- **A cluster-wide egress baseline is cancelled by this policy.** A `BaselineAdminNetworkPolicy` is consulted only for the pods that no NetworkPolicy selects, and `egress-no-metadata` selects every pod, so the baseline no longer applies to them. The same holds for the allow-only cluster-wide policies of a CNI (a Cilium `CiliumClusterwideNetworkPolicy`, for instance). The `EgressFirewall` of OVN-Kubernetes, the tiers of Calico and the deny rules of an `AdminNetworkPolicy` still apply. **If you restrict egress cluster-wide with a baseline or a CNI cluster policy, set `egressNoMetadata: false`.** The operator does not detect them (a candidate for `v0.12`).
- **Cilium** (documented, **not tested**: the e2e of the operator runs on kindnet and cannot catch it). Cilium matches `0.0.0.0/0` in an `ipBlock` only against addresses outside the cluster, unless `policy-cidr-match-mode` is `nodes`: with the default, the pods of a `Suite` lose the kube-apiserver, the host and the other nodes (the CloudNativePG instance manager among them). Setting `policy-cidr-match-mode: nodes` should cover a control plane that runs on nodes of the cluster; where the API server is outside the nodes (a managed control plane), `egressNoMetadata: false` is the only way out that does not depend on the CNI mode. In both cases keep an IMDS hop limit of 1 or an `AdminNetworkPolicy` as the real block of the metadata address.
- **A policy that cannot be applied** (an admission policy such as Gatekeeper or Kyverno refuses an `ipBlock` of `0.0.0.0/0`, the API server fails, or a policy of that name belongs to another object): the rest of the reconcile goes on, the operator tries again every minute, and the `Suite` (or the `SuitePlatform`) gets the condition `EgressPolicyApplied` `False`. Its reason tells the cases apart: `ApplyFailed` (*NOT in force*: no policy of the operator is there), `ApplyFailedStale` (the update was refused or the policy could not be read, and a *previous version is still enforced*, which may differ from what the platform asks), `NameTaken` (a policy of that name is controlled by another object, it is not touched), `DeleteFailed` (a policy that should go stays). **The status holds only the reason and the code of the API answer** (for example *Forbidden (HTTP 403)*), so that an admission webhook whose text changes at every call does not write the status at every pass; **the cause, as the API server said it, is in a Warning event and in the operator log**, announced when the condition turns `False`, when its reason or its HTTP code changes. The event is kept about an hour: read it, or the log, soon after. One limit: when the namespace cannot even be listed, the error stops the rest of the `Suite` reconcile, and the retry follows the error back-off, not the one minute. It is not an ordinary degradation: the `Suite` keeps working.
- **On Azure**, blocking `168.63.129.16` cuts DNS for a pod with `dnsPolicy: Default`; `ClusterFirst`, which the pods of La Suite use, is not affected.

The answers that no namespace administrator can undo are at the cluster: IMDSv2 required with a hop limit of 1 on the nodes, so that a pod cannot reach the instance credentials whatever the policies say, and an `AdminNetworkPolicy` (supported by OVN-Kubernetes) that denies the metadata address to every non-system namespace (the infrastructure layer, `lsn-socle`). The list of addresses is the ones of AWS, Azure, GCP (including the GKE metadata server and its IPv6 address `fd20:ce::254`), OpenStack, Oracle Cloud (`192.0.0.192`) and Alibaba Cloud (`100.100.100.200` is inside `100.64.0.0/10`, the shared address space: only that address is blocked, and a cluster that uses it for something else turns the policy off); the link-local range is not blocked as a whole, because `169.254.20.10` is the node-local DNS cache.

The media proxy of Docs is outside `allow-same-namespace`: its public port is reached through the router, and
its internal port 8081 only by the two Docs components that need it.

The file scanner has no public port: it is reached only from its own namespace.

**The router.** On OpenShift, the namespaces labelled `policy-group.network.openshift.io/ingress` and
`policy-group.network.openshift.io/host-network`; you set nothing. On Kubernetes, the namespaces that match
`ingressNamespaceLabels`; without it, **every namespace**, so the public ports are open but the rest of the
fence holds. The browsers reach an app through the router, and so does the back-channel logout of Keycloak,
which calls the public host of the app.

**Monitoring.** On OpenShift, the namespaces labelled `policy-group.network.openshift.io/monitoring`. On
Kubernetes, the namespaces that match `monitoringNamespaceLabels`; without it, nothing is let in.

## In the platform namespace

| What | How | Let in |
|---|---|---|
| **Keycloak, HTTP 8080** | the field `networkPolicy.http` of the `Keycloak` resource, which drives the policy of the Keycloak operator (a second policy could not close what that one opens) | its own namespace, the router, the operator's namespace, and the namespaces of **every `Suite` that references the `SuitePlatform`**. The list follows the `Suite`s as they come and go. On Kubernetes without `ingressNamespaceLabels` the router is every namespace, so 8080 is open to all, like the public ports of the apps |
| **Keycloak, management 9000** | left as the Keycloak operator opens it | everyone. Closing it is part of the [hardening before `v1.0`](../wp/WP-0010-hardening-before-v1.md) |
| **The shared OpenSearch** | a NetworkPolicy `<cluster>-ingress` owned by the `SuitePlatform` | every pod of its own namespace (the nodes, the dashboards, the security configuration Job), on every port; port 9200 from the OpenSearch operator, the operator's namespace and the namespaces of the `Suite`s that run Messages; monitoring |

Nothing else of the platform namespace is fenced in `v0.8`: it holds the objects of your own baseline, and a default
deny there could break them. From `v0.11` it gets one **egress** policy, `<platform>-platform-egress-no-metadata`, the same as
a `Suite` namespace and by the same rule (see below): Keycloak is the pod that faces the internet, and the cloud
metadata address is the first target of a compromised one.

## Settings

All on the `SuitePlatform`, in `spec.network.policies`:

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Apply the NetworkPolicies to every `Suite` of the platform, to its Keycloak and to its OpenSearch. `false` removes them. |
| `ingressNamespaceLabels` | none | Kubernetes only: the labels of the namespace of your ingress controller. |
| `monitoringNamespaceLabels` | none | Kubernetes only: the labels of the namespace of your monitoring stack. |
| `cloudNativePGNamespace` | none | The namespace of the CloudNativePG operator (see [In a `Suite` namespace](#in-a-suite-namespace)). Name it. |
| `openSearchOperatorNamespace` | none | The namespace of the OpenSearch operator. |
| `egressNoMetadata` | `true` | Apply the egress policy that blocks the cloud metadata addresses, where the namespace has no egress policy of its own. |

On Kubernetes, name the namespaces by the label that Kubernetes sets on every namespace, or by a label of
your own:

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: prod
spec:
  network:
    policies:
      ingressNamespaceLabels:
        kubernetes.io/metadata.name: ingress-nginx
      monitoringNamespaceLabels:
        kubernetes.io/metadata.name: monitoring
```

## Turn them off

Set `spec.network.policies.enabled: false` on the `SuitePlatform`. The operator deletes its NetworkPolicies from
the `Suite` namespaces and from the platform namespace, and removes the field `networkPolicy` from the `Keycloak`
resource; the Keycloak operator then applies its own default policy, which opens 8080 to every namespace.

You can delete the policies by hand with
`kubectl -n <namespace> delete networkpolicy -l app.kubernetes.io/managed-by=lsn-operator`, but the next
reconcile **brings them back**: the field is the switch.

## Check what is applied

```sh
kubectl -n <namespace> get networkpolicy -l app.kubernetes.io/managed-by=lsn-operator
kubectl -n <platform namespace> get networkpolicy
kubectl -n <platform namespace> get keycloak <name> -o jsonpath='{.spec.networkPolicy}'
```

To see the fence work, connect from a throwaway pod in **another** namespace to the PostgreSQL Service of a
`Suite` (port 5432): the connection times out. The same pod reaches the public host of an app through the
router.

## Enforcement is the CNI

NetworkPolicies do nothing on a CNI that does not enforce them, and the operator cannot tell: it reports the
policies it applies, never an isolation. Tested:

- **kindnet on kind**: the e2e tests check first that the CNI enforces NetworkPolicy, and fail if it stops.
- **OVN-Kubernetes on OpenShift** (the STARTX lab, OpenShift 4.22, the `v0.8` gate): enforced. From another
  namespace, PostgreSQL, Valkey, the app backends, the media proxy, the file scanner, Keycloak and OpenSearch
  time out; the router reaches the apps and Keycloak; the flows that go out of the cluster and back in through
  the router (the back-channel logout from the Keycloak namespace, Messages calling Drive) reach the backends.

On another CNI, check once that a pod in another namespace is refused, as above.

## What it does not do

- **Egress is open but for the metadata addresses**: the egress rules of each app (S3, registry, proxy, the address
  that the back-channel logout goes through) are not written. A later release decides.
- **Keycloak 9000** stays open, as said above.
- **It does not protect a namespace that you add pods to.** A pod of yours in a `Suite` namespace gets the
  default deny like the others; write your own NetworkPolicy for it, policies add up.
- **It is not a guarantee of isolation** without an enforcing CNI.

## When something stops working

| Symptom | Look at |
|---|---|
| An app does not answer from the browser after the policies came | On Kubernetes, `ingressNamespaceLabels` that match no namespace close the public ports. Check the labels of the namespace of your ingress controller: `kubectl get ns --show-labels`. |
| Metrics of the apps are not scraped | On Kubernetes, `monitoringNamespaceLabels` is not set, or does not match your monitoring namespace. |
| A sign-out does not reach an app (the back-channel logout) | The call comes in through the router: check the router rule above, and the [identity guide](identity.md#single-sign-on). |
| A `Suite` reports an external PostgreSQL, Valkey or S3 as failing its check | `allow-operator` should let the operator in; check that the operator runs in the namespace that it was installed in. |
| A pod you added is unreachable | It has only the default deny and the same-namespace rule. Add a NetworkPolicy for it. |
| You want to rule the policies out | Set `enabled: false` and retry. |
