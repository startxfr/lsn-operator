# Network policies

What the operator fences around a `Suite`, how to tell it where your router and monitoring are on
Kubernetes, and how to turn it off.

> Status, `v0.8`: released in `v0.8.0`, proven on kind with kindnet and on OpenShift with OVN-Kubernetes
> (the `v0.8` gate). Decisions: [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md).

## What it does

Without it, any pod of the cluster reaches the PostgreSQL, the Valkey and the apps of a `Suite`, the internal
port of the Docs media proxy, and the Keycloak and OpenSearch of the platform. With it:

- **Ingress only.** The operator writes NetworkPolicies that say who may *connect to* the pods. It does **not**
  restrict what the pods connect out to (see [What it does not do](#what-it-does-not-do)).
- **A `Suite` namespace is closed by default** and opened for the flows below.
- **The Keycloak and the OpenSearch of the platform** are fenced too, through their own resources.
- Everything is **derived from what the operator renders**: a Route or an Ingress of an app opens its port, and a
  new app is covered without a table that you maintain.

NetworkPolicies are labelled `app.kubernetes.io/managed-by: lsn-operator` and owned by the `Suite`, so they go
with it. They **take effect only where the CNI of the cluster enforces NetworkPolicy** ([below](#enforcement-is-the-cni)).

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
| `allow-cloudnative-pg` | the pods of a CloudNativePG cluster | the CloudNativePG operator pods, **in its namespace only** (`cloudNativePGNamespace`, see below) | 5432 and 8000 (the instance manager) |
| `allow-opensearch-operator` | the pods labelled `opensearch.org/opensearch-cluster`. The policy is always created and has no effect when no OpenSearch runs in this namespace | the OpenSearch operator pods, **in its namespace only** (`openSearchOperatorNamespace`, see below) | 9200 |
| `docs-media-proxy-internal` | the Docs media proxy, **only when the `Suite` has Docs** | the Docs `yhub` and `yProvider` pods only | 8081, the internal plain-HTTP port |
| `loadbalancer-<service>` | the pods behind a Service of type LoadBalancer of an app: from `v0.9`, the inbound SMTP of Messages (`messages-pymta`), **only while inbound mail is on** | **every source**: the mail servers of the Internet | the target port 2525 of the Service, behind port 25. Only the Service that the operator made for the `Messages` of the `Suite` counts: a Service of your own with the label of the operator gets no policy |
| `messages-mpa-valkey` | the Valkey of the spam filter of Messages, **only when the `Suite` has Messages** | the spam filter (`mpa`) pods only | 6379. That Valkey has no password |
| `egress-no-metadata` | every pod | **egress** policy: every pod of the cluster and every address outside it, except the cloud instance metadata address (`169.254.169.254`, and `fd00:ec2::254` for IPv6) | all. It breaks no app, and closes the most valuable target of a compromised pod on a cloud cluster: the credentials of the node. The rest of the egress (limited to what each app needs) is not done |

**The operators of CloudNativePG and OpenSearch.** The two policies match the operator pods by their `app.kubernetes.io/name` label **in the namespace that runs the operator**, selected by `kubernetes.io/metadata.name`. A pod of another namespace that carries the same label is not let in. The namespaces are fields of `spec.network.policies` of the `SuitePlatform`:

| Field | Default |
|---|---|
| `cloudNativePGNamespace` | `openshift-operators` on OpenShift (where OLM installs it), `cnpg-system` elsewhere |
| `openSearchOperatorNamespace` | `opensearch-operator` |

**OKD** runs CloudNativePG in `cnpg-system` (the STARTX catalog), and the default follows the platform: an OKD platform is detected as OpenShift, so it gets `openshift-operators`. Set `cloudNativePGNamespace: cnpg-system` on an OKD platform, or its PostgreSQL pods stay unreachable by the operator.

Set the field when your operator runs elsewhere: with a wrong name the operator is refused, the PostgreSQL pods (or the OpenSearch nodes) cannot be reached by it, and the cluster stops reconciling.

**What `egress-no-metadata` does not do.** NetworkPolicies add up: any other egress policy of the namespace that allows `0.0.0.0/0` (one that a chart brings, or that a namespace administrator creates) opens the metadata address again, because the policy of the operator only lists what is allowed and cannot forbid what another policy allows. It guards against a compromised pod in a namespace that you administer, not against its administrator. The answers that no namespace administrator can undo are at the cluster: IMDSv2 required with a hop limit of 1 on the nodes, so that a pod cannot reach the instance credentials whatever the policies say, and an `AdminNetworkPolicy` (supported by OVN-Kubernetes) that denies the metadata address to every non-system namespace (the infrastructure layer, `lsn-socle`).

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
deny there could break them.

## Settings

All on the `SuitePlatform`, in `spec.network.policies`:

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Apply the NetworkPolicies to every `Suite` of the platform, to its Keycloak and to its OpenSearch. `false` removes them. |
| `ingressNamespaceLabels` | none | Kubernetes only: the labels of the namespace of your ingress controller. |
| `monitoringNamespaceLabels` | none | Kubernetes only: the labels of the namespace of your monitoring stack. |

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

- **No egress rules** in `v0.8`: they depend on your S3, registry, proxy and the address that the back-channel
  logout goes through. A later release decides.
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
