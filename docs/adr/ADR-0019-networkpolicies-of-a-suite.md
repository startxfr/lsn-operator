# ADR-0019: NetworkPolicies of a Suite

- Status: accepted (2026-12-10: ingress only by the user, Keycloak 9000 by lsn-main)
- Date: 2026-12-10
- Deciders: STARTX La Suite numérique team; user decision of 2026-12-10 (ingress only in
  `v0.8`) and lsn-main's (Keycloak 9000), both relayed by lsn-main
- Related: [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0008](ADR-0008-platforms-and-exposure.md),
  [ADR-0010](ADR-0010-environments-and-workload-placement.md),
  [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md),
  [ADR-0017](ADR-0017-suite-composition.md),
  [ADR-0018](ADR-0018-filescanner-in-a-suite.md),
  [WP-0005](../wp/WP-0005-wave-1-apps.md) (`v0.8`),
  [WP-0010](../wp/WP-0010-hardening-before-v1.md), lsn-startx-context
  `docs/analysis/v0.8-filescanner-and-networkpolicies.md` (lsn-assist's study of
  2026-12-10, with the table of flows)

## Context and problem

Nothing fences a `Suite` today: any pod of the cluster reaches the PostgreSQL, the Valkey
and the apps of a `Suite`, the plain-HTTP internal port 8081 of the Docs media proxy, and
the Keycloak and OpenSearch of the platform. The Keycloak operator opens 8080 and 9000 of
Keycloak to every source. The operator itself calls only the Kubernetes API, Keycloak
8080, OpenSearch 9200, its OCI registry and the S3 API: never an app (lsn-assist's study,
§2.2). We must decide which traffic the operator fences, how it names the sources, how
Keycloak and OpenSearch are covered, and how a platform without an enforcing CNI is
handled.

## Considered options

Direction:

1. Ingress only.
2. Ingress and egress.

Naming the `Suite` namespaces in the policies of the platform namespace:

1. A label that the operator writes on each `Suite` namespace.
2. Their names, through the label `kubernetes.io/metadata.name` that Kubernetes sets on
   every namespace.

Keycloak 8080:

1. A NetworkPolicy of the operator next to the one of the Keycloak operator.
2. The `networkPolicy` field of the `Keycloak` resource, which drives the Keycloak
   operator's own policy.

## Decision

Ingress only in `v0.8` (user, 2026-12-10), the namespaces by name, Keycloak through its
resource.

**In each `Suite` namespace**, NetworkPolicies owned by the `Suite`, labelled
`app.kubernetes.io/managed-by: lsn-operator`:

- a default deny of ingress for every pod;
- an allow from the same namespace for every pod, except the Docs media proxy, so that
  the apps, their workers, their Jobs, their PostgreSQL, Valkey and FileScanner reach each
  other, and a scanner posts its verdict to the backend Service of an app;
- the Docs media proxy: its public port from the router, and its internal port 8081 only
  from the Docs `yhub` and `y-provider` pods, the two that need it;
- an allow from the router (or ingress controller) to the pods behind the Routes and
  Ingresses of the apps, on their target ports, computed from the rendered Routes,
  Ingresses and Services: the browsers, and the back-channel logout of Keycloak, which
  comes in through the public host;
- an allow from monitoring;
- an allow from the operator's namespace: it checks the external PostgreSQL, Valkey and
  S3 of a `Suite`, which may run in the `Suite` namespace;
- an allow from the CloudNativePG operator to the PostgreSQL pods (5432 and the instance
  manager, 8000), by the pod labels of the operator in any namespace.

> Amended on 2026-12-10 at implementation (`v0.8` S4): monitoring is let in on every port
> rather than on metrics ports that differ by chart, and the operator's namespace is let
> in, as the e2e tests run their S3 inside the `Suite` namespace and a customer may too.

**In the platform namespace**:

- Keycloak 8080 through `Keycloak.spec.networkPolicy.http`: the router, the operator's
  namespace, and the namespaces of the `Suite`s that use the managed Keycloak of the
  platform. NetworkPolicies add up, so a second policy could not close what the Keycloak
  operator's opens. Keycloak 9000 (management) stays as the Keycloak operator opens it in
  `v0.8`; [WP-0010](../wp/WP-0010-hardening-before-v1.md) records it (lsn-main,
  2026-12-10).
- OpenSearch 9200 and 9300: a NetworkPolicy owned by the `SuitePlatform` that lets in the
  OpenSearch nodes and dashboards of the namespace, the OpenSearch operator, the operator's
  namespace, monitoring, and the namespaces of the `Suite`s that run Messages.
- Nothing else of the platform namespace in `v0.8`: the namespace holds objects of the
  user's baseline, and a default deny there could break them.

**Naming sources.** The `Suite` namespaces are named with `kubernetes.io/metadata.name`
`In` the list that the operator knows: the operator writes no label on a namespace it
does not own, and the lists follow the `Suite`s as they come and go. The router is the
namespace label `policy-group.network.openshift.io/ingress` on OpenShift, monitoring
`policy-group.network.openshift.io/monitoring`. On Kubernetes they are selectors in
`SuitePlatform.spec.network.policies` (the namespace of the ingress controller, of
monitoring); without them the public ports are open to every namespace and the metrics
ports closed, and the rest of the fence still holds.

**Opt-out and rollback.** `SuitePlatform.spec.network.policies.enabled`, `true` by default,
turns them off for all its `Suite`s: the operator then deletes its NetworkPolicies and
leaves the `Keycloak` field unset. By hand, the operator's policies go with one command
(`kubectl delete networkpolicy -l app.kubernetes.io/managed-by=lsn-operator`), but the next
reconcile brings them back; the field is the switch.

**Enforcement is the CNI's.** NetworkPolicies do nothing on a CNI that does not enforce
them, and the operator cannot tell. It reports the policies it applies, never an
isolation; the user guide names the CNIs tested: OVN-Kubernetes on OpenShift (the lab) and
kindnet on kind (the e2e checks it first, and fails if kind stops enforcing).

**Egress** is not fenced in `v0.8` (user, 2026-12-10): it depends on each customer's S3,
registry, proxy and the address of the load balancer that the back-channel logout goes
through. It is left to a later decision.

## Consequences

- Good: another tenant, or any compromised pod outside a `Suite`, no longer reaches its
  databases, caches, scanner and internal ports, nor the Keycloak admin API of the
  platform, without the operator writing anything on namespaces it does not own.
- Good: the policies are derived from what the operator renders, so a new Route or
  component is covered without a table to maintain by hand.
- Bad: the back-channel logout and Messages to Drive go out of the cluster and back in
  through the router; on OVN-Kubernetes that hairpin is expected to come in from the router
  pods, which is checked at the `v0.8` gate, not proven yet.
- Bad: Keycloak 9000 and egress stay open in `v0.8`.
- Follow-up: [WP-0005](../wp/WP-0005-wave-1-apps.md) `v0.8` steps (API, controllers, e2e
  probe matrix, gate); [WP-0010](../wp/WP-0010-hardening-before-v1.md) for Keycloak 9000
  and the egress decision.
