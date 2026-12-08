# ADR-0010: Several environments on one cluster and workload placement

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0005](ADR-0005-infrastructure-components.md), [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0008](ADR-0008-platforms-and-exposure.md)

## Context and problem

A customer may run the suite twice on one cluster, for example `dev` and `prod`, with
the same configuration. Each environment must run on its own nodes, selected by labels
and protected by taints. One operator instance serves the whole cluster (AllNamespaces,
[ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md)).

## Considered options

1. One `SuitePlatform` per environment, with a placement inherited down to every pod.
2. One `SuitePlatform` shared by both environments, with placement set only per `Suite`.
3. One operator per environment.

## Decision

Chosen option 1. Option 2 remains possible, because a `Suite` can override its
platform's placement.

- **Environments**: each environment is a `SuitePlatform` (`dev`, `prod`) with its own
  namespace, Keycloak, OpenSearch, LoadBalancer pool and placement. Each `Suite` points to
  its environment through `platformRef`. Dev and prod do not share identity or search.
- **`placement`** type: `nodeSelector`, `tolerations`, `affinity`,
  `topologySpreadConstraints`, `priorityClassName`. Since
  [ADR-0012](ADR-0012-lighter-placement-below-suite.md), levels 3 and 4 below use a
  lighter type (`nodeSelector`, `tolerations`, `priorityClassName`), so that the CRDs stay
  small.
- **Inheritance**, from general to specific:
  1. `SuitePlatform.spec.placement`
  2. `Suite.spec.placement`
  3. `Suite.spec.apps.<app>.placement`
  4. `Suite.spec.apps.<app>.components.<component>.placement`

  Each field a level sets replaces the same field from the levels above it. Fields it
  does not set are inherited.
- **Where it is applied**: to every pod the operator causes to exist.
  - The platform Keycloak (`Keycloak.spec.scheduling`) and its CNPG cluster.
  - The OpenSearch node pools.
  - The tenant CNPG clusters and Valkey StatefulSets.
  - Every chart component and Job. The charts expose `nodeSelector`, `tolerations` and
    `affinity` per component (checked in docs and drive), and the suite release manifest
    lists the value paths of each chart's components
    ([ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md)). A chart that lacks
    them for a component blocks the release.
- **Same configuration**: the two `Suite` specs differ only in namespace, `platformRef`,
  `domain`, `version` and secrets. The user guide gives a Kustomize base with `dev` and
  `prod` overlays.
- **Promotion**: each `Suite` has its own `spec.version`, so a new suite release is
  validated on dev before prod is bumped.
- **Shared operator**:
  - An operator upgrade must not change the objects rendered for an unchanged suite
    release, except for fixes listed in the operator release notes. CI checks this with
    golden render tests.
  - On clusters with a prod environment, `installPlanApproval: Manual` is recommended.
- **Prerequisites outside the operator**, documented in the user guide:
  - the operator pod's own placement goes through the OLM `Subscription.spec.config`;
  - node DaemonSets must tolerate the taints: MetalLB speakers (to announce the SMTP IP
    from the right nodes), log collectors and the node exporter;
  - the OpenSearch sysctl Tuned profile must target the right nodes.

## Consequences

- Good: dev and prod are isolated in scheduling, identity, search and network exposure,
  with one operator.
- Good: one placement setting at the platform level covers the usual case.
- Bad: every placement field must be threaded through each component and each chart.
  Placement per component is part of the common chart values contract
  (lsn-startx-context [ADR-0012](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0012-openshift-support-in-upstream-charts.md)),
  so the Messages chart (lsn-startx-context WP-0006) exposes it too.
- Bad: the shared operator is a single point of change for both environments.
- Follow-up: the `placement` type and its inheritance in
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md); applying it to components in
  [WP-0003](../wp/WP-0003-infrastructure-components.md), to charts in
  [WP-0002](../wp/WP-0002-chart-engine-and-suite-releases.md). Network isolation between
  `Suite` namespaces (NetworkPolicies) is to be decided in [WP-0005](../wp/WP-0005-wave-1-apps.md).
