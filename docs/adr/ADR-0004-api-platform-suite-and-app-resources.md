# ADR-0004: API: SuitePlatform, Suite and one resource per app

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [architecture](../architecture.md), [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md), [ADR-0007](ADR-0007-identity-keycloak-admin-api.md),
  lsn-startx-context [ADR-0011](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0011-identity-federation-keycloak-broker.md)
  and [ADR-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0014-deployment-waves-and-mvp.md)

## Context and problem

One Keycloak serves every tenant with one realm per tenant (lsn-startx-context ADR-0011).
A cluster can host several tenants. The suite will grow to about twenty apps over four
waves. We need an API that separates what is shared from what belongs to a tenant, and
that keeps each app's status readable.

## Considered options

Tenancy:

1. A cluster-scoped platform resource plus one namespaced resource per tenant.
2. One self-contained resource per tenant, each with its own Keycloak.
3. A single suite per cluster.

Per-app split:

1. An aggregate `Suite` that creates one child resource per app.
2. A single `Suite` resource with an `apps.<name>` section and one controller.
3. Per-app resources only, wired by the user.

## Decision

Tenancy option 1 and split option 1.

| Kind | Scope | Purpose |
|---|---|---|
| `SuitePlatform` | cluster | Shared layer: platform namespace, Keycloak (managed or external), shared OpenSearch, provider defaults for components, network settings (TLS, LoadBalancer), suite release repository, default placement. One per environment that needs its own shared layer (for example `dev` and `prod`, [ADR-0010](ADR-0010-environments-and-workload-placement.md)) |
| `Suite` | namespace | One tenant: suite release version, domain, identity mode, component overrides, enabled apps, deletion policy. All its objects live in its namespace |
| `Docs`, `Drive`, `Messages`, `FileScanner` (W1); `People`, `Find`, `Menshen`, `Meet` (W2); later others | namespace | One app: chart reference, connection Secret references, hostnames, sizing, extra values |

- **Ownership**: a `Suite` owns its child app resources, its infrastructure objects and
  its connection Secrets. An app resource owns the objects rendered from its chart.
  Secrets supplied by users are only read, never copied across namespaces.
- **Child resources are generated, but usable on their own.** An app resource refers to
  connection Secrets (database, Redis, S3, OIDC, cross-app URLs). The `Suite` writes
  them. A user can instead create an app resource that points to Secrets written by hand.
- **Child resources follow the `Suite`.** Edits to fields the `Suite` sets are reverted.
  Per-app tuning goes through `Suite.spec.apps.<name>`, which carries the same fields
  as the app resource.
- **Status**: `observedGeneration`, plus `metav1.Condition` entries `Available`,
  `Progressing`, `Degraded`, and specific ones (`ProviderAvailable`, `ReleaseResolved`,
  `IdentityReady`, `Supported`). `Suite.status.apps[]` gives each app's URL, chart
  version and readiness.
- **Immutable fields** (CEL `self == oldSelf`): `Suite.spec.platformRef`, the realm name,
  and the ProConnect client ID once set ([ADR-0007](ADR-0007-identity-keycloak-admin-api.md)).
- **Deletion**: `Suite.spec.deletionPolicy: Retain | Delete`, default `Retain`. A
  finalizer handles it.
  - With `Retain`, the operator removes its owner references from data-bearing objects
    (database cluster, PVCs, buckets, OpenSearch indexes, Keycloak realm) before the cascade, so
    the data outlives the `Suite`.
  - With `Delete`, everything goes, the realm included.

## Consequences

- Good: one apply creates a tenant. Each app has its own status and its own controller,
  so adding a wave-2 app means adding one kind.
- Good: the connection Secrets give a single "bring your own" path for every app.
- Bad: more kinds to version and document, and a larger RBAC footprint.
- Bad: a retained tenant leaves orphaned objects that an administrator must clean up.
- Follow-up: types and the `SuitePlatform`/`Suite` controllers in
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md); apps in
  [WP-0005](../wp/WP-0005-wave-1-apps.md).
