# ADR-0005: Infrastructure components: managed or external, per tenant

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  lsn-startx-context [ADR-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0010-infrastructure-providers.md)
  and [platform building blocks](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/platform-building-blocks.md),
  [WP-0003](../wp/WP-0003-infrastructure-components.md)

## Context and problem

Every app needs PostgreSQL, Redis and S3. Messages also needs OpenSearch. Each can come
from a provider operator or from the customer (lsn-startx-context ADR-0010). OLM v1
refuses bundles that declare dependencies and never installs missing operators, so the
operator has to find providers at run time.

## Considered options

1. Quay-style component list (`kind`, `managed`, `provider`), with provider CRDs detected
   at reconcile time.
2. OLM dependencies on the provider operators.
3. Only external components.

## Decision

Chosen option 1.

- **Model**: `components: [{kind, managed, provider, external}]` on `SuitePlatform`
  (defaults) and on `Suite` (overrides). `external` holds non-secret settings and a
  `credentialsSecretRef` in the `Suite` namespace.
- **Detection**: at each reconcile, the operator checks that the provider's CRDs exist.
  If one is missing it sets `ProviderAvailable=False`, reason `ProviderMissing`, with the
  CRD name, and requeues. It never installs an operator.
- **Placement**: PostgreSQL and Valkey are per tenant; OpenSearch is shared per platform.

| Kind | Managed provider | Placement | Notes |
|---|---|---|---|
| `postgresql` | CloudNativePG `Cluster` + `Database` per app | **one cluster per `Suite`** | Databases: docs, yhub, drive, messages. 1 instance on SNO, configurable. Optional `ScheduledBackup` to S3 |
| `valkey` | built-in StatefulSet, no chart | **per `Suite`, two instances** | One durable (AOF, `noeviction`) for the Docs yhub, one cache for everything else |
| `opensearch` | opensearch-k8s-operator `OpenSearchCluster` | **per `SuitePlatform`**, created when a first `Suite` enables Messages | Each `Suite` gets an index prefix (`<namespace>-<name>`) and its own OpenSearch user and role, limited to `<prefix>*` (`OpensearchUser`, `OpensearchRole`, `OpensearchUserRoleBinding`). This needs an index prefix setting in Messages, which today hard-codes the index name `messages`: a patch in the `lsn-messages` fork, tracked by lsn-startx-context [WP-0009](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0009-messages-configurable-search-index.md). Until it is there, or on request (`dedicated: true`), the `Suite` gets its own cluster. `setVMMaxMapCount: false`; the sysctl is the platform's job |
| `objectStorage` | ODF / Rook `ObjectBucketClaim` | one bucket per app and `Suite` | When the OBC API is missing, external S3 is required, and that is the SNO case. MinIO is not supported |
| Keycloak | RHBK or community operator | **platform** | See [ADR-0007](ADR-0007-identity-keycloak-admin-api.md). Its database is a CNPG cluster in the platform namespace by default; [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md) adds an existing CNPG cluster or any PostgreSQL |

- **External**: the operator only checks connectivity and writes the connection Secrets.
  For external PostgreSQL the customer provides one database per app. For external S3,
  one bucket per app, or credentials that can create them.
- **Connection Secrets**: one per component and app, with a stable key layout. They are
  the only interface between the `Suite` controller and the app controllers.
- **Generated secrets** (Django secret keys, JWT keys, Valkey passwords) are created once
  and never rotated silently.

## Consequences

- Good: works on OLM Classic, OLM v1 and OperatorHub.io. A missing provider is visible in
  the status instead of silently failing.
- Good: tenant isolation for relational data, backups and restores.
- Good: one OpenSearch per platform instead of one per tenant, the heaviest component saved.
- Bad: the footprint grows with each tenant: one PostgreSQL and two Valkey each. Sizing
  must say so.
- Bad: shared OpenSearch depends on a Messages change (index prefix) that has to be made
  in the fork and proposed upstream (lsn-startx-context [WP-0009](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0009-messages-configurable-search-index.md)).
- Bad: STARTX supports the built-in Valkey (there is no Red Hat Redis operator).
- Follow-up: [WP-0003](../wp/WP-0003-infrastructure-components.md).
