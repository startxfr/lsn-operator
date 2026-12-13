# ADR-0015: Infrastructure components implementation for v0.4

- Status: accepted, implemented in v0.4.0 (2026-12-09)
- Date: 2026-12-09
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0010](ADR-0010-environments-and-workload-placement.md),
  [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md),
  [WP-0003](../wp/WP-0003-infrastructure-components.md),
  [WP-0007](../wp/WP-0007-suite-upgrades.md),
  lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)

## Context and problem

ADR-0005 decides the model: each component is managed through a provider or given by the
customer, detected at run time, and handed to the apps as connection Secrets. In `v0.3`
those Secrets are written by hand. In `v0.4` (2026-12-30) the `Suite` writes them for
PostgreSQL, Valkey and S3; OpenSearch follows in `v0.6`. Building it raises eight choices:
- the Valkey image, topology and transport;
- the PostgreSQL version;
- backups;
- where the sizes go in the API;
- managed S3 through ObjectBucketClaim;
- who prepares external buckets and their CORS;
- where the `v0.4` gate runs on the SNO lab;
- how `v0.4` is reviewed and released.

## Considered options

1. Valkey image: (a) the official `valkey/valkey`; (b) Red Hat `rhel9/redis-7`; (c) a
   STARTX image on UBI.
2. Valkey topology: (a) one replica per instance; (b) primary, replica and Sentinel; (c)
   one instance for both uses.
3. Valkey transport: (a) no TLS, a generated password; (b) TLS through cert-manager; (c)
   service-ca on OpenShift and cert-manager elsewhere.
4. PostgreSQL: (a) 16, pinned; (b) 17, pinned; (c) the CNPG default image.
5. Backups in `v0.4`: (a) none, the Barman Cloud plugin from `v0.8`; (b) the plugin now;
   (c) the in-tree `barmanObjectStore` now.
6. Sizes: (a) typed fields on `Component`; (b) fixed defaults; (c) a free-form map.
7. Managed S3: (a) OBC implemented and tested with envtest; (b) external S3 only in
   `v0.4`; (c) OBC on kind with Rook.
8. External buckets and CORS: (a) prepared by the customer, checked by the operator; (b)
   created by the operator; (c) not checked.
9. SNO gate: (a) a namespace and AWS buckets of its own; (b) the existing lab buckets;
   (c) kind only.
10. Release: (a) as `v0.3`, per-step review and `v0.4.0-rc.1`; (b) one review at the end;
    (c) no release candidate.

## Decision

Options 1a, 2a, 3a, 4a, 5a, 6a, 7b, 8a, 9a and 10a (user decisions of 2026-12-09).

- **Valkey**: two StatefulSets per `Suite`, built by the operator (no chart), one replica
  each.
  - `<suite>-valkey-durable`: AOF, `maxmemory-policy noeviction`, a PVC; used by the Docs
    collaboration server (`durableCache`).
  - `<suite>-valkey-cache`: no persistence (`emptyDir`), `allkeys-lru`; each app gets its
    own database number in its `cache` URL. `maxmemory` is four fifths of the memory
    limit, when one is set. (It briefly used `volatile-lru` while the Celery queues were
    in it; they moved to the durable instance, see the amendment below.)
  - Image `docker.io/valkey/valkey` 8.1, pinned by digest in the operator and listed in
    the CSV `relatedImages`, so that `oc-mirror` finds it. It runs with any UID, so
    `restricted-v2` admits it on OpenShift.
  - No TLS: one generated password per instance, kept in a Secret and never rotated
    silently. The traffic stays in the `Suite` namespace; the `v0.8` NetworkPolicies
    close it to other namespaces. High availability is left to a later release.
- **PostgreSQL**: one CNPG `Cluster` per `Suite`, PostgreSQL 16 with its image pinned by
  digest in the operator and in `relatedImages`. The operator owns the cluster, so it
  declares one role per app in `spec.managed.roles`, with generated passwords labelled
  `cnpg.io/reload: "true"`, and one CNPG `Database` per app. Docs also gets its
  collaboration database, written to its own `collaborationDatabase` Secret. A major
  upgrade later goes through CNPG's offline major upgrade.
- **Backups**: none in `v0.4`. The pre-upgrade backup of `v0.10` (WP-0007; first planned for
  `v0.8`, moved by lsn-startx-context ADR-0023) uses the Barman
  Cloud plugin, which the baseline installs; a missing plugin will be reported as
  `ProviderMissing`. The in-tree `barmanObjectStore` is not used.
- **Sizes**: `Component` gets `instances` (PostgreSQL only), `storage` (the
  `DatabaseStorage` type of ADR-0014: `size`, `storageClassName`) and `resources`, all
  refused by CEL when `managed` is false. Defaults: one PostgreSQL instance and 10Gi;
  1Gi for the durable Valkey. The `Suite` value wins over the `SuitePlatform` default,
  field by field.
- **Object storage**: external S3 only in `v0.4`; the `obc` provider stays in the API but
  reports `ProviderMissing` with a message saying it is not implemented yet. OBC moves to
  a later release, tested on a cluster with ODF: `v1.1`, after `v1.0.0` (user decision of 2026-12-13, WP-0009).
  - The customer creates one bucket per app and its CORS rules. The operator checks them
    with the credentials of the `Suite` (`HeadBucket`, `GetBucketCors`), reports a missing
    bucket or missing CORS rules in the status, and shows the expected rules. It needs no
    create rights.
  - CORS check (settled on 2026-12-09 with lsn-main, from lsn-assist's reading of the
    Drive and Messages code): no app sends a cross-origin `GET`, `HEAD` or `POST`. Drive
    and Messages upload with presigned `PUT` requests; downloads go through the media
    proxies, and Messages export links are opened by navigation. The check therefore
    requires, on the Drive and Messages buckets only, a rule allowing the app origin and
    `PUT`; extra methods pass. `ExposeHeaders: ETag` is recommended (Messages reads it
    for multipart imports). The Docs bucket needs no CORS rule.
- **External components**: PostgreSQL, Valkey and S3 can all be external (ADR-0005). The
  operator checks connectivity from its own pod (PostgreSQL login, Valkey `PING`, the S3
  calls above) and writes the connection Secrets. A failed check gives `Degraded` with
  the component and the error; it never logs credentials.
- **Connection Secrets**: written in the `Suite` namespace, one per app and connection,
  named `<suite>-<app>-<connection>` (such as `acme-docs-database`), with the key layout of
  [connections](../user-guide/connections.md), and owned by the `Suite`. Only enabled apps
  get Secrets. App resources are still created by hand until `v0.7`; they name these
  Secrets in `spec.connections`.
- **Conditions**: `ProviderAvailable` on the `SuitePlatform` and the `Suite`; a new
  `InfrastructureReady` on the `Suite`.
- **Placement and deletion**: the inherited placement (ADR-0010) applies to the CNPG
  `Cluster` and the Valkey pods. `deletionPolicy: Retain` removes the owner references
  from the CNPG `Cluster`, the PVCs and the password Secrets before the `Suite` goes;
  `Delete` lets the garbage collector remove them.
- **Gate**: the kind e2e installs the CNPG operator, creates a `Suite` with managed
  PostgreSQL and Valkey and external S3 (the test S3 of `v0.3`), then a `Docs` that names
  the written Secrets, and runs the `v0.3` checks. On the SNO lab: a test namespace of its
  own under `SuitePlatform` `prod`, with AWS buckets and an IAM user of their own,
  requested from lsn-assist through lsn-main; the `Suite` is deleted after the test.
  Replaced on 2026-12-09 (user decision): the SNO runs a lasting dev environment instead,
  `SuitePlatform` `dev` (namespace `lasuite-dev`, external Keycloak with
  `realmManagement: None`) and one `Suite` per app namespace (`lasuite-dev-docs`,
  `lasuite-dev-drive`, `lasuite-dev-messages`, `deletionPolicy: Retain`) on the existing
  lab buckets; `SuitePlatform` `prod` is deleted. Docs runs there on its `Suite`; Drive
  and Messages are installed by hand on the Secrets of theirs until `v0.7`.
- **Release**: per-step local commits, pushed after review; `v0.4.0-rc.1` with the SNO
  gate (OLM upgrade from `v0.3.0` included), then `v0.4.0`.

### Amendment of 2026-12-09: TLS to PostgreSQL

Proposed by lsn-main for consistency with ADR-0014, where the external Keycloak database
defaults to `verify-full`. Checked in the app forks on 2026-12-09.

- **External PostgreSQL**: `external.sslMode` (`disable`, `require`, `verify-ca`,
  `verify-full`; default `verify-full`) and `external.caSecretRef` (a Secret with the key
  `ca.crt`, next to the credentials Secret). CEL requires `caSecretRef` unless `sslMode`
  is `require` or `disable`, as in ADR-0014, and refuses `sslMode` on other kinds. The
  login check uses the same mode and CA.
- **Managed PostgreSQL**: `verify-full` too, with the CA that CloudNativePG creates for
  the cluster (`ca.crt` of the Secret `<cluster>-ca`; the key `ca.key` is never copied).
  The server certificate of CloudNativePG names the `-rw` Service.
- **Connection Secrets**: the database connections get two optional keys, `sslmode` and
  `ca.crt`. An app resource without them connects as before.
- **Apps**: the Django backends use psycopg, that is libpq, which reads `PGSSLMODE` and
  `PGSSLROOTCERT` from the environment; the operator sets them and mounts `ca.crt` with
  the chart's `backend.extraVolumes`, which the Docs chart applies to the backend, the
  Celery workers and the Jobs (Drive and Messages have the same values, used from
  `v0.7`). The Docs collaboration server (yhub) uses the Node `postgres` library: the
  operator appends `?sslmode=<mode>` to its URL and mounts the CA for
  `NODE_EXTRA_CA_CERTS`, with `yhub.extraVolumes` (yhub, its worker and its init-db Job).
- **CA mount**: the Docs chart (`6.1.1-startx.5`) accepts a `secret` extra volume in its
  Deployments but not in its Jobs (migrate, createsuperuser, the generic Job and the
  CronJobs), which silently turn it into an `emptyDir`. All of them accept a
  `configMap`, so the Docs controller copies the CAs of the database Secrets into the
  ConfigMap `<docs>-database-ca` (keys `database.crt` and `collaboration.crt`), owned by
  the `Docs` resource, and mounts it. A CA certificate is public. The chart gap is
  reported to lsn-main for the `lsn-docs` fork.
- **Limit**: the Node `postgres` library has no `verify-ca`; with `verify-ca`, yhub also
  checks the host name. Use `verify-full`, or a certificate that names the endpoint.
- **Limit**: when a database has a CA, the operator owns `backend.extraVolumes` and
  `yhub.extraVolumes` of the Docs chart; extra volumes set in `spec.values` are then
  dropped and reported as `ValuesConflict`.
- **Plan**: a new step 4b in WP-0003, before Valkey.

### Amendment of 2026-12-09: the Celery queues in the durable Valkey

Raised by lsn-main after the `volatile-lru` change; user decision of 2026-12-09.

- The Celery queues of the apps lived in the Valkey cache, which keeps no data: a restart,
  an eviction or a node drain of its pod lost every queued task, and for Messages
  outbound and inbound mail. They move to the durable instance (append-only file on a
  volume, no eviction), through the `durableCache` connection of each app.
- The durable instance is therefore created in every `Suite` with Docs, Drive or
  Messages, with its volume (default 1Gi), not only with Docs. Databases: Docs 0 (also
  its collaboration server), Drive 2, Messages 3.
- The cache holds only caches and sessions again, and goes back to `allkeys-lru`.
- Apps: Docs and Drive read the broker from `DJANGO_CELERY_BROKER_URL`, set by the
  operator from `durableCache` (Docs from this step; Drive in `v0.7`). The Messages chart
  derives `CELERY_BROKER_URL` from its `redis` URL, the same as `REDIS_URL`: separating
  them needs a chart option in the `lsn-messages` fork before `v0.7` (WP-0005).
- Considered: an append-only file on the cache itself (two volumes, and the cache must
  keep `volatile-lru`); keeping the queues on the cache with a documented risk.

## Consequences

- Good: no new cluster prerequisite for `v0.4` beyond CNPG; Valkey and S3 work on any
  cluster.
- Good: the images the operator runs itself are pinned and mirrored like the app images.
- Good: the operator needs no S3 create rights.
- Bad: no backup before `v0.10` (lsn-startx-context ADR-0023); a `Suite` of `v0.4` must not hold data that matters.
- Bad: single-replica Valkey: a restart of the durable one interrupts collaboration for a
  few seconds.
- Bad: no TLS to Valkey until a later decision; isolation relies on namespaces and, from
  `v0.8`, NetworkPolicies.
- Bad: no managed object storage before the compact cluster; the SNO and kind use external
  S3.
- Follow-up: [WP-0003](../wp/WP-0003-infrastructure-components.md) `v0.4` plan.
