# WP-0003: Infrastructure components

- Status: in progress
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-10
- Target: `v0.4` (2026-12-30): CNPG, Valkey, external S3 ([ADR-0015](../adr/ADR-0015-infrastructure-implementation-v0-4.md)), delivered on 2026-12-09 in [`v0.4.0`](https://github.com/startxfr/lsn-operator/releases/tag/v0.4.0); `v0.6`: shared OpenSearch and the TLS prerequisite check, delivered on 2026-12-10 in `v0.6.0`; `v0.9` (2027-01-22): the LoadBalancer check, with the inbound mail of Messages; `v0.12` (2027-03-05): managed S3 through ObjectBucketClaim (ODF) and the rotation of the CloudNativePG CA, WP done (lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md), [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0005](../adr/ADR-0005-infrastructure-components.md),
  [ADR-0010](../adr/ADR-0010-environments-and-workload-placement.md),
  lsn-startx-context [ADR-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0010-infrastructure-providers.md)
  and [WP-0003](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0003-openshift-platform-baseline.md)

## Objective

A `Suite` gets its PostgreSQL, Valkey, buckets and OpenSearch access, managed or
external, as connection Secrets. Missing providers are reported in the status.

## Scope

- In:
  - provider CRD detection and the `ProviderAvailable` condition;
  - CNPG `Cluster` and `Database` per tenant, with optional `ScheduledBackup`;
  - built-in Valkey (durable and cache);
  - OBC buckets and the S3 Route/Ingress;
  - bucket CORS;
  - external S3;
  - shared OpenSearch per platform with per-`Suite` prefix, user and role, and a
    dedicated fallback;
  - connection Secret layout;
  - placement;
  - `Retain`/`Delete` handling.
- Out: Keycloak (WP-0004), apps (WP-0005).

## Tasks

`v0.4` plan (decided 2026-12-09, [ADR-0015](../adr/ADR-0015-infrastructure-implementation-v0-4.md)):

- [x] `v0.4`, step 1: record the decisions (ADR-0015, ADR-0005 amended with the OpenSearch
      index prefix agreed for lsn-startx-context WP-0009).
- [x] `v0.4`, step 2: API: `instances`, `storage` and `resources` on `Component`, refused
      by CEL when not managed; `Suite` names limited to 63 characters; condition
      `InfrastructureReady`; samples and user guide. Done on 2026-12-09: reasons
      `ProviderMissing`, `ComponentNotReady` and `ComponentCheckFailed`; four invalid cases;
      [infrastructure guide](../user-guide/infrastructure.md).
- [x] `v0.4`, step 3: `internal/platform`: provider CRD discovery (CNPG), cached and
      refreshed on CRD events; `ProviderAvailable` on the `SuitePlatform` and the `Suite`;
      `obc` reported as not implemented. Done on 2026-12-09: `internal/infra` computes the
      effective components (platform defaults overridden field by field by the `Suite`)
      and the kinds the enabled apps need; the provider check uses the cached discovery,
      invalidated by a metadata-only watch on the provider CRDs (read-only RBAC on
      CustomResourceDefinitions, in the CSV text). `ProviderAvailable=False` does not change
      `Available`: missing components are reported by `InfrastructureReady` (step 7).
      `test/integration` runs the controllers in a manager and installs the CNPG CRDs
      after the fact; it found that the memory-cached discovery answers its own
      `ErrCacheNotFound` for an absent API, which the unit tests with the fake client
      could not show.
- [x] `v0.4`, step 4: PostgreSQL: CNPG `Cluster` per `Suite` (PostgreSQL 16 pinned), a
      role and a `Database` per enabled app, the Docs collaboration database; external
      mode with a login check. Done on 2026-12-09:
  - image `ghcr.io/cloudnative-pg/postgresql:16.16-standard-trixie`, pinned by index
    digest, set as `RELATED_IMAGE_POSTGRESQL` on the manager; `make bundle` now keeps the
    `RELATED_IMAGE_*` images in `relatedImages` (it used to overwrite them);
  - the database connection Secret of an app (`kubernetes.io/basic-auth`, label
    `cnpg.io/reload`) is also the `passwordSecret` of its role, so the password has one
    copy; the collaboration Secret repeats it;
  - CNPG objects are unstructured (no CNPG Go module) and polled every 15 s until ready,
    since watching them would fail where CNPG is absent;
  - external mode: `database.<app>` settings, a login per database with pgx
    (`sslmode=prefer`, 5 s), credentials copied into the connection Secrets;
  - `InfrastructureReady` already reflects PostgreSQL; the connection Secrets of the
    databases are written here rather than in step 7;
  - `deletionPolicy: Retain` removes the Suite's owner references from its Secrets and
    CNPG objects before the finalizer goes.
  - Not yet: placement on the cluster (step 7); a real external login in the e2e (step 8).
- [x] `v0.4`, step 4b (added 2026-12-09, ADR-0015 amendment): TLS to PostgreSQL:
      `sslMode` (default `verify-full`) and `caSecretRef` on the external component, with
      CEL; managed `verify-full` with the CloudNativePG CA; `sslmode` and `ca.crt` in the
      database connection Secrets; the login check with the same TLS; Docs gets
      `PGSSLMODE`, `PGSSLROOTCERT` and the CA mount on its backend pods, and the sslmode
      and `NODE_EXTRA_CA_CERTS` on yhub. Done on 2026-12-09: the CA goes through the
      ConfigMap `<docs>-database-ca`, because the Jobs of the Docs chart turn a `secret`
      extra volume into an `emptyDir` (found by a render test of every database
      container, reported to lsn-main); TLS modes checked by a real TLS handshake test.
- [x] `v0.4`, step 5: Valkey: durable and cache StatefulSets (`valkey/valkey` 8.1
      pinned), generated passwords; external mode with a `PING` check. Done on
      2026-12-09:
  - `valkey/valkey:8.1.12-alpine` pinned by index digest (`RELATED_IMAGE_VALKEY`), run
    as `valkey-server /etc/valkey/valkey.conf` with a read-only root file system; the
    configuration and the password are in the Secret `<suite>-valkey-<instance>`, and a
    hash of the configuration restarts the pod when it changes; user 999 on Kubernetes,
    the SCC's on OpenShift;
  - the cache uses `volatile-lru` instead of `allkeys-lru` (ADR-0015 note): the Celery
    queues are in it;
  - the durable volume claim template is kept once created (a StatefulSet cannot change
    it); its claim is deleted with the StatefulSet only with `deletionPolicy: Delete`;
  - external: one endpoint, or `settings.durableEndpoint` for a second server; AUTH and
    PING in the Redis protocol, without a client library; no TLS yet;
  - connection Secrets `<suite>-<app>-cache` (database 1, 2, 3) and
    `<suite>-docs-durable-cache` (database 0).
  - Amended the same day (user decision, ADR-0015 amendment): the Celery queues of every
    app go to the durable instance, now created whenever Docs, Drive or Messages is
    enabled; `<suite>-<app>-durable-cache` for each app (Docs 0, Drive 2, Messages 3);
    Docs reads its broker from `durableCache`; the cache is back to `allkeys-lru`.
- [x] `v0.4`, step 6: external S3: `HeadBucket` on each enabled app's bucket;
      `GetBucketCors` on the Drive and Messages buckets, requiring the app origin and
      `PUT` only (no app sends a cross-origin `GET`; `ExposeHeaders: ETag` recommended for
      Messages multipart imports; settled on 2026-12-09, ADR-0015); expected rule in the
      status. Done on 2026-12-09: minio-go v7.4.1 (path-style, SigV4 or V2 by
      `signatureVersion`), the origin from the app hostname, connection Secrets
      `<suite>-<app>-object-storage` for the buckets that exist; `caSecretRef` refused by
      CEL for every kind but postgresql (no private CA for S3 yet).
- [x] `v0.4`, step 7: connection Secrets `<suite>-<app>-<connection>` for the enabled apps;
      placement on the CNPG `Cluster` and the Valkey pods; `deletionPolicy`;
      `InfrastructureReady`; RBAC and CSV text; pinned images in `relatedImages`. Done on
      2026-12-09: the Secrets, `deletionPolicy`, `InfrastructureReady`, RBAC, CSV and
      `relatedImages` came with steps 4 to 6; this step adds the placement (platform, then
      `Suite`, field by field; the CNPG `affinity` section) and makes `Available` follow
      `InfrastructureReady` (`Progressing` while a component is created, `Degraded` on a
      missing provider or a failed check). The e2e `Suite` of the reconcile tests has no
      app any more; the infrastructure is tested end to end in step 8.
- [x] `v0.4`, step 8: kind e2e: CNPG operator, a `Suite` with managed PostgreSQL and
      Valkey and the test S3, a `Docs` on the written Secrets, the `v0.3` checks. Written
      on 2026-12-09 (`test/e2e/docs_test.go`): CloudNativePG 1.30.2 (the SNO version, its
      manifest checked by SHA-256 and its image pinned by digest, uninstalled at the end
      so that the sample Suites of the other e2e tests create no cluster), a
      `SuitePlatform` and a `Suite` with `deletionPolicy: Delete`, Docs on the Secrets of
      the Suite (OIDC by hand until `v0.5`), the `v0.3` checks, `PGSSLMODE=verify-full` on
      the backend and no connection of the `docs` role without TLS in `pg_stat_ssl`.
      Checked by hand the same day on a throwaway `lsn-operator-e2e` cluster with the
      operator outside it (the S3 check needs cluster DNS, so S3 and Docs wait for the
      CI run): cluster healthy and `docs` role and both databases applied in about 1.5
      minutes; from a pod, `verify-full` login over TLS 1.3 to `docs` and `docs_yhub`, and
      refused with a host name the certificate does not name; Valkey `PONG` with the URLs
      of the Secrets, `noeviction` and append-only on the durable instance, `allkeys-lru`
      on the cache, a wrong password refused; deleting the `Suite` removed the cluster, the
      StatefulSets, the Secrets and both volumes. Two fixes came out of it: the URLs of the
      built-in Valkey name the `default` user (`valkey-cli` reads `redis://:pw@` as a user
      called ""), and generated passwords are read through the API reader, never the
      cache. Green in CI on `1d5916a` (E2E run 48214142361), after a first run on
      `6faedef` (48211270794) that found a test bug (`-n` after `--`) and an operator bug:
      adding the finalizer by a full update wrote `apps: {}` into a Suite without apps and
      bumped its generation; finalizers now go through a metadata patch (`e595d47`).
- [x] `v0.4`, step 9: `v0.4.0-rc.1`; SNO gate in a namespace of its own with AWS buckets
      and an IAM user of their own (through lsn-main), OLM upgrade from `v0.3.0`; then
      `v0.4.0`. The gate namespace was replaced by the `lasuite-dev` environment (user
      decision, 2026-12-09, ADR-0015). Done so far, on 2026-12-09:
  - `v0.4.0-rc.1` (tag on `1d5916a`, Release run 48215712553); the SNO CatalogSource
    pinned to the rc.1 catalog by digest; OLM upgraded `v0.3.0` to `v0.4.0-rc.1`
    (InstallPlan `install-fcnpk`) in about 80 s, operator without restart or error;
  - `SuitePlatform` `dev` Available; `Suite` `docs` Available in about 2.5 min (CNPG,
    Valkey, the Docs bucket); Docs Available on `docs-dev.apps.lsnsno.startx.fr`;
    `verify-full` proven from a pod in each of the three namespaces (TLS 1.3, refused
    by IP); `SuitePlatform` `prod` deleted, `lasuite-prod` kept;
  - `drive` and `messages`: CNPG, Valkey and Secrets ready, `Degraded` only because the
    IAM user of the lab buckets lacked `s3:GetBucketCORS`. Once the user added it, both
    went `InfrastructureReady` and `Available` (07:44 UTC), the CORS check passing on the
    Drive and Messages buckets;
  - Drive and Messages installed by lsn-assist on the Secrets of their `Suite`s
    (`verify-full`, both Valkey, the lab buckets); media with and without a session
    (200, 403) and the collaboration WebSocket (101) checked on `docs-dev` by
    lsn-assist; a real sign-in on Docs, Drive and Messages reported by the user.
  - `v0.4.0` (tag on `266e3ad`, Release run 48259570129, second attempt after a GitHub
    API 502 at the Release creation; the first attempt's images are orphans). Images,
    signed with cosign keyless (identity `release.yml` at `refs/tags/v0.4.0`):
    `lsn-operator@sha256:525c33afd9bd449bb92eed31c200c7044eab7ef2f83417469b7a7eb64677bda1`,
    `lsn-operator-bundle@sha256:236adbd2b22b57263e61524eb5491703b9d3e656cb9ebd0eec6db2cd48282c4c`,
    `lsn-operator-catalog@sha256:dd8d43d7dff809fe19353077e223082ea95471e2825c17f0741280d7453b55de`.
    The SNO CatalogSource pinned to that catalog digest; OLM upgraded `v0.4.0-rc.1` to
    `v0.4.0` (InstallPlan `install-fhvr2`) in about 3 min, the rc.1 CSV removed, the new
    operator without restart or error. `SuitePlatform` `dev`, the `Suite`s `docs`,
    `drive` and `messages` and Docs stayed `Available`; `docs-dev` answers 200.
  - `v0.4.1`, a patch (2026-12-09): the provider detection fix, Go 1.26.12 and
    OpenTelemetry v1.47.0 for the reachable vulnerabilities, and the govulncheck CI check
    (tag on `78cdafc`, Release run 48303422584). Images, signed as `v0.4.0`:
    `lsn-operator@sha256:fb8348057982a8d305996c3ee8760c35011cd81e2e007713cc5270176b2b66a2`,
    `lsn-operator-bundle@sha256:3caf0cb0c29caf8975b5104b59d5099e7de297d43c8deca4b3e4e1ca48c7851e`,
    `lsn-operator-catalog@sha256:e98d3d4399f2ffbaca02200a5d57aa962013f1c0c0c7dd0e7c3d6e8a40190159`.
    OLM upgraded `v0.4.0` to `v0.4.1` on the SNO (InstallPlan `install-gbkjd`) in about
    80 s, the operator without restart or error; `SuitePlatform` `dev`, the three `Suite`s
    and Docs stayed `Available`; `docs-dev` answers 200.

Tasks of the WP:

- [x] Define the connection Secret key layout for each component: generic keys, the CNPG
      application Secret and OBC layouts (user decision of 2026-12-08,
      [connections](../user-guide/connections.md)).
- [x] `internal/platform`: provider CRD discovery, cached, refreshed on CRD events (`v0.4`,
      step 3).
- [x] PostgreSQL: CNPG cluster per `Suite`, one `Database` and role per app, external mode
      (`v0.4`, steps 4 and 4b).
- [x] Valkey: StatefulSet, Service, password Secret, AOF and `noeviction` for the durable one
      (`v0.4`, step 5).
- [x] S3, external mode: the bucket of each enabled app checked, and its CORS rule for the
      app origin (checked, not set) on the browser-upload buckets (`v0.4`, step 6).
- [ ] S3, managed mode: OBC per app, tested on the compact cluster with ODF; S3 exposure
      for browsers. Target: `v0.12` (2027-03-05), with the compact cluster with ODF and OKD
      (lsn-startx-context WP-0012 and ADR-0023), before `v1.0.0-rc.1` (2027-03-19).
  - External credentials Secret (decided 2026-12-08, asked by lsn-assist for the SNO
    baseline): it holds only `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, the keys of
    an ObjectBucketClaim Secret, so that managed and external S3 share one layout. It is
    named by `external.credentialsSecretRef`, in the platform namespace for a
    `SuitePlatform` default and in the `Suite` namespace for a `Suite` override.
  - `external.endpoint` is the S3 URL. `external.settings` holds `region`, `bucket.docs`,
    `bucket.drive`, `bucket.messages`, and optionally `signatureVersion` (default
    `s3v4`). No addressing style: Docs and Drive address their bucket path-style on the
    endpoint, the regional one on AWS (checked on the real bucket on 2026-12-09), and have
    no setting for it.
  - One bucket per app, as in ADR-0005, possibly under a single IAM user and a single
    credentials Secret. On the SNO: three AWS buckets in `eu-north-1`.
  - The operator writes the per-app connection Secrets with the app setting names; the
    credentials Secret is never mounted in an app.
- [x] `v0.6`, OpenSearch: platform cluster; per-`Suite` `OpensearchUser`, `OpensearchRole`,
      `OpensearchUserRoleBinding` limited to the prefix `<namespace>_<name>_` (pattern
      `<namespace>_<name>_*`, ADR-0005 amended 2026-12-09), and
      `OPENSEARCH_INDEX_PREFIX` set for Messages; `dedicated: true` fallback.
  - Done in `v0.6.0` (2026-12-10), the e2e below included:
    - the shared `OpenSearchCluster` `<platform>-opensearch` of the platform, created when a
      first `Suite` with Messages needs it, kept until the platform goes;
    - the user `<namespace>.<name>`, role and binding of each `Suite` next to the cluster,
      with the role proven on the SNO (no cluster permission), deleted with the `Suite`;
      the indices stay;
    - the `search` Secret (`url` with the credentials, `indexPrefix`, `ca.crt`) and the CA
      ConfigMap;
    - `dedicated: true` in the `Suite` namespace, only on request: the suite release
      capability `opensearch-index-prefix` gates the shared cluster (ADR-0005 amendment);
    - the condition `SearchReady` of a `Suite` with Messages, which does not gate
      `Available` (lsn-main, 2026-12-09: Messages runs without search);
    - an external OpenSearch;
    - `instances` for the nodes;
    - on OpenShift, the ServiceAccount `opensearch` and its use of the SCC checked with a
      SubjectAccessReview, `ProviderMissing` until the baseline creates them.
    An external OpenSearch is checked by reading its root as the user, over HTTPS.
  - SNO facts from lsn-assist (2026-12-08): opensearch-k8s-operator from its Helm chart
    3.0.14 (app 3.0.0) in `opensearch-operator`, outside OLM. Detect the CRD
    `opensearchclusters.opensearch.org`, version `v1`; the legacy `opensearch.opster.io`
    API is disabled. On OpenShift the baseline runs the operator with
    `SKIP_INIT_CONTAINER=true`; the platform and this operator do not set it.
  - Decided in lsn-startx-context ADR-0020 (2026-12-08): the OpenSearch image needs UID
    1000, so on OpenShift OpenSearch runs with the dedicated SCC `lsn-opensearch`, pinned
    to UID 1000, created by the baseline. The SCC is bound, through a Role and RoleBinding,
    only to the ServiceAccount of each OpenSearch cluster, and the pods set
    `podSecurityContext` runAsUser, runAsGroup and fsGroup to 1000. This operator never
    creates the SCC: when it is missing, the `SuitePlatform` reports it (`ProviderMissing`,
    naming `lsn-opensearch`).
  - lsn-startx-context [ADR-0020](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0020-opensearch-dedicated-scc.md) amended
    (2026-12-08), as for RHBK per namespace: in each platform namespace
    the baseline pre-creates the ServiceAccount `opensearch`, a Role with `use` on
    `securitycontextconstraints/lsn-opensearch`, and a RoleBinding of that Role to that
    ServiceAccount only. The `OpenSearchCluster` created by this operator sets
    `general.serviceAccount: opensearch`. The operator creates no SCC, Role or RoleBinding
    for it, and its CSV declares no `use` on SCCs. A missing SCC or ServiceAccount binding
    gives `ProviderMissing`, and the `OpenSearchCluster` is not created until they exist.
  - Final shape tested by lsn-assist on the SNO (2026-12-08). SCC `lsn-opensearch`: UID and
    fsGroup `MustRunAs` 1000, no privilege or host access, all capabilities dropped,
    seccomp `RuntimeDefault`, volumes configMap, secret, emptyDir, projected,
    persistentVolumeClaim, downwardAPI.
  - The `OpenSearchCluster` spec sets `general.serviceAccount: opensearch`;
    `general.podSecurityContext` runAsUser, runAsGroup and fsGroup 1000, `runAsNonRoot`,
    seccomp `RuntimeDefault`; `general.setVMMaxMapCount: false` (the node gets the Tuned
    profile through the baseline label `lsn.startx.fr/opensearch`); `security.tls`
    transport and http with `generate: true`; `security.config.adminCredentialsSecret`
    (a Secret with `username` and `password`). With the default ServiceAccount the pods
    are refused: `restricted-v2` cannot run the image (`/usr/share/opensearch` is
    `drwx------`, owned by 1000).
  - Clients: the Secret `<cluster>-ca` holds the CA private key `ca.key` next to `ca.crt`.
    The cluster is in the platform namespace and Messages runs in the `Suite` namespace, so
    the operator copies only `ca.crt` into a ConfigMap of the `Suite` namespace, mounted
    for `OPENSEARCH_CA_CERTS`. It never mounts or copies the whole Secret into an app
    namespace. Service `<name>.<ns>.svc:9200`, HTTPS with basic auth.
  - On the SNO since 2026-12-08: `lasuite-prod` has the ServiceAccount `opensearch` with
    `use` on `lsn-opensearch` (Role and RoleBinding `use-scc-lsn-opensearch`, from the
    baseline); a smoke cluster ran under that SCC with TLS and authentication.
  - Operational notes: in lsn-assist's tests the OpenSearch operator did not update an
    existing StatefulSet after a spec change (a stuck first apply needed the CR deleted and
    created again), so a spec change must be checked, not assumed. A NetworkPolicy that
    limits ingress to the cluster namespace and the operator namespace worked.
- [x] Apply the inherited placement to PostgreSQL and Valkey (`v0.4`, step 7).
- [x] Apply the inherited placement to OpenSearch (`v0.6`): the platform placement for the
      shared cluster, the merged placement of the `Suite` for a dedicated one.
- [x] Report a removed provider at once: after the CloudNativePG CRDs were deleted, the
      `Suite` kept `True` conditions for about 60 s while its reconciles failed (Done
      criteria below): the CRD watch invalidated the discovery cache while the CRD was
      terminating and still listed. Fixed for `v0.5`: the provider CRDs are read first, from
      the cache of the CRD watch, and one that is absent or has a `deletionTimestamp` makes
      the provider missing. The kind e2e that covers it showed the reverse case: after a
      reinstall, discovery listed the API after the last CRD event, and the `Suite` stayed
      `ProviderMissing`. A provider whose CRDs exist but whose API is not served yet is now
      pending: the cache is cleared and the check runs again after 5 s, or after 1 min with
      a message once the CRDs are more than 2 minutes old. The e2e
      `A Suite when CloudNativePG is removed and installed again` asserts `ProviderMissing`
      within 15 s of the uninstall (1.4 s on kind) and the recovery.
- [ ] `v0.12` (the hardening before `v1.0`, ADR-0023): follow a rotation of the CloudNativePG CA. The operator copies the
      `ca.crt` of `<suite>-postgresql-ca` into the database connection Secrets and the
      Docs ConfigMap `<docs>-database-ca`, but only on a later reconcile. Since the Docs
      pods roll on a change of their connection Secrets (connections hash), what remains
      is to refresh the copies when the CA Secret changes. Re-read the CA Secret on its changes,
      update the copies, and roll the app when `ca.crt` changes (a hash in a pod-template
      annotation). Same gap for the Keycloak truststore (WP-0004 T7; review of df81157,
      lsn-main 2026-12-09).
- [x] `v0.6`: platform prerequisite checks as `SuitePlatform` conditions: a LoadBalancer
      implementation is available, and cert-manager or the router certificate provides TLS.
      The operator does not install MetalLB or monitoring (cluster prerequisites). With
      them, the TLS of the Kubernetes Ingress of a managed Keycloak from
      `network.tls.issuerRef` ([WP-0004](WP-0004-identity.md) T6).
  - Done for TLS (`v0.6`): with `network.tls.issuerRef`, the platform checks that
    cert-manager serves its API and that the issuer exists and is `Ready`, and reports it in
    `ProviderAvailable` (`tls: …`), looked at again every 30 s while it is not; the
    Keycloak Ingress gets its certificate from that issuer. Without `issuerRef`, the router
    or the ingress controller provides TLS and there is nothing to check.
  - The LoadBalancer check moves to `v0.9` (ADR-0023), the line below.
- [ ] `v0.9` (2027-01-22): the LoadBalancer check, with the LoadBalancer Service of Messages
      (WP-0005), the only one that needs it, by the address that the Service gets, which is
      the only reliable signal (no API tells that a cluster has a LoadBalancer
      implementation).
- [x] `v0.6`: suite release `2027.1.0-alpha.3`, pinning the latest Docs chart by digest
      (`startx.8`, the content of `startx.7`; `alpha.2` pins `6.1.1-startx.5`). It brings
      the media security headers sent once (4b25a8a2) and the secret extra volumes
      rendered in the Jobs and CronJobs (f5980b67). Drive `1.2.0-startx.3` and Messages
      `0.1.0-startx.7` are already current. Check whether f5980b67 lets the operator drop
      the Docs ConfigMap `<docs>-database-ca` workaround, or keep it, and say why
      (lsn-assist, relayed by lsn-main 2026-12-09).
      Done: `2027.1.0-alpha.3` (2026-12-09) pins Docs `6.1.1-startx.10`, and `alpha.4`
      (2026-12-10) `6.1.1-startx.11`. The ConfigMap `<docs>-database-ca` stays for Docs (a
      CA is public, and the Docs Jobs read it); Drive and Messages mount the CA from the
      database Secret (`v0.7`).
- [x] Deletion policy: remove owner references on `Retain`; delete on `Delete` (`v0.4`,
      step 4; the durable Valkey volume follows it in step 5).
- [x] e2e on kind with CNPG, Valkey and external S3, and the run on the SNO lab (`v0.4`,
      steps 8 and 9).
- [x] e2e on kind with the OpenSearch operator, and on the SNO lab (`v0.6`). Done in
      `v0.6.0`: the kind e2e below is green, and on the SNO the shared `dev-opensearch`
      serves the `Suite`s `messages` and `allinone` (`SearchReady=True`, the v0.6 gate of
      2026-12-10, WP-0004).
  - The kind e2e "OpenSearch shared by two Suites on kind": opensearch-k8s-operator chart
    3.0.14 (checked by digest, operator image by digest, webhook off); a suite release with
    the capability served by a registry in the cluster; two Suites with Messages on one
    platform; `SearchReady` on both; then, as each Suite's user, its index created with a
    join field, bulk index and delete through `/_bulk`, a search, and 403 on the index of
    the other Suite and on `_cat/indices`; the user deleted with its Suite. It logs the JVM
    options and the resources of the OpenSearch pods, for the sizing of the SNO.

## Done criteria

- On kind and on the SNO lab, a `Suite` reaches `InfrastructureReady` with managed
  components. Removing the CNPG operator sets `ProviderAvailable=False`.

Met for `v0.4`. The first criterion by steps 8 and 9. The second on 2026-12-09, on a kind
cluster of its own (Kubernetes 1.33, operator `v0.4.0`, CloudNativePG 1.30.2): a `Suite`
with a managed PostgreSQL and the test S3 was ready in 1 min 51 s; CloudNativePG was then
uninstalled with its CRDs (`kubectl delete -f` of its manifest, 10:53:37 UTC).
- The CRD deletion removed the `Cluster`, its pod, its volume claim and its volume
  (reclaim policy `Delete`) by 10:53:46: a row written before was lost. Warning added to
  the [infrastructure guide](../user-guide/infrastructure.md#deletion).
- The `Suite` went `ProviderAvailable=False`, `InfrastructureReady=False`,
  `Available=False` and `Degraded=True`, reason `ProviderMissing` ("CloudNativePG is not
  installed"), at 10:54:39, about 60 s after the API stopped being served. In between,
  its conditions stayed `True` and 14 reconciles failed on the `Cluster` apply (the cached
  discovery still listed the API); no operator restart. The `SuitePlatform`, already
  `ProviderAvailable=False` for its OBC and OpenSearch defaults, added PostgreSQL to the
  message and stayed `Available`.
- CloudNativePG installed again at 10:55:28: `ProviderAvailable=True` at once, a new empty
  `Cluster` created once the CloudNativePG webhook answered, the app role logging in with
  its kept password, `InfrastructureReady=True` and `Available` at 10:56:37.

## Upstream contribution

Shared OpenSearch needs Messages to read its index name from a setting (today it is
hard-coded to `messages` in `core/services/search/mapping.py`). That change is tracked by
lsn-startx-context [WP-0009](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0009-messages-configurable-search-index.md) (fork `lsn-messages`), before any upstream PR.
