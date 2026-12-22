# Architecture overview

How `lsn-operator` is structured. This page ties the decisions together; each
choice and its alternatives are in the ADRs it links to.

- Written 2026-12-07, updated 2026-12-22 for `v0.11.2`. The design below is the target;
  [what exists today](#what-exists-today) says which part is built.
- Inputs: the OpenShift readiness analysis and ADR-0009 to ADR-0014 of
  [lsn-startx-context](https://github.com/startxfr/lsn-startx-context/tree/main/docs).

## In one paragraph

A cluster-scoped **`SuitePlatform`** holds what its tenants share: the Keycloak
instance, the OpenSearch cluster, the provider defaults, the network settings and the
default node placement. A cluster can hold several platforms, for example `dev` and
`prod` on different nodes. Each tenant is one namespaced **`Suite`**. A `Suite` gets
its own PostgreSQL cluster, Valkey instances, buckets, OpenSearch index prefix and
Keycloak realm. It then creates one
child resource per enabled app (`Docs`, `Drive`, `Messages`, `FileScanner`…).
Each app controller pulls the app's upstream chart (from the `lsn-*` forks) at the
version set by the **suite release** named in `Suite.spec.version`. It renders the
chart in-process and applies the result with server-side apply.

```mermaid
flowchart TB
  subgraph cluster["Cluster scope"]
    SP["SuitePlatform 'prod'<br/>Keycloak, OpenSearch, provider defaults,<br/>network, placement, release repository"]
  end
  subgraph pns["Namespace lasuite-prod"]
    KC["Keycloak CR + its CNPG Cluster"]
    OS["OpenSearchCluster<br/>one index prefix + user per Suite"]
  end
  subgraph tns["Namespace tenant-acme"]
    S["Suite 'acme'<br/>version 2027.1.0"]
    INFRA["CNPG Cluster · Valkey ×2 · buckets"]
    SEC["Connection Secrets<br/>db, redis, s3, oidc"]
    D["Docs"] & DR["Drive"] & M["Messages"] & F["FileScanner"]
    OBJ["Rendered chart objects<br/>Deployments, Jobs, Routes…"]
  end
  SP --> KC & OS
  S -- platformRef --> SP
  S --> INFRA & SEC
  S -- realm + clients via Admin API --> KC
  S -- index prefix + user --> OS
  S --> D & DR & M & F
  D & DR & M & F -- render + SSA --> OBJ
  D & DR & M & F -. read .-> SEC
```

## What exists today

The page describes the whole design. Each release builds a part of it
([roadmap](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md),
dates and gates):

| Release | What the operator does |
|---|---|
| `v0.1` | The six `v1alpha1` kinds (`SuitePlatform`, `Suite`, `Docs`, `Drive`, `Messages`, `FileScanner`) with their validation. No reconciliation. |
| `v0.2` | `SuitePlatform` detects OpenShift or Kubernetes and creates or adopts its namespace; `Suite` follows its platform; deletion guard; the OLM bundle and the catalog. |
| `v0.3` | Chart engine: a suite release is pulled from OCI, the chart rendered and server-side applied. **`Docs` is deployed from hand-written connection Secrets.** Identity API (the controller comes in `v0.5`). |
| `v0.4` | A `Suite` provides PostgreSQL (CloudNativePG, `verify-full`), Valkey and checks the external S3, and **writes the connection Secrets**. `InfrastructureReady` gates `Available`. You still create the `Docs` resource and the OIDC Secret. |
| `v0.5` | Identity, in private mode. A `SuitePlatform` runs a **managed Keycloak** through a Keycloak operator (Red Hat build of Keycloak or the community one), on a managed CloudNativePG cluster, a database in an existing cluster (`cnpgClusterRef`) or an external PostgreSQL; or it uses an **external Keycloak**, whose realms it manages or only connects to. A `Suite` gets **its realm and one OIDC client per enabled app**, and the operator writes the `oidc` Secrets; `IdentityReady` gates `Available`. Docs rolls its pods when one of its Secrets changes. You still create the `Docs` resource. The S3 backup of the Keycloak database comes in `v0.10`. |
| `v0.6` | Single sign-on and global logout across the apps of a `Suite` (lsn-startx-context ADR-0022): realms and clients tagged with their owner, one master client per platform, back-channel logout on the clients (effective in the apps from suite release `2027.1.0-alpha.4`), `extraClients` for apps the `Suite` does not deploy, the silent login and database sessions of Docs, Keycloak trusting the router CA or `network.tls.trustedCASecretRef`. **OpenSearch for Messages**, shared per platform with a user per `Suite` limited to its index prefix (`SearchReady`). The TLS of the Keycloak Ingress from a cert-manager issuer, checked as a prerequisite. |
| `v0.7` | The `Suite` creates and owns the `Docs`, `Drive` and `Messages` resources ([ADR-0017](adr/ADR-0017-suite-composition.md): server-side apply with the field manager `suite`, a controller reference) and never adopts a resource of the same name (`AppConflict`); a disabled app loses its resource. App values go on the `Suite` (`spec.apps.<app>.values`) or on the app (`spec.values`), with a fixed precedence, and the effective values are written in the Secret `<app>-values` (event `ValuesOverridden`). `AppsReady` gates `Available` and `status.apps` lists the apps. Drive and Messages deploy on the Secrets of the `Suite`: Messages gets `DRIVE_BASE_URL` from `<suite>-messages-apps`, and the Celery broker of Drive and Messages is the durable Valkey; the inbound mail of Messages is off until `v0.9`. The settings of a managed Keycloak client are compared and set back at every recheck. Suite release `2027.1.0-alpha.5`; its `minOperatorVersion` `0.7.0` is not enforced before `v0.10`. |
| `v0.8` | **NetworkPolicies** of each `Suite` namespace, on by default ([ADR-0019](adr/ADR-0019-networkpolicies-of-a-suite.md)): a default deny of ingress, then the same namespace, the router to the ports that the Routes and Ingresses name, monitoring, the operator, the CloudNativePG and OpenSearch operators, and the Docs media proxy 8081 for `yhub` and `yProvider`; the managed Keycloak through `networkPolicy.http`, the shared OpenSearch through a policy of its own; `SuitePlatform.spec.network.policies`. The **file scanner** of each `Suite` ([ADR-0018](adr/ADR-0018-filescanner-in-a-suite.md)): the `FileScanner` resource with no hostname, its Ed25519 keys generated once, its queue on the durable Valkey, Docs and Drive switched to it once it is `Available`. Suite release `2027.1.0-alpha.8`. |
| `v0.9` (folded into `v0.10`, tagged `v0.9.0-rc.1` only) | **A scanner that survives a stopped pod** ([ADR-0020](adr/ADR-0020-scanner-availability-and-recovery.md)): two workers, budgets except on a single-node OpenShift, ClamAV that rolls, and the CronJobs `<app>-malware-rescan` that analyse again the files left without a verdict. **Mail of Messages**, opt-in: a LoadBalancer Service with the platform annotations and its address in `status.inbound.address`, the spam filter, a relay with credentials. Suite release `2027.1.0-alpha.11`. |
| `v0.10` | **Safe upgrades** ([ADR-0021](adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)): the `Suite` records the release it runs (`status.version`); a gate refuses a downgrade, a release that does not list the running one in its `upgradeFrom`, and one that needs a later operator, and holds every app where it is while it refuses; the apps move one at a time (FileScanner, Drive, Docs, Messages); the PostgreSQL of a `Suite` and the Keycloak database back up to S3 through the Barman Cloud plugin, and a backup is taken before the apps move. `v0.9` was folded into it: it ships the scanner and the Messages mail above. Suite release `2027.1.0-alpha.11`. |
| `v0.11` | **The access model and the hardening of WP-0013**: the operator writes only in the namespaces that the cluster admin enrolls ([ADR-0028](adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md)), verifies the signature of the suite releases (ADR-0026, ADR-0027), applies the values that a release lists ([ADR-0029](adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)), moves Keycloak to HTTPS inside the cluster on OpenShift ([ADR-0030](adr/ADR-0030-keycloak-over-https-inside-the-cluster-on-openshift.md)), fences itself with NetworkPolicies, checks the external data, and gives the apps of a `Suite` their inputs from the `Suite` only. ProConnect is not configured (`ProConnectNotConfigured`). |
| `v0.12` (planned, one minor every two weeks, lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)) | ProConnect ([WP-0008](wp/WP-0008-proconnect.md)); the compact cluster and OKD, the chart-engine follow-ups and the hardening before `v1.0`; managed S3 through ObjectBucketClaim moves to `v1.1`, after `v1.0.0` (user decision of 2026-12-13, no ODF on the compact cluster). Then `v1.0.0-rc.1` (2027-03-19) and `v1.0.0` (2027-03-26). |

So today a `Suite` writes the connection Secrets, the OIDC one included, and creates the
resources of its apps (Docs, Drive, Messages and the file scanner), in a namespace fenced
by NetworkPolicies. [Getting started](user-guide/getting-started.md) shows the path that
works in `v0.11`.

## Responsibilities

| Controller | Owns | Decided in |
|---|---|---|
| `SuitePlatform` | platform namespace, `Keycloak` CR and its database, the operator's Keycloak admin client, the shared OpenSearch, platform detection | [ADR-0004](adr/ADR-0004-api-platform-suite-and-app-resources.md), [ADR-0007](adr/ADR-0007-identity-keycloak-admin-api.md) |
| `Suite` | suite release resolution, infrastructure components, connection Secrets, realm and clients, app child resources, upgrade ordering, deletion policy | [ADR-0004](adr/ADR-0004-api-platform-suite-and-app-resources.md), [ADR-0005](adr/ADR-0005-infrastructure-components.md), [ADR-0006](adr/ADR-0006-charts-suite-releases-render-and-apply.md) |
| `Docs`, `Drive`, `Messages`, `FileScanner`, later others | the objects rendered from one chart, drift correction, pruning, app status | [ADR-0006](adr/ADR-0006-charts-suite-releases-render-and-apply.md), [ADR-0008](adr/ADR-0008-platforms-and-exposure.md) |

The `Suite` controller turns everything an app needs into **connection Secrets**
(database, Redis, S3, OIDC, cross-app URLs). App controllers only read those
Secrets and render their chart. So an app resource can also be created on its own,
pointing at Secrets written by hand: that is the "external" path for everything.

## Example (target shape for v1alpha1)

The names follow the rule of lsn-startx-context
[ADR-0021](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0021-dev-environment-naming.md):
an environment `<env>` is a `SuitePlatform` in the namespace `lasuite-<env>`. This one is a
`prod`; the STARTX lab runs `dev`. The fields that no controller reads yet are the ones of
the releases listed above: the `proconnect` of the `Suite`'s `identity` (every Suite runs in
private mode: `v0.11` does not configure ProConnect, and reads `mode` only to show
`ProConnectNotConfigured` on a public-sector Suite) and the database `backup` of Keycloak
(`v0.10`).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: prod
spec:
  namespace: lasuite-prod
  platform: auto                      # auto | openshift | kubernetes
  placement:                          # default for everything of this platform
    nodeSelector:
      node-role.kubernetes.io/lasuite-prod: ""
    tolerations:
      - {key: lasuite, operator: Equal, value: prod, effect: NoSchedule}
  releases:
    repository: oci://quay.io/startx_lsn/releases/suite
  identity:
    keycloak:
      managed: true                   # false + external.url/adminSecretRef
      hostname: auth.apps.example.com
      instances: 1
  components:                         # defaults for every Suite
    - kind: postgresql
      managed: true
      provider: cnpg
    - kind: valkey
      managed: true
    - kind: opensearch
      managed: true
      provider: opensearch-operator
    - kind: objectStorage
      managed: true
      provider: auto                  # obc when the API exists, else must be external (obc: after v0.4)
  network:
    tls: {}                           # router default certificate, or a cert-manager issuer
    loadBalancer:
      annotations:
        metallb.io/address-pool: public
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
  namespace: tenant-acme
spec:
  platformRef: {name: prod}           # inherits the prod placement
  version: "2027.1.0"                 # a suite release
  domain: acme.example.com            # docs.acme.example.com, drive.…, messages.…
  identity:
    mode: public-sector               # or private
    proconnect:
      environment: integration        # integration | internet | rie
      clientSecretRef: {name: proconnect-client}
  components:
    - kind: postgresql
      managed: true
      instances: 2                    # sizes win over the platform defaults
      storage: {size: 20Gi}
    - kind: objectStorage
      managed: false
      external:
        endpoint: https://s3.eu-west-3.amazonaws.com
        settings: {region: eu-west-3, bucket.docs: acme-docs, bucket.drive: acme-drive, bucket.messages: acme-messages}
        credentialsSecretRef: {name: acme-s3}
  apps:
    docs: {enabled: true}
    drive: {enabled: true}
    messages:
      enabled: true
      mailDomains: [acme.fr]
      relay: {host: smtp-relay.example.com, port: 587, secretRef: {name: relay}}
    fileScanner: {enabled: true}
  deletionPolicy: Retain              # Retain | Delete
```

## Status model

Every resource reports `observedGeneration` and the standard conditions
`Available`, `Progressing` and `Degraded`, plus specific ones:

- `ProviderAvailable=False` with reason `ProviderMissing`, naming the missing CRD
  (for example `clusters.postgresql.cnpg.io`). Nothing is installed through OLM.
- `ReleaseResolved` (the suite release exists and supports this operator version).
- `InfrastructureReady` on a `Suite` (every component is ready and the connection
  Secrets are written; `v0.4`).
- `IdentityReady` (realm and clients are reconciled).
- `Supported=False` when a chart version override or a values conflict is in place.

The reasons are part of the API. The [troubleshooting guide](user-guide/troubleshooting.md)
lists them with what to do.

`Suite.status` also lists each app with its URL, chart version and readiness.

## Decisions

| ADR | Decision |
|---|---|
| [ADR-0003](adr/ADR-0003-scaffolding-and-repository-layout.md) | Operator SDK, group `lasuite.startx.fr`, repository layout, images on `quay.io/startx_lsn` |
| [ADR-0004](adr/ADR-0004-api-platform-suite-and-app-resources.md) | `SuitePlatform` + `Suite` + one resource per app; conditions; deletion policy |
| [ADR-0005](adr/ADR-0005-infrastructure-components.md) | Managed or external components; data services per tenant; provider detection |
| [ADR-0006](adr/ADR-0006-charts-suite-releases-render-and-apply.md) | Suite releases pulled from OCI; charts rendered in-process and server-side applied; upgrades |
| [ADR-0007](adr/ADR-0007-identity-keycloak-admin-api.md) | Platform Keycloak; one realm per Suite; clients and IdP through the Admin API |
| [ADR-0008](adr/ADR-0008-platforms-and-exposure.md) | OpenShift and Kubernetes; Routes, Ingress, LoadBalancers, S3 exposure |
| [ADR-0009](adr/ADR-0009-olm-distribution-and-capability-roadmap.md) | registry+v1 bundle without OLM dependencies; catalog; capability levels per wave |
| [ADR-0010](adr/ADR-0010-environments-and-workload-placement.md) | Several environments on one cluster; node placement inherited platform → Suite → app → component |
| [ADR-0011](adr/ADR-0011-api-versioning-and-conversion.md) | `v1alpha1` to `v1beta1` with the same schema, storage migration at start-up, no conversion webhook |
| [ADR-0012](adr/ADR-0012-lighter-placement-below-suite.md) | Full placement on `SuitePlatform` and `Suite`; `nodeSelector`, `tolerations` and `priorityClassName` only on apps and components, to keep the CRDs small |
| [ADR-0013](adr/ADR-0013-chart-engine-implementation.md) | Chart engine for v0.3: Go 1.26, k8s 0.37, Helm 4 SDK; optional `spec.release` on apps; chart and test release from Quay; Role and RoleBinding applied; `status.inventory`; rc first |
| [ADR-0014](adr/ADR-0014-keycloak-database-modes-and-external-levels.md) | Keycloak database: managed CNPG, existing CNPG cluster (JSON Patch of its own role, or declared by the customer) or external PostgreSQL; external Keycloak through the Admin API or connection only; per-app client Secrets in `Suite.identity.clients` |
| [ADR-0015](adr/ADR-0015-infrastructure-implementation-v0-4.md) | Infrastructure for v0.4: CloudNativePG per `Suite` with `verify-full`, two built-in Valkey StatefulSets, external S3 checked not created, connection Secrets `<suite>-<app>-<connection>` |
