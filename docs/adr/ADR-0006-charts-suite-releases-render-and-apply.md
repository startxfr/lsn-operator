# ADR-0006: Charts: suite releases from OCI, rendered and server-side applied

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  lsn-startx-context [ADR-0012](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0012-openshift-support-in-upstream-charts.md),
  [WP-0002](../wp/WP-0002-chart-engine-and-suite-releases.md)

## Context and problem

The operator consumes the upstream charts, patched in the `lsn-*` forks with a common
values contract (lsn-startx-context ADR-0012). We must decide:

- where the charts come from and who chooses their versions;
- how they are turned into cluster objects;
- how upgrades happen.

The upstream charts use plain Jobs annotated for Argo CD, not Helm hooks.

## Considered options

Chart source and version:

1. Charts embedded in the operator image; the operator version decides.
2. Charts pulled from OCI at run time; the version is in the `Suite`.

Consumption:

1. Render in-process and server-side apply.
2. Helm SDK install/upgrade (real Helm releases).
3. Own reconcilers, no charts.

## Decision

Chart source option 2 and consumption option 1.

**Suite releases.**

- A suite release is a small manifest published as an OCI artifact
  (default `oci://quay.io/startx-lsn/releases/suite:<version>`, calendar versioning such
  as `2027.1.0`).
- It lists, for each app:
  - chart repository (OCI or HTTP), version and digest;
  - images (for mirroring);
  - default values;
  - the value paths of the chart's components, used to apply placement
    ([ADR-0010](ADR-0010-environments-and-workload-placement.md)).
- It also states the minimum operator version and the releases it upgrades from.
- `Suite.spec.version` names a release. The customer decides when to upgrade.
- An app's `spec.chart.version` can override the release. The app then reports
  `Supported=False`, reason `ChartOverride`.
- `SuitePlatform.spec.releases` can point to a mirror. On OpenShift, images are mirrored
  with IDMS/ITMS as usual.

**Render.**

- Pulled charts are cached by digest, and the digest is checked.
- The Helm template engine renders them in-process, with `.Capabilities` taken from
  discovery.
- Values are merged in this order, highest priority last:
  1. chart defaults;
  2. release defaults;
  3. user values (`spec.values`);
  4. operator-owned values: connection Secrets, hostnames, `openshift: true|false`
     (always explicit), `oidc.preset: keycloak`, `mediaProxy`.

  A user value that collides with an operator-owned key is ignored and reported as
  `Supported=False`, reason `ValuesConflict`.

**Apply.**

- Server-side apply with field manager `lsn-operator`, an owner reference to the app
  resource, and `app.kubernetes.io/managed-by: lsn-operator` labels.
- The app status keeps an inventory of applied objects. Objects that a new render drops
  are pruned.
- Owned kinds are watched, and drift is corrected.
- Ordering follows the Argo CD annotations the charts already carry: hooks (`PreSync`,
  `Sync`, `PostSync`) and `sync-wave`. A pre-sync Job (migrations) must succeed before
  the Deployments change.

**Upgrade.**

1. A new `Suite.spec.version` is checked against the release's `upgradeFrom` list and its
   minimum operator version. Downgrades are refused (`ReleaseResolved=False`).
2. When PostgreSQL is managed and backups are configured, an on-demand CNPG `Backup` runs
   first.
3. The apps are upgraded one at a time in dependency order: FileScanner, Drive, Docs,
   Messages, then later waves. Each one must be `Available` before the next starts.

## Consequences

- Good: no Helm release state, full drift correction, and a path to capability level III.
- Good: the customer controls app upgrades separately from operator upgrades.
  The test matrix stays bounded by the published releases.
- Bad: we re-implement the parts of Helm and Argo CD we use (ordering, pruning). The
  e2e tests must cover them.
- Bad: run-time OCI pulls need registry access or a mirror, and a release pipeline that
  publishes and signs the manifests.
- Follow-up: [WP-0002](../wp/WP-0002-chart-engine-and-suite-releases.md). Chart
  publication from the forks is tracked in lsn-startx-context (ADR-0012).
