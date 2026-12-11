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

The upstream charts run their one-off tasks as plain Jobs. Few of them declare an order
(checked on 2026-12-07 on the Docs and Drive charts, same on upstream `main` and our `devel`):

- The migrate, createsuperuser and yhub init-db Jobs only carry
  `argocd.argoproj.io/sync-options: Replace=true,Force=true`. Nothing runs migrations before
  the Deployments change.
- Docs: the jwt-keys Job and its RBAC carry `argocd.argoproj.io/sync-wave: "-2"`.
- Drive: the configure-wopi Job carries `argocd.argoproj.io/hook: PostSync`, a default in
  values. The same default applies to the optional generic `backend.job` of both charts.
- Both charts put a real Helm hook (`pre-install,pre-upgrade`, weight -5) on the image pull
  Secret.

A Job's pod template is immutable, so server-side apply cannot update a Job in place.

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
  (default `oci://quay.io/startx_lsn/releases/suite:<version>`, calendar versioning such
  as `2027.1.0`).
- It lists, for each app:
  - chart repository (OCI or HTTP), version and digest;
  - images (for mirroring);
  - default values;
  - the value paths of the chart's components, used to apply placement
    ([ADR-0010](ADR-0010-environments-and-workload-placement.md));
  - its Jobs and the phase of each one (`pre` or `post`), used to order the apply.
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
- The suite release declares the order; the charts are not changed for it. Each render
  is applied in three phases:
  1. **pre**: objects with a Helm `pre-install`/`pre-upgrade` hook or an Argo CD `PreSync`
     hook, objects in a negative `sync-wave`, then the Jobs that the release marks `pre`
     (Docs: migrate, yhub init-db; Drive: migrate). Each pre Job must succeed.
  2. **main**: every other object. The phase ends when the Deployments and StatefulSets
     are available.
  3. **post**: objects with a Helm `post-install`/`post-upgrade` hook or an Argo CD
     `PostSync` hook, and the Jobs that the release marks `post` (createsuperuser,
     Drive configure-wopi).

  Within a phase, Helm hook weights and `sync-wave` values order the objects. A Job that
  the release does not list and that has no annotation goes to **main**, and the app
  reports it as a warning event.
- Jobs are named after the render. When the rendered Job differs from the one in the
  cluster, the operator deletes and recreates it, as the charts' `Replace=true,Force=true`
  asks Argo CD to do. A finished Job whose render has not changed is not run again.
- Helm hook delete policies and Argo CD hook deletion are not honoured. The inventory and
  prune handle cleanup.

**Upgrade.** (Made precise by [ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md).)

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
- Good: ordering lives in the suite release, so the fork charts carry no ordering patch
  and nothing has to be proposed upstream for it.
- Bad: each release must list the Jobs of every chart. A chart that adds a Job needs
  a release update, otherwise the Job runs in the main phase. Golden render tests flag
  unlisted Jobs.
- Bad: run-time OCI pulls need registry access or a mirror, and a release pipeline that
  publishes and signs the manifests.
- Follow-up: [WP-0002](../wp/WP-0002-chart-engine-and-suite-releases.md) (done in `v0.3.0`)
  and [WP-0007](../wp/WP-0007-suite-upgrades.md) for the upgrade rules. Chart
  publication from the forks is tracked in lsn-startx-context (ADR-0012).
