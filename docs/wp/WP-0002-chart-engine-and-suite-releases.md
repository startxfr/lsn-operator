# WP-0002: Chart engine and suite releases

- Status: done (2026-12-08, `v0.3.0`)
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-09
- Target: `v0.3` (2026-12-23): engine and Docs on kind, delivered in `v0.3.0` on 2026-12-08; the `v0.8` upgrade gate and pre-upgrade backup moved to [WP-0007](WP-0007-suite-upgrades.md) (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0006](../adr/ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0010](../adr/ADR-0010-environments-and-workload-placement.md),
  [ADR-0013](../adr/ADR-0013-chart-engine-implementation.md),
  lsn-startx-context [ADR-0012](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0012-openshift-support-in-upstream-charts.md)

## Objective

An app resource pulls its chart at the version of its suite release, renders it, applies
it with server-side apply, prunes what disappears and corrects drift. The Docs chart from
the `lsn-docs` fork deploys on kind this way.

## Scope

- In:
  - suite release manifest format and its OCI publication and verification;
  - chart pull and cache;
  - values merge, render, apply, inventory and prune;
  - ordering on Argo CD hook and sync-wave annotations;
  - placement injection;
  - golden render tests.
- Out: infrastructure (WP-0003), identity (WP-0004), the other apps (WP-0005), upgrade
  and downgrade rules (WP-0007).

## Tasks

`v0.3` plan (decided 2026-12-08, [ADR-0013](../adr/ADR-0013-chart-engine-implementation.md)):

- [x] `v0.3`, step 1: record the decisions (this WP, ADR-0013).
- [x] `v0.3`, step 2: update the base: Go 1.26, `k8s.io/*` 0.37, controller-runtime 0.25,
      controller-gen, envtest and golangci-lint to match. CI green before any engine code.
- [x] `v0.3`, step 3: optional `release: {repository, plainHTTP}` on the app spec, and
      `status.inventory`. Release manifest schema and `releases/2027.1.0-alpha.1.yaml`
      (Docs only), published by a workflow to
      `oci://quay.io/startx_lsn/releases/suite`. oras-go fetch with digest check; Helm 4
      SDK chart pull from OCI, cached by digest. Done on 2026-12-08, except the wiring
      into the controllers (step 5) and the first publication, which waits for the Quay
      repository `releases/suite`.
- [x] `v0.3`, step 4: render with `.Capabilities` from discovery; values merged in the
      ADR-0006 order with `ValuesConflict`; placement injection; `UnsupportedKind`; golden
      tests. Done on 2026-12-08 in `internal/render`: Helm engine without cluster access,
      `*List` objects expanded, placement paths owned as a whole, Jobs placed by the
      release then by the Helm and Argo CD annotations, objects outside the allowlist or
      the app namespace refused, golden render of the Docs chart of the test release.
- [x] `v0.3`, step 5: Docs controller: pre, main and post phases, Job waits and
      recreation, server-side apply with field manager `lsn-operator`, the
      `lasuite.startx.fr/app` label, inventory, prune, watches on the owned kinds for drift,
      conditions `ReleaseResolved`, `Supported`, `Available`, `Progressing`, `Degraded`.
      RBAC: the allowlisted kinds, Role and RoleBinding included, plus the rules those
      Roles grant; the CSV documents them. Done on 2026-12-08: release `2027.1.0-alpha.2`
      (chart `6.1.1-startx.5`), the key layout of the connections, the operator values
      of Docs, the apply engine (phases, Jobs, inventory, prune) and the Docs
      controller, checked with envtest. Not yet: `spec.chart` overrides (reported as
      `ChartOverride`), watches on Routes and monitors (a 10-minute resync corrects them).
- [x] `v0.3`, step 6: kind e2e: PostgreSQL, Redis and MinIO from test manifests, connection
      Secrets written by hand, Docs from the Quay chart and release; the `pre` migrate Job
      succeeds, Deployments become `Available`, and a manual Deployment edit is reverted.
      Done on 2026-12-08 (`test/e2e/docs_test.go`), with a test Keycloak (user decision):
      sign-in through Keycloak, media proxy 200 with a session and 403 without or for an
      unknown key, collaboration WebSocket 101 through the in-cluster door. Checked by
      hand on a throwaway `lsn-operator-e2e` cluster with the operator run outside it;
      Docs is `Available` about 7 minutes after the first image pulls.
- [x] `v0.3`, step 7: `v0.3.0-rc.1`, then `v0.3.0`; OLM upgrade `v0.2.0` → `v0.3.0` on the
      SNO lab (Docs is not deployed there). Done on 2026-12-08: `v0.3.0-rc.1` (Release run
      48182718945, InstallPlan `install-xpsxc`), then `v0.3.0` (tag on `8a3fd4c`, Release
      run 48187389280, InstallPlan `install-jgk9k`); `SuitePlatform` `prod` stayed
      `Available` through both upgrades.
- [x] By about 2026-12-16 (outside this repository):
  - [x] the Docs chart from `lsn-docs` `devel` published as
        `oci://quay.io/startx_lsn/charts/docs` (lsn-startx-context ADR-0015): public
        `6.1.1-startx.2` since 2026-12-08; Quay accepts nested names;
  - [x] a public Quay repository `releases/suite` with Write for `startx_lsn+github`
        (user): created on 2026-12-08; first publication by the Suite releases workflow
        (run 48122267370, `2027.1.0-alpha.1`).

Tasks from the initial plan, checked on 2026-12-09 against `v0.3.0`:

- [x] Write the suite release manifest schema (versioned) and an example `2027.1.0-alpha.1`.
      `release.lasuite.startx.fr/v1alpha1` in `internal/release` and
      [releases/README.md](../../releases/README.md) (`3ecf436`); `TestPublishedReleases`
      checks every file under `releases/`.
- [x] Publish and fetch releases as OCI artifacts (oras-go); verify digests. Signing
      (cosign) is optional at first. Suite releases workflow and `release.Fetch`
      (`3ecf436`, `TestFetch`); `2027.1.0-alpha.1` and `2027.1.0-alpha.2` published, signed
      with cosign and verified by the workflow (runs 48122267370 and 48161712565). The
      operator does not verify the signature when it reads a release (see Notes).
- [x] Pull charts from OCI repositories with the Helm SDK, cache them by digest
      (`3ecf436`, `TestPull`, `TestPullRefusesWrongCharts`). HTTP chart repositories are
      not supported: the release schema accepts `oci://` only. Moved to
      [WP-0005](WP-0005-wave-1-apps.md) with `spec.chart`.
- [x] Render with the Helm engine and discovery `.Capabilities`; merge values in the
      ADR-0006 order; detect conflicts and report `Supported=False` (`b118c7d`,
      `91e6f8f`; `TestCapabilities`, `TestMergeValues`, envtest specs of the Docs
      controller).
- [x] Inject `placement` into the component paths that the release declares (`b118c7d`,
      `TestPlacementValues`, `TestMergeValuesAtomicPaths`). Checked in render tests only:
      the kind e2e sets no placement.
- [x] Server-side apply with field manager `lsn-operator`; status inventory; prune. Prune
      only removes objects listed in the operator's own inventory for that render, matched
      by its labels. It never removes a namespace, an OLM object (`OperatorGroup`,
      `Subscription`), or anything it did not create. `70fa15e`,
      `TestApplyPhasesDriftAndPrune`; OLM kinds are outside the render allowlist, so they
      never enter the inventory.
- [x] Apply in pre, main and post phases (ADR-0006): Helm hooks, Argo CD hooks and sync
      waves when present, plus the Jobs and phases that the release declares. Wait for
      Jobs and report failures in conditions. `70fa15e`, then `e9facac` (wait for each
      weight within a phase, `TestApplyWaitsForEachWeight`); a failed Job gives
      `Degraded`, reason `JobFailed`.
- [x] Recreate a Job when its render changes; do not rerun a finished Job whose render is
      unchanged (`70fa15e`, `TestApplyRecreatesAChangedJob`; annotation
      `lasuite.startx.fr/render-hash`).
- [x] Golden test that fails when a chart Job is neither listed in the release nor
      annotated (`TestGoldenDocs`, `internal/apps/docs/render_test.go`).
- [x] Golden tests: the same release and spec always render the same objects
      (`TestGoldenDocs` for Kubernetes and OpenShift, `TestRenderIsRepeatable`).
- [x] e2e: Docs on kind with hand-written connection Secrets (`74bae02`; E2E run
      48187389244 on `8a3fd4c`, the `v0.3.0` commit).

Moved to other WPs on 2026-12-09 (pointers kept here):

- Registries behind a private CA or a proxy (OpenShift trusted CA bundle, OLM proxy
  settings): [WP-0006](WP-0006-olm-packaging-and-publication.md).
- `spec.chart` overrides, HTTP chart repositories, watches on Routes and monitors:
  [WP-0005](WP-0005-wave-1-apps.md).
- `v0.8` upgrade gate (`upgradeFrom`, minimum operator version, downgrade refusal) and
  the on-demand CNPG `Backup` before an upgrade, with apps upgraded one at a time:
  [WP-0007](WP-0007-suite-upgrades.md).

## Done criteria

- `v0.3`: a `Docs` resource with hand-written Secrets deploys Docs on kind from a local
  OCI registry, and survives a manual edit of a Deployment (drift reverted). Met on
  2026-12-08, with one difference: the kind e2e pulls the chart and the release from
  Quay, where they are published; the envtest specs of the Docs controller use a local
  in-memory OCI registry (`internal/ocitest`, `plainHTTP`).
- The `v0.8` criterion (upgrade between two suite releases after a CNPG backup, downgrade
  refused) moved to [WP-0007](WP-0007-suite-upgrades.md).

## Upstream contribution

None.

## Notes

- The operator reads a release by its tag, anonymously, and records its digest in the
  `ReleaseResolved` condition; it does not check the cosign signature at run time. The
  chart is checked by digest on every pull. Signature checks at run time are not planned;
  decide them with the disconnected install (WP-0006) if a customer needs them.
- Fork charts are published as OCI artifacts on `oci://quay.io/startx_lsn/charts/<name>`
  and referenced by digest in the suite releases (lsn-startx-context ADR-0012 and
  [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)).
- Release format and publication: [releases/README.md](../../releases/README.md). The
  Helm 4 registry client resolves the tag when given `tag@digest`, so the operator pulls
  charts by `repository@digest` only, then checks the chart name and version.
- The Docs release enables `jwtKeys`: yhub, enabled by default, needs the keys. It brings
  the chart's Role and RoleBinding (ADR-0013) and the two images of the jwt-keys Job.
- The Docs chart renders its CronJobs inside a `CronJobList`: the render expands `*List`
  objects.
- Operator-owned values (step 5): never point a server-to-server URL at the public
  hostname. On the SNO, yhub called the backend through its route and failed on the
  router certificate. The `lsn-docs` chart (commit f1f6696a, in a chart after
  `6.1.1-startx.3`) adds an in-cluster door on the media-proxy nginx:
  - `mediaProxy.internal.enabled`: null (default) follows `openshift`, true or false
    forces it; `mediaProxy.internal.port`: 8081 (Service port `internal`);
  - `mediaProxy.internal.host` defaults to `ingress.host`, and the render fails without
    it: the operator always sets `ingress.host`, and `openshift` explicitly;
  - yhub, its worker and y-provider then get `COLLABORATION_BACKEND_BASE_URL=
    http://<fullname>-media-proxy:8081`: the operator never sets that variable, and
    `COLLABORATION_SERVER_ORIGIN` stays the public URL;
  - `v0.8` NetworkPolicies: allow port 8081 of `<fullname>-media-proxy` only from the
    yhub and y-provider pods.
- Helm hooks other than pre/post install and upgrade (test, delete, rollback) and Argo CD
  hooks other than PreSync, Sync and PostSync are not applied.
- Placement value paths for each chart: docs and drive expose `nodeSelector`,
  `tolerations` and `affinity` per component (checked on 2026-12-07).
- Jobs to declare in the first release (checked on 2026-12-07):
  - Docs: `pre` migrate and yhub init-db; jwt-keys is already in sync-wave -2;
    `post` createsuperuser.
  - Drive: `pre` migrate; `post` createsuperuser; configure-wopi is already `PostSync`.
