# WP-0001: Bootstrap the operator project

- Status: done (2026-12-08, `v0.2.0`)
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-08
- Target: `v0.1` (2026-12-11): scaffold and API types; `v0.2` (2026-12-18): controllers, release pipeline, WP done (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0002](../adr/ADR-0002-kubernetes-operator-in-go.md) to
  [ADR-0012](../adr/ADR-0012-lighter-placement-below-suite.md), [architecture](../architecture.md),
  [lsn-startx-context WP-0002](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0002-lsn-operator-bootstrap.md)

## Objective

The project structure is decided and scaffolded. The `v1alpha1` API types exist, and the
`SuitePlatform` and `Suite` controllers reconcile an empty resource with correct
conditions on kind, in CI.

## Scope

- In:
  - the structural ADRs;
  - the Operator SDK scaffold;
  - API types for every wave 1 kind, with CEL validation and the `placement` type;
  - no-op controllers with conditions and finalizers;
  - Makefile, lint, unit and envtest tests, e2e on kind;
  - CI and image build to `quay.io/startx_lsn`.
- Out: real reconciliation (WP-0002 to WP-0005), bundle publication (WP-0006).

## Tasks

- [x] ADR: scaffolding framework, API group, layout ([ADR-0003](../adr/ADR-0003-scaffolding-and-repository-layout.md)).
- [x] ADR: API design and first CRDs ([ADR-0004](../adr/ADR-0004-api-platform-suite-and-app-resources.md)).
- [x] ADR: infrastructure components ([ADR-0005](../adr/ADR-0005-infrastructure-components.md)).
- [x] ADR: chart consumption and upgrades ([ADR-0006](../adr/ADR-0006-charts-suite-releases-render-and-apply.md)).
- [x] ADR: identity ([ADR-0007](../adr/ADR-0007-identity-keycloak-admin-api.md)).
- [x] ADR: platforms and exposure ([ADR-0008](../adr/ADR-0008-platforms-and-exposure.md)).
- [x] ADR: distribution and capability roadmap ([ADR-0009](../adr/ADR-0009-olm-distribution-and-capability-roadmap.md)).
- [x] ADR: environments and placement ([ADR-0010](../adr/ADR-0010-environments-and-workload-placement.md)).
- [x] By 2026-12-16, before `v0.2` (user): robot account `startx_lsn+github` on the
      `quay.io/startx_lsn` organisation (lsn-startx-context [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)),
      stored on `startxfr/lsn-operator` as variables `QUAY_USERNAME` and `QUAY_NAMESPACE`
      (`startx_lsn`) and secret `QUAY_PASSWORD`. `startxfr` is a user account, so there are
      no organisation secrets. Repository descriptions state that this is a STARTX project
      built on La Suite numérique.
- [x] `v0.1`: `operator-sdk init --domain startx.fr --plugins go/v4`; create the APIs
      `lasuite/v1alpha1` `SuitePlatform` (cluster), `Suite`, `Docs`, `Drive`, `Messages`, `FileScanner`.
- [x] `v0.1`: types: shared `placement`, `components`, `chart` and `connections` structs; CEL immutability rules.
- [x] `v0.2`: `AppPlacement` type for apps and app components
      ([ADR-0012](../adr/ADR-0012-lighter-placement-below-suite.md)), samples updated, and a
      CI check that fails when a CRD exceeds 256 KiB of YAML.
- [x] `v0.2`: `SuitePlatform` controller (decided 2026-12-08):
  - platform detection (`internal/platform`): `route.openshift.io/v1` served means
    `openshift`; the result goes to `status.detectedPlatform`, and `spec.platform` other
    than `auto` wins;
  - `spec.namespace`: created when absent. When it already exists (for example created by
    the OpenShift baseline with an OperatorGroup and the RHBK Subscription,
    lsn-startx-context WP-0003), it is adopted. The controller only adds the label
    `lasuite.startx.fr/platform`; `app.kubernetes.io/managed-by=lsn-operator` is set only on
    a namespace it creates. There is no ownerReference, and the namespace is never deleted,
    even with the `SuitePlatform`. A namespace labelled for another platform gives
    `Degraded=True`, reason `NamespaceConflict`.
  - The controller never reads, changes or deletes OLM objects (`OperatorGroup`,
    `Subscription`).
  - A finalizer blocks the deletion while a `Suite` references the platform, with
    `Degraded=True`, reason `InUse`, naming the Suites.
  - Conditions `Available`, `Progressing` and `Degraded`, and `observedGeneration`.
  - envtest cases: new namespace; pre-existing namespace with an OperatorGroup, both left
    in place after the deletion; deletion blocked, then allowed.
- [x] `v0.2`: `Suite` controller: a finalizer, which has nothing to delete in `v0.2`.
  - It watches its `SuitePlatform`. `Available=True` when the platform exists and is
    `Available`.
  - `Progressing=True`, reason `PlatformNotReady`, while the platform is not yet
    `Available`.
  - `Degraded=True` when the platform is missing (reason `PlatformNotFound`), degraded or
    being deleted (reason `PlatformNotReady`).
  - `observedGeneration`.
  - No controller for `Docs`, `Drive`, `Messages` or `FileScanner` before `v0.3`.
- [x] `v0.1`: Makefile targets `lint test build e2e`; GitHub Actions for lint, unit and envtest tests.
- [x] `v0.1`: gitleaks job on every push and pull request, with the workspace rules
      (lsn-startx-context ADR-0018 `.gitleaks.toml`, copied to the repository root).
- [x] `v0.1`: e2e on kind: install the CRDs, apply valid and invalid `SuitePlatform` and `Suite`
      objects, and check the CEL rules. `test/e2e/` runs in GitHub Actions (8 of 8 specs,
      first green on 2026-12-08 at `0bb16c4`); the same cases also run in envtest
      (`internal/controller/samples_test.go`).
- [x] `v0.2`: UBI 9 micro image, `linux/amd64` only (decided 2026-12-08; other
      architectures on demand), pushed by the release workflow (WP-0006). First pushed as
      `quay.io/startx_lsn/lsn-operator:v0.2.0-rc.1` on 2026-12-08.
- [x] `v0.2`: e2e on kind: build the image, load it into kind, `make deploy`, apply a
      `SuitePlatform` and a `Suite`, expect `Available`. The OLM installs start on the SNO
      lab in `v0.4` (WP-0006). Written in `test/e2e/reconcile_test.go`: detection,
      namespace created and created again after a deletion, `Suite` `Available`, deletion
      guard `InUse`, namespace kept. The tests run on their own cluster
      `lsn-operator-e2e`, because `make undeploy` removes the CRDs. With rootless podman,
      `kind load` fails (`fuse-overlayfs` snapshotter: no unpack platform), so they run in
      CI with docker; the same steps passed locally on 2026-12-08 with the manager run
      outside the cluster. First green in CI on 2026-12-08 at `337889a` (12 of 12 specs).

## Done criteria

- The ADRs above are `accepted`.
- `v0.1` (git tag only, no image): the six kinds are installed on kind, and the CEL rules
  accept and reject the test objects.
- `v0.2`: `make lint test build` passes in CI, the kind e2e test passes, and the release
  workflow pushes the image.
- The operator runs on the kind cluster of lsn-startx-context and reconciles an empty
  `Suite`.

Met on 2026-12-08: `v0.2.0` (tag on `149ff73`) is released, the kind e2e passes in CI
(its own cluster with the pinned node image of lsn-startx-context), and on the SNO lab
(OpenShift 4.22.24) `v0.2.0` installs from the STARTX catalog and reconciles a `Suite`
(WP-0006).

## Upstream contribution

None: no upstream equivalent.

## Notes

Inputs: the [OpenShift readiness analysis](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/README.md)
and lsn-startx-context ADR-0009 to ADR-0014.
