# WP-0001: Bootstrap the operator project

- Status: in progress
- Owner: –
- Created: 2026-12-07 · Updated: 2026-12-07
- Related: [ADR-0002](../adr/ADR-0002-kubernetes-operator-in-go.md) to
  [ADR-0010](../adr/ADR-0010-environments-and-workload-placement.md), [architecture](../architecture.md),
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
  - CI and image build to `quay.io/startx-lsn`.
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
- [ ] Get a robot account on the `quay.io/startx-lsn` organisation for CI
      (lsn-startx-context [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)). Repository descriptions state that this is a STARTX
      project built on La Suite numérique.
- [ ] `operator-sdk init --domain startx.fr --plugins go/v4`; create the APIs
      `lasuite/v1alpha1` `SuitePlatform` (cluster), `Suite`, `Docs`, `Drive`, `Messages`, `FileScanner`.
- [ ] Types: shared `placement`, `components`, `chart` and `connections` structs; CEL immutability rules.
- [ ] Controllers: finalizer, `observedGeneration`, `Available`/`Progressing`/`Degraded`;
      platform detection (`internal/platform`).
- [ ] Makefile targets `lint test build e2e`; GitHub Actions; multi-arch UBI 9 micro image.
- [ ] e2e on kind: install CRDs and manager, apply a `SuitePlatform` and a `Suite`, expect `Available`.

## Done criteria

- The ADRs above are `accepted`.
- `make lint test build` passes in CI, and the kind e2e test passes.
- The operator runs on the kind cluster of lsn-startx-context and reconciles an empty
  `Suite`.

## Upstream contribution

None: no upstream equivalent.

## Notes

Inputs: the [OpenShift readiness analysis](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/README.md)
and lsn-startx-context ADR-0009 to ADR-0014.
