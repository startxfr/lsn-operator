# WP-0006: OLM packaging and community publication

- Status: draft
- Owner: –
- Created: 2026-12-07 · Updated: 2026-12-07
- Related: [ADR-0009](../adr/ADR-0009-olm-distribution-and-capability-roadmap.md),
  [ADR-0003](../adr/ADR-0003-scaffolding-and-repository-layout.md)

## Objective

The operator installs from its catalog with OLM Classic and OLM v1 on OCP 4.22, and is
published on OperatorHub.io and in `community-operators-prod` at capability level II.

## Scope

- In:
  - `registry+v1` bundle (AllNamespaces, no OLM dependencies);
  - CSV metadata and RBAC documentation;
  - file-based catalog, channels `alpha` and `stable`;
  - release pipeline for the operator, bundle and catalog images;
  - `oc-mirror` image set per suite release;
  - level II features from WP-0002;
  - the community pull requests.
- Out: Red Hat certification (only on customer demand).

## Tasks

- [ ] CSV: description stating this is a STARTX project built on La Suite numérique, icon, `minKubeVersion`,
      capability level, `relatedImages`, `features.operators.openshift.io/*` annotations.
- [ ] Bundle `operator-sdk bundle validate --select-optional suite=operatorframework` and scorecard in CI.
- [ ] Catalog in `catalog/` (FBC); release workflow on tag: operator, bundle and catalog
      images to `quay.io/startx-lsn`.
- [ ] Install tests: OLM Classic `Subscription` and OLM v1 `ClusterExtension` on the SNO lab; upgrade between two bundles.
- [ ] Disconnected install: `oc-mirror` image set from a suite release.
- [ ] Open the pull requests to `k8s-operatorhub/community-operators` and
      `redhat-openshift-ecosystem/community-operators-prod` by hand (rule R5 spirit: humans open PRs).

## Done criteria

- The operator installs and upgrades from our catalog with both OLM generations.
- The community pull requests are merged, and the operator is listed at level II.

## Upstream contribution

The community catalog PRs are external contributions. They need a team decision recorded
here before they are opened.
