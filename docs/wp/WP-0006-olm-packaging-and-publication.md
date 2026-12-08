# WP-0006: OLM packaging and community publication

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-08
- Target: `v0.2` (2026-12-18): bundle and catalog in every release; `v1.0.0-rc.1` (2027-02-26): `v1beta1`, `stable`; `v1.0.0` (2027-03-05) (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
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

- [ ] `v0.2`: bundle generated from `config/`, file-based catalog in `catalog/` (channel
      `alpha`); release workflow on tag: operator, bundle and catalog images to
      `quay.io/${QUAY_NAMESPACE}` (logged in with `QUAY_USERNAME` and `QUAY_PASSWORD`, WP-0001), changelog.
      The workflow first runs gitleaks on the tagged tree and stops on a finding.
- [ ] `v0.2`, before the first bundle: reduce the CRD sizes. In `v0.1` the `Suite` CRD is
      885 KB of YAML (406 KB stored as JSON), and each app CRD about 187 KB. About 80 % of
      it is descriptions of the embedded core types (`Affinity`, `Tolerations`,
      `TopologySpreadConstraints`), repeated for each app and each component placement.
      Limits at stake: OLM unpacks the bundle into a ConfigMap (1 MiB), etcd objects
      (1.5 MiB), and client-side `kubectl apply` (256 KiB annotation, already avoided with
      server-side apply in the Makefile). Options: drop the descriptions of the embedded
      core types only, keeping ours for `kubectl explain`; or keep the full schema of
      `Placement` at the platform and suite levels and reference it in apps and components
      with a lighter type. Pick one in an ADR if the API changes, and add a CI check that
      fails above a size budget (target: each CRD under 256 KiB of YAML).
- [ ] `v0.4`: install test from the STARTX catalog on the SNO lab, and upgrade from the
      previous minor; run at every minor from then on.
- [ ] CSV: description stating this is a STARTX project built on La Suite numérique, icon, `minKubeVersion`,
      capability level, `relatedImages`, `features.operators.openshift.io/*` annotations.
- [ ] `v1.0.0-rc.1`: bundle `operator-sdk bundle validate --select-optional suite=operatorframework` and scorecard in CI.
- [ ] `v1.0.0-rc.1`: serve `v1alpha1` and `v1beta1` with the same schema, `v1beta1` stored,
      storage migration at start-up, `v1alpha1` deprecated in `v1.0.0`
      ([ADR-0011](../adr/ADR-0011-api-versioning-and-conversion.md)).
- [ ] `v1.0.0-rc.1`: channel `stable` in the catalog.
- [ ] Install tests: OLM Classic `Subscription` and OLM v1 `ClusterExtension` on the SNO lab; upgrade between two bundles.
- [ ] Disconnected install: `oc-mirror` image set from a suite release.
- [ ] `v1.0.0-rc.1`: prepare the community pull request content.
- [ ] After `v1.0.0`: the user opens the pull requests to `k8s-operatorhub/community-operators`
      and `redhat-openshift-ecosystem/community-operators-prod` by hand (rule R5 spirit: humans open PRs).

## Done criteria

- `v1.0.0`: the operator installs and upgrades from the STARTX catalog, channel `stable`,
  with both OLM generations, at capability level II.
- After `v1.0.0`: the community pull requests are merged, and the operator is listed at
  level II. Their review delay is external and does not gate `v1.0.0`.

## Upstream contribution

The community catalog PRs are external contributions. They need a team decision recorded
here before they are opened.
