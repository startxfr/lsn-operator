# WP-0006: OLM packaging and community publication

- Status: in progress
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-09
- Target: `v0.2` (2026-12-18): bundle and catalog in every release; `v1.0.0-rc.1` (2027-03-19): `v1beta1`, `stable`, scorecard, community content; `v1.0.0` (2027-03-26), dates of lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md) (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0009](../adr/ADR-0009-olm-distribution-and-capability-roadmap.md),
  [ADR-0012](../adr/ADR-0012-lighter-placement-below-suite.md),
  [ADR-0003](../adr/ADR-0003-scaffolding-and-repository-layout.md)

## Objective

The operator installs from its catalog with OLM Classic and OLM v1 on OCP 4.22, and is
published on OperatorHub.io and in `community-operators-prod` at capability level II.

## Scope

- In:
  - `registry+v1` bundle (AllNamespaces, no OLM dependencies);
  - CSV metadata and RBAC documentation;
  - file-based catalog, channels `candidate-v0`, then `stable-v1`;
  - release pipeline for the operator, bundle and catalog images;
  - `oc-mirror` image set per suite release;
  - level II features from WP-0002;
  - the community pull requests.
- Out: Red Hat certification (only on customer demand).

## Tasks

- [x] `v0.2` (decided 2026-12-08): bundle generated from `config/` (AllNamespaces);
      file-based catalog from an `opm` semver template in `catalog/`, channel
      `candidate-v0` (the semver template has no `alpha` channel; ADR-0009 amended).
      The release-prep commit on `devel` adds the new bundle to the template, and the
      workflow renders the catalog and builds its image. It replaces the scaffold's
      `catalog-build` target, which uses the deprecated `opm index`.
- [x] `v0.2`: release workflow on a `v*` tag. It first runs gitleaks on the tagged tree
      and stops on a finding. It then builds and pushes the operator image
      (`linux/amd64`), the bundle and the catalog to `quay.io/${QUAY_NAMESPACE}`
      (`lsn-operator`, `lsn-operator-bundle`, `lsn-operator-catalog`, logged in with
      `QUAY_USERNAME` and `QUAY_PASSWORD`, WP-0001). It signs the three images with cosign
      keyless (GitHub OIDC) and attaches an SPDX SBOM (syft). Finally it creates the GitHub
      Release on `startxfr/lsn-operator`. First green run on 2026-12-08 for
      `v0.2.0-rc.1`, after a failed set-up (cosign-installer has no floating `v4` tag; the
      tag was moved, nothing had been published). cosign v3 stores the signatures and
      attestations as OCI referrers (Sigstore bundle v0.3); Quay serves them. The workflow
      now verifies them itself, and the README shows the user command (cosign v3 or later).
- [x] `v0.2`: changelog with git-cliff from the Conventional Commits. `CHANGELOG.md` is
      updated in the release-prep commit, reviewed before the tag, and the same section is
      the GitHub Release body. The release-prep commit also refreshes the version
      statements of `README.md`, `docs/architecture.md` and
      `docs/user-guide/getting-started.md` (status, catalog tag, `install.yaml` URL), and
      regenerates the API reference with `make crd-docs` (`docs/reference/api.md`).
- [x] `v0.2`: on every push, CI builds the images without pushing them, and runs
      `operator-sdk bundle validate` and `opm validate`. A dry run with tag
      `v0.2.0-rc.1` on 2026-12-15 is followed by `v0.2.0` on 2026-12-17. The CI part runs
      in the OLM workflow since `2aee556`; the dry run was brought forward to 2026-12-08
      (user decision) and passed; `v0.2.0` was released the same day (tag on `149ff73`,
      run `48069225244`, signatures verified by the workflow).
- [x] By 2026-12-14 (user): create the public Quay repositories `lsn-operator`,
      `lsn-operator-bundle` and `lsn-operator-catalog` in `startx_lsn`, with Write for the
      robot `startx_lsn+github`. Created on 2026-12-08 (public, checked through the Quay
      API; the robot's Write access is proven by the first release push). The CSV icon was provided on 2026-12-08: the La Suite
      numérique logo, at 128 px in `docs/images/csv-icon.png`.
- [x] `v0.2`, before the first bundle: CRD sizes reduced with the `AppPlacement` type
      ([ADR-0012](../adr/ADR-0012-lighter-placement-below-suite.md)). In `v0.1` the
      `Suite` CRD was about 1 MiB of YAML and each app CRD about 210 KiB, mostly the
      repeated schemas of `Affinity` and `TopologySpreadConstraint`. Expected after the
      change: `Suite` about 151 KiB, apps about 21 KiB. A CI check fails above 256 KiB per
      CRD. Limits at stake: OLM bundle ConfigMap (1 MiB), etcd objects (1.5 MiB),
      client-side apply annotation (256 KiB; `make install` and `make deploy` already use
      server-side apply).
- [x] First install and upgrade tests from the STARTX catalog on the SNO lab (OLM Classic,
      OpenShift 4.22.24). Install of `v0.2.0` on 2026-12-08 (user request): CatalogSource
      `lsn-operator` (`openshift-marketplace`), namespace `lasuite-operator` with an
      AllNamespaces OperatorGroup, Subscription on `candidate-v0`; the CSV is `Succeeded`.
      `SuitePlatform` `prod` detects `openshift` and adopts `lasuite-prod`, which the
      baseline created with RHBK in it: only the platform label is added, and the RHBK
      OperatorGroup, Subscription and CSV keep their resourceVersion. A `Suite` becomes
      `Available`; the deletion guard (`InUse`) holds and then releases; no error in the
      operator log. The operator and `SuitePlatform` `prod` stay installed (user decision)
      for the upgrade tests. Upgrades on 2026-12-08, each by moving the CatalogSource to
      the new catalog (automatic approval kept by the user), with `SuitePlatform` `prod`
      `Available` throughout: `v0.2.0` → `v0.3.0-rc.1` (InstallPlan `install-xpsxc`), then
      → `v0.3.0` (`install-jgk9k`, CSV `Succeeded` in about one minute). The catalog keeps
      every bundle a cluster may run, so that each one has an upgrade path.
- [ ] From `v0.4`, at every minor: install test from the STARTX catalog on the SNO lab and
      upgrade from the previous minor, the same way.
      What `v0.5` had: the OLM workflow builds the operator, bundle and catalog images,
      validates the bundle and renders and validates a catalog with it, on every push, but
      installs nothing; the SNO lab ran the OLM upgrades `v0.4.1` → `v0.5.0-rc.1` →
      `v0.5.0` → `v0.5.1` from the published catalogs (InstallPlans `install-7nsq5`,
      `install-gt7qd`, `install-8qntn`), never a fresh install. A fresh install from the
      catalog cannot run on the SNO next to the installed operator: it is cluster-wide
      (`AllNamespaces`) and owns the CRDs. Proposal for `v0.6`: a CI job on kind that
      installs OLM, serves the catalog built in the job (the published bundles plus the
      new one), subscribes with the previous minor as `startingCSV`, then approves the
      upgrade to the new CSV and checks it `Succeeded`; plus the OLM upgrade on the SNO
      at the release, as for `v0.5`. To decide with lsn-main.
      `v0.6` answer (approved by lsn-main): the job "Install and upgrade with OLM on kind" of
      the OLM workflow, on every push, runs `make test-olm-upgrade`
      (`hack/olm-upgrade-test.sh`):
      - OLM `v0.46.0` from its release manifests, checked by SHA-256, on a kind cluster of
        its own;
      - a local registry with the newest bundle of `catalog/semver-template.yaml` that
        exists on Quay, and a bundle of the commit with a version just above it;
      - a catalog of these two bundles;
      - a Manual Subscription at the published version, its InstallPlan approved, then the
        upgrade's;
      - the new CSV `Succeeded`, the old one gone, the operator on the image of the commit.
      The OLM upgrade on the SNO stays at each release.
      `v0.6`: the SNO lab ran the OLM upgrade `v0.5.1` → `v0.6.0-rc.1` on 2026-12-10, from
      the published catalog `lsn-operator-catalog@sha256:35e95f4e…` pinned in the
      CatalogSource `lsn-operator`, with automatic approval (InstallPlan `install-5sd88`,
      CSV `lsn-operator.v0.6.0-rc.1` `Succeeded`, replaces `v0.5.1`), then `v0.6.0-rc.1` →
      `v0.6.0-rc.2` the same day from `lsn-operator-catalog@sha256:e45c557a…` (InstallPlan
      `install-6cgd6`, automatic approval, CSV `lsn-operator.v0.6.0-rc.2` `Succeeded`,
      replaces `v0.6.0-rc.1`), then `v0.6.0-rc.2` → `v0.6.0` from
      `lsn-operator-catalog@sha256:1008cdaf…` (InstallPlan `install-jpgwc`, automatic
      approval, CSV `lsn-operator.v0.6.0` `Succeeded`, replaces `v0.6.0-rc.2`).
      `v0.7`: the SNO lab ran the OLM upgrade `v0.6.0` → `v0.7.0-rc.1` on 2026-12-10, from
      `lsn-operator-catalog@sha256:b6be6390…` pinned in the CatalogSource (InstallPlan
      `install-phrfv`, CSV `lsn-operator.v0.7.0-rc.1` `Succeeded`, replaces `v0.6.0`),
      then `v0.7.0-rc.1` → `v0.7.0` from `lsn-operator-catalog@sha256:f0e279bc…`
      (InstallPlan `install-mrfrh`, CSV `lsn-operator.v0.7.0` `Succeeded`, replaces
      `v0.7.0-rc.1`; no app pod rolled, no Keycloak restart).
- [x] `v0.2`: CSV: description stating this is a STARTX project built on La Suite
      numérique, not affiliated with DINUM, with its cluster-wide permissions; maintainer
      `dev@startx.fr`; La Suite numérique logo as icon (user decision 2026-12-08);
      `minKubeVersion: 1.33.0`; capability level; `relatedImages` and `containerImage`
      (set by `make bundle`); `features.operators.openshift.io/*` annotations.
- [ ] `v1.0.0-rc.1`: bundle `operator-sdk bundle validate --select-optional suite=operatorframework` and scorecard in CI.
- [ ] `v1.0.0-rc.1`: serve `v1alpha1` and `v1beta1` with the same schema, `v1beta1` stored,
      storage migration at start-up, `v1alpha1` deprecated in `v1.0.0`
      ([ADR-0011](../adr/ADR-0011-api-versioning-and-conversion.md)).
- [ ] `v1.0.0-rc.1`: channel `stable` in the catalog.
- [ ] Install test with OLM v1 `ClusterExtension` on the SNO lab, and an upgrade between
      two bundles with it (OLM Classic `Subscription` and its upgrades: done, above).
- [ ] Disconnected install: `oc-mirror` image set from a suite release.
- [ ] Registries behind a private CA or a proxy (moved from
      [WP-0002](WP-0002-chart-engine-and-suite-releases.md) on 2026-12-09): on OpenShift,
      mount the cluster trusted CA bundle (a ConfigMap labelled
      `config.openshift.io/inject-trusted-cabundle`) in the manager, and pass the proxy
      settings OLM gives it. The image only carries a public CA bundle since
      `v0.3.0-rc.1`. Needed with the disconnected install at the latest.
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
