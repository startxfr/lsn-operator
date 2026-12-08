# ADR-0009: OLM distribution and capability roadmap

- Status: accepted (amended 2026-12-08: channel names)
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0003](ADR-0003-scaffolding-and-repository-layout.md),
  lsn-startx-context [platform building blocks](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/platform-building-blocks.md#operator-packaging-input-for-lsn-operator)
  and [ADR-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0014-deployment-waves-and-mvp.md),
  [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md)

## Context and problem

OLM v1 has been GA since OCP 4.18. It refuses bundles that declare dependencies, and its
Single/OwnNamespace install modes are Tech Preview. We want the operator on OperatorHub.io
and in the OpenShift community catalog, and a capability-level roadmap that follows the
deployment waves.

## Considered options

1. A `registry+v1` bundle with AllNamespaces and no OLM dependencies, published to the
   community catalogs first.
2. Red Hat certification from the start.
3. Helm chart or plain manifests only.

## Decision

Chosen option 1.

- **Bundle**:
  - `registry+v1`, install mode AllNamespaces only, suggested namespace
    `lasuite-operator`;
  - no `olm.package.required`, `olm.gvk.required` or constraints, and no webhooks in
    `v1alpha1`;
  - the CSV lists the operator image in `relatedImages`. Operand images come from the
    suite releases, which provide an `oc-mirror` image set for disconnected installs.
- **Catalog**: a file-based catalog in `catalog/`, image `quay.io/startx_lsn/lsn-operator-catalog`
  (lsn-startx-context [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)).
  It is rendered from an `opm` semver template with major channels: `candidate-v0` for
  `0.x`, then `stable-v1` (amended 2026-12-08: the semver template has no `alpha`
  channel). The operator uses semantic versioning,
  independent of the suite release versions.
- **Publication**: OperatorHub.io (`k8s-operatorhub/community-operators`) and
  `redhat-openshift-ecosystem/community-operators-prod`, first at level II. Red Hat
  certification only on customer demand, because it needs UBI rebuilds of every upstream
  image.
- **Plain manifests** (`kustomize build config/default`) stay available for clusters
  without OLM.
- **Capability roadmap**:

| Level | Content | Wave |
|---|---|---|
| I Basic install | `SuitePlatform` + `Suite` install Docs, Drive, Messages and FileScanner, managed or external | W1 |
| II Seamless upgrades | Suite release upgrades with ordering and pre-upgrade backup; operator upgrades through OLM channels. **First community publication** | end of W1 |
| III Full lifecycle | Scheduled CNPG backups, restore into a new `Suite`, Keycloak day-2 changes, scaling; W2 apps | W2 |
| IV Deep insights | Operator metrics, `ServiceMonitor` and `PrometheusRule` per app, alerts, dashboards | W2–W3 |
| V Auto pilot | Autoscaling, auto-remediation | not planned |

## Consequences

- Good: one bundle for OLM Classic, OLM v1 and OperatorHub.io.
- Good: the level claimed in the CSV always matches what is shipped.
- Bad: AllNamespaces means cluster-wide RBAC, Secrets included. The CSV must document it.
- Follow-up: [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md).
