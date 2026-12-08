# ADR-0012: Lighter placement below the Suite level to keep the CRDs small

- Status: accepted
- Date: 2026-12-08
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0010](ADR-0010-environments-and-workload-placement.md) (amended),
  [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0011](ADR-0011-api-versioning-and-conversion.md),
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md),
  [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md)

## Context and problem

ADR-0010 gives the same `placement` type to the four levels of inheritance: platform,
`Suite`, app and app component. That type embeds the full schema of the core types
`Affinity` and `TopologySpreadConstraint`. That schema is large, and it is repeated for
every app and every app component. In `v0.1`, the `Suite` CRD is about 1 MiB of YAML,
and each app CRD is about 210 KiB. That is too big for:
- client-side `kubectl apply`, which has a 256 KiB annotation limit (already worked
  around with server-side apply);
- the OLM bundle, which is unpacked into a ConfigMap (1 MiB);
- etcd (1.5 MiB per object), as apps are added.

Removing only the descriptions still leaves the `Suite` CRD at about 307 KiB.

## Considered options

1. Free-form core types: keep `affinity` and `topologySpreadConstraints` at every level,
   but as objects without a schema (`x-kubernetes-preserve-unknown-fields`). The `Suite`
   CRD drops to about 41 KiB, but errors in those fields only show when Pods are
   created.
2. Lighter placement below the `Suite` level: the full type on `SuitePlatform` and
   `Suite`, and a reduced type on apps and app components.
3. Remove only the descriptions of the core types: no API change, but the `Suite` CRD
   stays above the budget.

## Decision

Chosen option 2, because it keeps validation at admission for every field. Affinity and
spreading are cluster-layout choices, normally made once per environment or per tenant.
Apps and components mostly need to pick nodes or tolerate taints.

- `Placement` (unchanged): `nodeSelector`, `tolerations`, `affinity`,
  `topologySpreadConstraints`, `priorityClassName`. It is used by
  `SuitePlatform.spec.placement` and `Suite.spec.placement`.
- `AppPlacement` (new): `nodeSelector`, `tolerations`, `priorityClassName`. It is used by
  `Suite.spec.apps.<app>.placement`,
  `Suite.spec.apps.<app>.components.<component>.placement`, and the same fields of the
  `Docs`, `Drive`, `Messages` and `FileScanner` resources.
- Inheritance is unchanged (ADR-0010): each field a level sets replaces the same field of
  the levels above. `affinity` and `topologySpreadConstraints` therefore come from the
  `Suite` or the platform for every app and component.
- Size budget: each CRD stays under 256 KiB of YAML, and a CI check enforces it. Expected
  sizes after the change: `Suite` about 151 KiB, `SuitePlatform` about 106 KiB, each app
  about 21 KiB.
- The change is made in `v1alpha1` for `v0.2`. No object exists yet outside test clusters,
  so no migration is needed. `v1beta1` inherits the reduced schema (ADR-0011).

## Consequences

- Good: every CRD fits the budget with room for new apps, and the bundle stays well
  under the OLM limits.
- Good: validation at admission is kept for every placement field.
- Bad: an app or a component cannot get its own affinity or spreading rules, for example
  anti-affinity for one component only. If needed, a later minor can add a narrow field
  for that case, with its size measured against the budget.
- Bad: a `Docs`, `Drive`, `Messages` or `FileScanner` resource created without a `Suite`
  gets no affinity or spreading. It must use `nodeSelector` and `tolerations`, or be
  created through a `Suite`.
- Follow-up: the `AppPlacement` type, the CRD size check in CI and updated samples in
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md) (`v0.2`); ADR-0010 points to
  this ADR.
