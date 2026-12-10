# ADR-0011: API versioning: v1alpha1 to v1beta1 without a conversion webhook

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0003](ADR-0003-scaffolding-and-repository-layout.md),
  [ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md),
  [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md),
  lsn-startx-context [ADR-0017](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0017-release-cadence-and-versioning.md)
  and [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)

## Context and problem

The roadmap (lsn-startx-context ADR-0017) moves the API from `v1alpha1` to `v1beta1` in
`v1.0.0-rc.1` (2027-03-19, lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)), and to `v1` in `v2.0.0`,
which has no date. When a CRD serves two versions with
different schemas, Kubernetes needs a conversion webhook. A webhook brings a serving
certificate, a Service in the operator namespace and OLM webhook support. ADR-0003 and
ADR-0009 keep the bundle free of webhooks. Clusters that ran `0.x` versions already hold
`v1alpha1` objects in etcd.

## Considered options

1. Same schema in `v1alpha1` and `v1beta1`, conversion strategy `None`, the operator migrates
   stored objects.
2. Change the schema in `v1beta1` and add a conversion webhook in the bundle.
3. Rename only: drop `v1alpha1` in `rc.1` and ask users to reinstall.

## Decision

Chosen option 1, because it keeps the bundle without webhooks and needs no reinstall.

- **Breaking changes happen in `v1alpha1`**, while the operator is in `0.x` on the
  `candidate-v0` channel. The release notes list them, and the operator does not convert them.
- **At `v1.0.0-rc.1`**, every CRD serves `v1alpha1` and `v1beta1` with the same schema.
  `v1beta1` is the storage version. The conversion strategy is `None`, so the API server
  only rewrites `apiVersion`.
- **Stored objects are migrated by the operator.** At start-up it reads every object of
  its kinds and writes it back unchanged, so etcd holds `v1beta1`. It then removes
  `v1alpha1` from the CRD `status.storedVersions`. A condition on the operator's own
  status records the migration. No external storage version migrator is needed.
- **`v1alpha1` is deprecated** in `v1.0.0` (`deprecated: true` with a warning message), and
  is no longer served from `v1.1` at the earliest. A minor that stops serving it says so in
  its release notes and in the compatibility matrix.
- **Golden tests** check that the `v1alpha1` and `v1beta1` schemas stay identical until
  `v1alpha1` is removed.
- **`v1` (`v2.0.0`)** follows the same rule if its schema equals `v1beta1`. If the schema
  has to change, a new ADR decides on a conversion webhook before `v2.0.0`.

## Consequences

- Good: no webhook, no certificate and no extra OLM requirement in `v1.0`.
- Good: clusters upgraded from `0.x` keep their objects.
- Bad: every schema change must land before `rc.1`, or wait for `v1`.
- Bad: the operator needs `update` on its own CRDs to clear `storedVersions`.
- Follow-up: [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md) (serve both
  versions, migrate storage, deprecation).
