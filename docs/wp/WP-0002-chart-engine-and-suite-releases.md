# WP-0002: Chart engine and suite releases

- Status: draft
- Owner: –
- Created: 2026-12-07 · Updated: 2026-12-07
- Related: [ADR-0006](../adr/ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0010](../adr/ADR-0010-environments-and-workload-placement.md),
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
  - upgrade and downgrade rules;
  - golden render tests.
- Out: infrastructure (WP-0003), identity (WP-0004), the other apps (WP-0005).

## Tasks

- [ ] Write the suite release manifest schema (versioned) and an example `2027.1.0-alpha.1`.
- [ ] Publish and fetch releases as OCI artifacts (oras-go); verify digests. Signing
      (cosign) is optional at first.
- [ ] Pull charts from OCI and HTTP repositories with the Helm SDK, cache them by digest.
- [ ] Render with the Helm engine and discovery `.Capabilities`; merge values in the
      ADR-0006 order; detect conflicts and report `Supported=False`.
- [ ] Inject `placement` into the component paths that the release declares.
- [ ] Server-side apply with field manager `lsn-operator`; status inventory; prune.
- [ ] Sequence hooks and sync waves; wait for Jobs; report failures in conditions.
- [ ] Upgrade gate: `upgradeFrom`, minimum operator version, downgrade refusal.
- [ ] Golden tests: the same release and spec always render the same objects.
- [ ] e2e: Docs on kind with hand-written connection Secrets.

## Done criteria

- A `Docs` resource with hand-written Secrets deploys Docs on kind, survives a manual
  edit of a Deployment (drift reverted), and upgrades between two releases.

## Upstream contribution

None.

## Notes

- Fork charts are published as OCI artifacts on `oci://quay.io/startx-lsn/charts/<name>`
  and referenced by digest in the suite releases (lsn-startx-context ADR-0012 and
  [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)).
- Placement value paths for each chart: docs and drive expose `nodeSelector`,
  `tolerations` and `affinity` per component (checked on 2026-12-07).
