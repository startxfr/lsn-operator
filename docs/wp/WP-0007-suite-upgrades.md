# WP-0007: Suite upgrades

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-09 · Updated: 2026-12-09
- Target: `v0.10` (2027-02-05): upgrade gate (enforcement of `upgradeFrom` and `minOperatorVersion`), CloudNativePG and Keycloak backups with the Barman Cloud plugin, pre-upgrade backup, ordered upgrade; first planned for `v0.8`, moved by lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md) (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0006](../adr/ADR-0006-charts-suite-releases-render-and-apply.md) (Upgrade),
  [WP-0002](WP-0002-chart-engine-and-suite-releases.md) (chart engine, done in `v0.3.0`;
  these tasks come from it), [WP-0003](WP-0003-infrastructure-components.md) (CNPG),
  [WP-0005](WP-0005-wave-1-apps.md) (`Suite` composition)

## Objective

A `Suite` moves from one suite release to another only along a declared path, after a
backup of its databases, one app at a time; a downgrade is refused.

## Scope

- In:
  - the upgrade gate on `Suite.spec.version` (and on an app's `spec.version`);
  - the on-demand CNPG `Backup` before an upgrade;
  - the order of the app upgrades and the status that reports it.
- Out: the chart engine (WP-0002), the CNPG clusters themselves (WP-0003), restore
  (capability level III).

## Tasks

- [ ] Upgrade gate: check a new version against the release's `upgradeFrom` list and
      `minOperatorVersion`; refuse a downgrade. Report the refusal in the conditions and
      keep the running version (fields already in the release schema since `v0.3`,
      validated but not enforced).
- [ ] On-demand CNPG `Backup` of the `Suite` databases before an upgrade; wait for it,
      and stop the upgrade when it fails.
- [ ] The CloudNativePG backups use the Barman Cloud plugin, never the in-tree
      `barmanObjectStore` (deprecated, removed in CloudNativePG 1.32, and failing with the
      standard PostgreSQL image, which has no barman tools). The plugin is a cluster
      prerequisite: it is not in OLM, runs in the namespace of the CloudNativePG operator
      and needs cert-manager, so the operator checks it (`ProviderMissing`) and never
      installs it. The S3 backup of the managed Keycloak database
      ([WP-0004](WP-0004-identity.md) T7) comes with it (user decision, 2026-12-09).
- [ ] Upgrade the apps one at a time in dependency order (ADR-0006): FileScanner, Drive,
      Docs, Messages; each one `Available` before the next.
- [ ] e2e: upgrade a `Suite` between two test releases on kind, and refuse a downgrade.

## Done criteria

- `v0.10`: a `Suite` upgrades between two suite releases, after a CNPG backup, and a
  downgrade is refused.

## Upstream contribution

None.

## Notes

- Moved from WP-0002 on 2026-12-09, when WP-0002 closed with `v0.3.0`.
- `2027.1.0-alpha.2` already declares `upgradeFrom: [2027.1.0-alpha.1]` and
  `minOperatorVersion: 0.3.0`: it can serve as the second test release.
