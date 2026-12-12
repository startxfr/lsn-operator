# WP-0007: Suite upgrades

- Status: in progress
- Owner: Christophe Larue
- Created: 2026-12-09 · Updated: 2026-12-12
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

- [x] Upgrade gate ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)):
      on the `Suite` only, check a new version against the release's `upgradeFrom` list and
      refuse a downgrade; a standalone app resource gets the `minOperatorVersion` check only.
      Report the refusal in the conditions and keep the running version (fields already in the
      release schema since `v0.3`, validated but not enforced). In `devel`: `eae9eba`, then the
      review fixes `3cecd3f` and `bd6048b`; CI of 46e5d12 green (run 48912367573, job `upgrade`).
      - [x] Read `minOperatorVersion` leniently before the strict decode of a release, so
            that a release with a field from a later operator gives "needs operator X"
            instead of "unknown field". The operator binary must know its own version
            (build flag). Asked by lsn-main on 2026-12-11; the `malware-rescan` capability of
            `v0.9` did not need it (lsn-operator). In `devel`: `fcbef05` (the version), `20ecbef`.
            Only operators from `v0.10` say it.
- [x] On-demand CNPG `Backup` of the `Suite` databases before an upgrade; wait for it,
      and stop the upgrade when it fails. In `devel`: `9a78b73`, `bd6048b`; a real backup through the
      plugin in the `upgrade` e2e job (46e5d12). The failed and timed-out paths are in envtest.
- [x] The CloudNativePG backups use the Barman Cloud plugin, never the in-tree
      `barmanObjectStore` (deprecated, removed in CloudNativePG 1.32, and failing with the
      standard PostgreSQL image, which has no barman tools). The plugin is a cluster
      prerequisite: it is not in OLM, runs in the namespace of the CloudNativePG operator
      and needs cert-manager, so the operator checks it (`ProviderMissing`) and never
      installs it. The S3 backup of the managed Keycloak database
      ([WP-0004](WP-0004-identity.md) T7) comes with it (user decision, 2026-12-09). In `devel`:
      `10fea35` (a `Suite`), `f0f60ce` (the Keycloak database). The `Suite` path is proven on kind with
      the real plugin; the Keycloak database path in envtest only, not yet on kind or on the lab.
  - The Keycloak database backup, moved from WP-0004 on 2026-12-10: first planned for
    `v0.5.1`, then `v0.8`, then `v0.10` (ADR-0023). lsn-assist found that the Barman Cloud
    plugin (`v0.16.0`) is not in OLM, must run in the namespace of the CloudNativePG
    operator and needs cert-manager. It needs WP-0004 T4 (lsn-assist): the backup bucket
    and its credentials on the SNO. Until then, the `backup` field of
    `SuitePlatform.spec.identity.keycloak.database.managed` was accepted and not acted on; it is
    applied since `f0f60ce`. The bucket and credentials on the lab (WP-0004 T4) are still needed to
    run it there.
- [x] Upgrade the apps one at a time in dependency order (ADR-0006): FileScanner, Drive,
      Docs, Messages; each one `Available` before the next. In `devel`: `fc42382`, `3cecd3f`; plan
      tests and an envtest of the real chain, and the e2e on Docs.
- [x] e2e: upgrade a `Suite` between two test releases on kind, and refuse a downgrade:
      `test/e2e/backup_test.go` (alpha.10 to alpha.11 with a real backup), `46e5d12`, green in CI
      (run 48912367573, job `Run on kind (upgrade)`).

## Notes on the release

`v0.10.0-rc.1` carries the scope of `v0.9` as well (user decision, 2026-12-12; see
[WP-0011](WP-0011-v0-9-messages-mail-and-scanner-resilience.md)): there is no `v0.9.0`. The lab gate runs
once for both scopes, on the release candidate, and the final `v0.10.0` needs it and a new go.

The gate was tightened by the security review of 2026-12-12 (lsn-security C4, in `v0.10.0-rc.2`): the backup gate is
decided from a record in `status.upgrade`, a held `Suite` moves no app, the apps apply only the releases that the
`Suite` names, the release of each app is recorded, and with no record only the releases an rc.1 could write are
trusted. In `devel`: `2ee2ae1`, `395c0a7`, `0ed4f5e`, `f092903` (ADR-0021).

## Done criteria

Met in `devel` on 2026-12-12 (candidates `v0.10.0-rc.1` to `rc.3` tagged, no final `v0.10.0` yet; the gate on the lab is still to run, and the status moves to `done` with it):

- `v0.10`: a `Suite` upgrades between two suite releases, after a CNPG backup, and a
  downgrade is refused.

## Upstream contribution

None.

## Notes

- Moved from WP-0002 on 2026-12-09, when WP-0002 closed with `v0.3.0`.
- `2027.1.0-alpha.2` already declares `upgradeFrom: [2027.1.0-alpha.1]` and
  `minOperatorVersion: 0.3.0`: it can serve as the second test release.
