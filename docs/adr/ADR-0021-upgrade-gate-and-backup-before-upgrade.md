# ADR-0021: Upgrade gate and backup before an upgrade

- Status: accepted (2026-12-12, lsn-main, for `v0.10`); the gate, the ordered upgrades and the
  backup objects are implemented, the backup before an upgrade is being implemented
- Date: 2026-12-12
- Deciders: STARTX La Suite numérique team, lsn-main
- Related: [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md) (Upgrade, which this
  ADR makes precise), [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md) (backups),
  [WP-0007](../wp/WP-0007-suite-upgrades.md) (`v0.10`)

## Context and problem

A suite release has declared `upgradeFrom` and `minOperatorVersion` since `v0.3`, and the operator
validated them without acting on them. A `Suite` could move to any release, an older one
included, with no backup, and all the apps at once. ADR-0006 describes the intended upgrade in
three lines; this ADR fixes what the operator does, from the facts of the code on 2026-12-12:

- the operator binary had no version to compare with;
- `Suite.status.version` existed and nothing set it, so a Suite did not know what it ran;
- each app fetches its release itself, and the strict decode of a release refuses a field that
  the operator does not know, before any version is read;
- the only backup setting is the `backup` field of the managed Keycloak database of a
  `SuitePlatform`, accepted and not acted on; a `Suite` has none.

## Decision

**Version of the operator.** The image build sets it (`-ldflags`, from the Makefile `VERSION`).
Versions are compared on `MAJOR.MINOR.PATCH`: a release candidate counts as its release, so
`0.10.0-rc.1` accepts a release that needs `0.10.0`. A build without a version (`dev`, tests) or
one that does not parse enforces nothing.

**Operator too old.** `release.Parse` reads `minOperatorVersion` alone before the strict decode.
A release that needs a later operator gives `OperatorTooOld`, even when it holds a field that this
operator does not know. Only operators from `v0.10` do this: `v0.8` and `v0.9` keep refusing such a
release as an unknown field. A standalone `Docs`, `Drive`, `Messages` or `FileScanner` gets this
check and no more.

**Gate on the `Suite`.** The `Suite` records the release it runs in `status.version`, once its apps
are `Available` on `spec.version`. When `spec.version` differs from it, the `Suite` fetches the
release and sets `ReleaseResolved`:

| Case | `ReleaseResolved` | The apps get |
|---|---|---|
| no `status.version` (a new `Suite`, or one made before `v0.10`) | True | `spec.version` |
| the release it runs | True | `spec.version` |
| a release older than the one it runs (calendar order, prereleases ordered: alpha, beta, rc, then the release, numbers as numbers) | False, `DowngradeRefused` | the release it runs |
| a release whose `upgradeFrom` does not list the one it runs | False, `UpgradePathMissing` | the release it runs |
| a release that needs a later operator | False, `OperatorTooOld` | the release it runs |
| a release that cannot be fetched | False, `ReleaseUnavailable` | `spec.version`; the apps report it and keep running |

The message names both versions and what to do, and a Warning event says it once. Nothing rolls
while the gate refuses. An existing `Suite` with an empty `status.version` is taken as a first
install at its first `v0.10` reconcile: it records its current `spec.version`, with no check.

**Ordered upgrades.** When the apps of a `Suite` change release, they are applied one at a time:
FileScanner, Drive, Docs, Messages; the next one only when the previous one is `Available` with its
`observedGeneration` current. The `Suite` stays `Progressing` with "upgrading to X: App (n of 4)"; a
failed app stops the sequence. No new API field. Only the apps that the `Suite` owns count; one that does not exist yet is created at once.

**Backups.** The backups use the Barman Cloud plugin, never the in-tree `barmanObjectStore`.
- The plugin and cert-manager are prerequisites of the cluster (lsn-socle, the platform): the
  operator checks them (`ProviderMissing`) and never installs them.
- The settings are on the `Suite`, on its PostgreSQL component, with the type `DatabaseBackup`; the
  operator appends the name of the `Suite` to the destination path. There is no `SuitePlatform`
  default for now. The credentials Secret is in the namespace of the `Suite`, with the keys
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. The `ObjectStore` refers to the Secret by name and
  key, so the operator copies and logs nothing (a change of the first decision, which copied the
  credentials into a Secret of the operator: the plugin lets the references name any key, so a copy
  adds nothing and one more place for a secret).
- With backups set, the operator renders an `ObjectStore` and the plugin on the CNPG `Cluster`.
  The Keycloak database of the platform gets the same objects from its existing `backup` field,
  with no backup before an upgrade (the platform has no suite release).
- Before an upgrade, the `Suite` creates a CNPG `Backup` (method `plugin`) and waits for it. A
  failed backup, or one that does not end in 30 minutes, stops the upgrade: `ReleaseResolved`
  False, `UpgradeBackupFailed`, the running release kept. The user retries by deleting the failed
  `Backup`. Without backups set, the upgrade goes on, with a Warning event and a message in the
  condition. There is no `requireBackup` flag now.

## Consequences

- Good: a `Suite` cannot be moved off its path or back by a typo, and says why.
- Good: a release can add a field without breaking the operators that have the pre-read.
- Bad: before `v0.10`, nothing is enforced: `v0.8` and `v0.9` keep their behaviour, and an `alpha`
  release that needs a later operator says "unknown field" to them.
- Bad: a refusal keeps the running release, so a user who really needs an older release must
  recreate the `Suite`: a downgrade is not supported (restore is out of scope, WP-0007).
- Bad: the gate trusts `status.version`, which a `Suite` made before `v0.10` does not have: its
  first `v0.10` reconcile is not gated.
- Follow-up: the lsn-socle part (the plugin and cert-manager), the restore, and a `SuitePlatform`
  default for the backup settings.
