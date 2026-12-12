# ADR-0021: Upgrade gate and backup before an upgrade

- Status: accepted (2026-12-12, lsn-main, for `v0.10`); the gate, the ordered upgrades, the backup
  objects and the backup before an upgrade are implemented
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

**Gate on the `Suite`.** The `Suite` records the release it runs in `status.version`. When it has
run a release, the gate looks at every release in use, the recorded one and the one of each app
resource that it owns and wants, because an upgrade under way runs two and an app moves one at a
time. It reads the release that `spec.version` asks for and sets `ReleaseResolved`:

| Case | `ReleaseResolved` |
|---|---|
| no `status.version` (a new `Suite`, or one made before `v0.10`) | True; not gated |
| every release in use is the one asked for | True, with no fetch |
| a release in use is newer than the one asked for: a downgrade, or a request to go back in the middle of an upgrade | False, `DowngradeRefused` |
| the one asked for does not list a release in use in its `upgradeFrom`: a new target while an upgrade is under way must list both releases in use | False, `UpgradePathMissing` |
| the one asked for needs a later operator | False, `OperatorTooOld` |
| a release is not a valid calendar version (a stored `status.version` with a leading zero, say) | False, `InvalidSpec` |
| the release cannot be read | False, `ReleaseUnavailable` |

Calendar versions are ordered with prereleases (alpha, beta, rc, then the release, numbers as
numbers); a leading zero or an uppercase prerelease is refused, since `upgradeFrom` is matched by
the exact string.

**Freeze.** Whenever the `Suite` has run a release and `ReleaseResolved` is not True, whatever the
reason, no app moves: each app resource keeps the release it has now, never one older or newer,
and an app that does not exist yet gets the recorded one. Other spec changes still apply. The
message names the releases and who runs them, a Warning event says it when the reason or the
message changes, after the status is written, and not at every reconcile; an unreadable release
gets no event.

**Recording.** `status.version` is set when the reconcile had no error and, with the gate not
holding the `Suite`, every enabled app was applied with `spec.version` in that pass. A first
install records it at once, Available or not, so that the gate protects a `Suite` that never
becomes `Available`. An upgrade records it only when every app is Available with its
`observedGeneration` current and `AppsReady` says so for this generation of the `Suite`. An
existing `Suite` with an empty `status.version` is taken as a first install at its first `v0.10`
reconcile: it records its current `spec.version`, with no check.

**Ordered upgrades.** When the apps of a `Suite` change release, they are applied one at a time:
FileScanner, Drive, Docs, Messages; the next one only when the previous one is `Available` with its
`observedGeneration` current. The `Suite` stays `Progressing` with "upgrading to X: Drive (2 of 4)"; a
failed app stops the sequence. An app that waits for its turn gets no other spec change either. No new API field. Only the apps that the `Suite` owns count; one that does not exist yet is created at once.

**Backups.** The backups use the Barman Cloud plugin, never the in-tree `barmanObjectStore`.
- The plugin and cert-manager are prerequisites of the cluster (lsn-socle, the platform): the
  operator checks them (`ProviderMissing`) and never installs them.
- The settings are on the `Suite`, on its PostgreSQL component, with the type `DatabaseBackup`; the
  operator appends the namespace and the name of the `Suite` to the destination path. There is no `SuitePlatform`
  default for now. The credentials Secret is in the namespace of the `Suite`, with the keys
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. The `ObjectStore` refers to the Secret by name and
  key, so the operator copies and logs nothing (a change of the first decision, which copied the
  credentials into a Secret of the operator: the plugin lets the references name any key, so a copy
  adds nothing and one more place for a secret).
- With backups set, the operator renders an `ObjectStore` and the plugin on the CNPG `Cluster`.
  The Keycloak database of the platform gets the same objects from its existing `backup` field,
  with no backup before an upgrade (the platform has no suite release). Its credentials Secret is in the
  platform namespace and the destination path gets the name of the platform; the cluster is applied only
  once the plugin and the Secret are there.
- Before an upgrade the gate allows, the `Suite` creates a CNPG `Backup` (method `plugin`, named
  `<suite>-pre-<release>`, owned by the `Suite`) and waits for it, once the cluster is Ready and
  uses the plugin: `UpgradeBackupPending` while it runs. A failed backup, or one that does not end
  in 30 minutes, stops the upgrade: `ReleaseResolved` False, `UpgradeBackupFailed` with the
  command to delete it, and the apps keep their release (the freeze above). The user retries by
  deleting the failed `Backup`. When the backup completes, the `Suite` writes `status.upgrade`
  (`to`, `backup`) and lets the apps move: from then on a deleted backup holds nothing. The decision rests on
  this record, never on the release of the apps, which a user can edit. The `Suite` also records in
  `status.apps[].release` the release it last wrote on each app resource, before it writes it, and an
  app resource applies only a release that the status of its `Suite` names: `status.version`,
  `status.upgrade.to` or its own `status.apps[].release`. Any other release is a user's: the app
  fetches and applies nothing and says so (`ReleaseResolved` False), and the `Suite` puts the
  release it wrote back. While the gate holds the `Suite` no app is moved, forwards or backwards: each keeps
  the release it runs. A `Suite` that has no record of what it wrote on an app (made by `v0.10.0-rc.1`,
  which began an upgrade without one) trusts the release the resource has only when it is `status.version` or
  `spec.version`, the releases that operator could have written, and records it; any other is put back to
  `status.version`. Between the start of the new operator and its first pass over such a `Suite`, a user can still write the target on an app that is not yet recorded, and it is trusted before the backup: the window is narrow, it needs a `Suite` caught mid-upgrade across the operator upgrade, and the release is the one the `Suite` is asked for. The release
  of the upgrade under way is named for every app, so a user who writes it on an app that waits for its
  turn is not put back; the app then moves early, which the backup already covers. `status.upgrade` is
  cleared when the upgrade is done, and when no app runs its release (the backup is then looked at
  again). The gate is a safety net against mistakes, not a security boundary:
  a user who may edit the `Suite` can remove its backup settings, and the upgrade then goes on with a warning. A completed backup protects an upgrade that has not started for 24 hours, then the `Suite` takes another
  one; a backup that timed out and completes later lets the upgrade go on. The backup is named after the
  release with its `.` and other characters turned into `-`, so two releases that differ only by them
  would share a name (not handled). A `Backup` of that name that the `Suite` did not make stops the upgrade
  with `UpgradeBackupFailed`. Without backup settings, or with a PostgreSQL that the operator
  does not manage, the upgrade goes on: `ReleaseResolved` True with the reason
  `UpgradeWithoutBackup` and a Warning event. There is no `requireBackup` flag now.

## Consequences

- Good: a `Suite` cannot be moved off its path or back by a typo, and says why.
- Good: a release can add a field without breaking the operators that have the pre-read.
- Bad: before `v0.10`, nothing is enforced: `v0.8` and `v0.9` keep their behaviour, and an `alpha`
  release that needs a later operator says "unknown field" to them.
- Bad: a refusal keeps the running release, so a user who really needs an older release must
  recreate the `Suite`: a downgrade is not supported (restore is out of scope, WP-0007). An upgrade
  that is half done can only go forward: the `Suite` cannot be rolled back through its `spec.version`.
- Bad: the gate trusts `status.version`, which a `Suite` made before `v0.10` does not have: its
  first `v0.10` reconcile is not gated.
- Bad: a `Suite` made again after `deletionPolicy: Retain` finds the old `<suite>-pre-<release>` backups
  that its predecessor made, which it does not own: the upgrade to such a release stops at
  `UpgradeBackupFailed` until the user deletes them.
- Bad: taking the backup settings away deletes the `ObjectStore` one reconcile before the cluster drops
  the plugin, so one WAL archive error may show in between.
- Bad: the Keycloak database backups follow the life of the platform, which has no `Retain`: the data
  stays in the bucket, the `ObjectStore` and the `Backup` records go with it.
- Follow-up: the lsn-socle part (the plugin and cert-manager), the restore, and a `SuitePlatform`
  default for the backup settings.
