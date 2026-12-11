# Upgrading a Suite

How a `Suite` moves from one suite release to another, and what the operator refuses. It
describes operator `v0.10`; the gate does not exist before it.

> Status: the gate (the path, the downgrade, the operator version) and the record of the
> running release are in `devel` for `v0.10`. The ordered upgrade of the apps and the backup
> before an upgrade come next, in the same release
> ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)).

## Change the release

Set `spec.version` of the `Suite` to the next suite release:

```sh
kubectl -n <namespace> patch suite <name> --type merge -p '{"spec":{"version":"2027.1.0-alpha.11"}}'
```

The `Suite` records the release it runs in `status.version`, once its apps are `Available` on it.
Before it moves, it reads the release you ask for and decides:

| `ReleaseResolved` | Meaning | What to do |
|---|---|---|
| `True`, `Resolved` | the release can be used | nothing |
| `False`, `DowngradeRefused` | the release is older than the one the `Suite` runs | set `spec.version` back to `status.version`, or to a later release. A downgrade is not supported: the charts and the databases of a later release do not go back |
| `False`, `UpgradePathMissing` | the release does not list the running one in its `upgradeFrom` | upgrade first to a release that lists it, one step after the other; the release file lists its `upgradeFrom` |
| `False`, `OperatorTooOld` | the release needs a later operator (its `minOperatorVersion`) | upgrade the operator first |
| `False`, `ReleaseUnavailable` | the release cannot be read (a typo, or the registry) | check `spec.version` and the release repository |

When the gate refuses, **nothing rolls**: the apps keep the release the `Suite` runs, and
`ReleaseResolved` and a Warning event say why. Look at it with:

```sh
kubectl -n <namespace> get suite <name> -o jsonpath='{.status.version}{"\n"}{range .status.conditions[?(@.type=="ReleaseResolved")]}{.status} {.reason}: {.message}{"\n"}{end}'
```

The same check applies to a `Docs`, `Drive`, `Messages` or `FileScanner` that you manage on its
own, for the operator version only (`OperatorTooOld` in its `ReleaseResolved`).

## Known behaviour

- A `Suite` made before `v0.10` has no `status.version`: its first reconcile by `v0.10` takes its
  current `spec.version` as the release it runs, with no check. Change the version afterwards.
- A new `Suite` is not gated: it can start on any release the operator can read.
- Only operators from `v0.10` say `OperatorTooOld`. `v0.8` and `v0.9` refuse a release with a
  field they do not know as an unknown field.
- A release candidate of the operator counts as its release: `v0.10.0-rc.1` accepts a release that
  needs `0.10.0`.
