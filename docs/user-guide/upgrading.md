# Upgrading a Suite

How a `Suite` moves from one suite release to another, and what the operator refuses. It
describes operator `v0.10`; the gate does not exist before it.

> Status: the gate (the path, the downgrade, the operator version), the record of the
> running release and the ordered upgrade of the apps are in `devel` for `v0.10`. The backup
> before an upgrade comes next, in the same release
> ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)).

## Change the release

Set `spec.version` of the `Suite` to the next suite release:

```sh
kubectl -n <namespace> patch suite <name> --type merge -p '{"spec":{"version":"2027.1.0-alpha.11"}}'
```

The `Suite` records the release it runs in `status.version`: at once for a new `Suite`, and for an
upgrade once every app runs the new release and is `Available`. Before it moves, it reads the release
you ask for and decides:

| `ReleaseResolved` | Meaning | What to do |
|---|---|---|
| `True`, `Resolved` | the release can be used | nothing |
| `False`, `DowngradeRefused` | the release is older than the one the `Suite` runs | set `spec.version` back to `status.version`, or to a later release. A downgrade is not supported: the charts and the databases of a later release do not go back |
| `False`, `UpgradePathMissing` | the release does not list the running one in its `upgradeFrom` | upgrade first to a release that lists it, one step after the other; the release file lists its `upgradeFrom` |
| `False`, `OperatorTooOld` | the release needs a later operator (its `minOperatorVersion`) | upgrade the operator first |
| `False`, `ReleaseUnavailable` | the release cannot be read (a typo, or the registry) | check `spec.version` and the release repository |

When the gate refuses, **nothing rolls**: every app keeps the release it has now, forward or back
(an upgrade half done stays half done), and `ReleaseResolved` and a Warning event say why. The
gate also looks at the release of each app, so asking to go back in the middle of an upgrade is a
downgrade and is refused, and a new release asked in the middle must list every release in use. Look at it with:

```sh
kubectl -n <namespace> get suite <name> -o jsonpath='{.status.version}{"\n"}{range .status.conditions[?(@.type=="ReleaseResolved")]}{.status} {.reason}: {.message}{"\n"}{end}'
```

The same check applies to a `Docs`, `Drive`, `Messages` or `FileScanner` that you manage on its
own, for the operator version only (`OperatorTooOld` in its `ReleaseResolved`).

## One app at a time

When the release changes, the apps move one at a time, in this order: FileScanner, Drive, Docs,
Messages. An app moves only when the previous one is `Available` on the new release. While it
goes on, the `Suite` is `Progressing`, and `AppsReady` says where it is:

```
upgrading to 2027.1.0-alpha.11: Drive (2 of 4); not Available yet: drive, docs, messages
```

An app that waits for its turn gets no other change of its spec either. An app that does not become `Available` stops the sequence: the apps after it stay on the old
release. Look at its own conditions (`kubectl get drive drive -o yaml`) and its pods. Setting
`spec.version` back to the release the `Suite` runs moves the apps back.

## Backups of the databases

A `Suite` with a managed PostgreSQL can back it up to S3-compatible storage with the Barman Cloud plugin
of CloudNativePG: set `backup` on its `postgresql` component.

```yaml
spec:
  components:
    - kind: postgresql
      managed: true
      backup:
        destinationPath: s3://my-bucket/backups      # the operator adds the name of the Suite
        endpointURL: https://s3.eu-west-3.amazonaws.com   # omit it for AWS
        credentialsSecretRef: {name: pg-backup-s3}  # in the namespace of the Suite
        retentionPolicy: 30d                         # the default
```

The Secret holds the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`; the operator only refers to
it, never copies it. The cluster must provide the plugin (v0.16.0 or later, in the namespace of the
CloudNativePG operator, with cert-manager): the operator checks it and never installs it. Without it,
`ProviderAvailable` and `InfrastructureReady` say `ProviderMissing` with *the Barman Cloud plugin of
CloudNativePG is not installed*, and the PostgreSQL cluster is not created or changed, so that it never
runs without the backups you asked for. A missing credentials Secret, or one without a key, stops it the
same way, and the message names the Secret.

With the settings, the operator creates an `ObjectStore` named `<suite>-postgresql-backup` in the
namespace of the `Suite` and the plugin on the cluster: the WAL is archived to the bucket. Taking the
settings away removes the `ObjectStore` and the plugin. Scheduled base backups and a restore are not
managed by the operator in `v0.10`.

## Known behaviour

- A `Suite` made before `v0.10` has no `status.version`: its first reconcile by `v0.10` takes its
  current `spec.version` as the release it runs, with no check. Change the version afterwards.
- A new `Suite` is not gated: it can start on any release the operator can read.
- Only operators from `v0.10` say `OperatorTooOld`. `v0.8` and `v0.9` refuse a release with a
  field they do not know as an unknown field.
- A release candidate of the operator counts as its release: `v0.10.0-rc.1` accepts a release that
  needs `0.10.0`.
