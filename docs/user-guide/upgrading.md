# Upgrading a Suite

How a `Suite` moves from one suite release to another, and what the operator refuses. It
describes operator `v0.10`; the gate does not exist before it.

> Status: the gate (the path, the downgrade, the operator version), the record of the
> running release, the ordered upgrade of the apps and the backup before an upgrade are in
> `devel` for `v0.10`
> ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)).

## Before `v0.11`: enrol the namespaces

From `v0.11` the operator writes only in the namespaces that the cluster admin enrolled
([Onboard a team](onboarding.md)). Enrol every namespace that holds a `Suite`, an app without a
`Suite`, a platform, or a CloudNativePG cluster that a platform references, **before** you
upgrade the operator:

```sh
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --all            # review the pairs it prints
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --all --apply
```

Otherwise every `Suite` reports `NamespaceNotEnrolled` or `NamespaceNotManaged` and nothing is
applied; what runs keeps running. A `Suite` that is **deleted** while the operator has no right in its namespace
(no RoleBinding) stays in deletion until the cluster admin binds the role again: the operator cannot remove
its own finalizer without the right, and it never touches what the `Suite` made on the platform
side meanwhile.

## Change the release

Set `spec.version` of the `Suite` to the next suite release:

```sh
kubectl -n <namespace> patch suite <name> --type merge -p '{"spec":{"version":"2027.1.0-alpha.15"}}'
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
| `False`, `SignatureMissing` or `SignatureInvalid` | the release has no signature, or none that the operator accepts | see [The signature of the releases](#the-signature-of-the-releases): move the `Suite` to a release signed from `main` |
| `False`, `ReleaseUnavailable` | the release cannot be read (a typo, or the registry) | check `spec.version` and the release repository |
| `False`, `RecordedDigestInvalid` | the digest recorded for a release is the manifest of another release | the `Suite` keeps what it runs; the cluster admin removes the entry, see [Troubleshooting](troubleshooting.md#suite) |
| `False`, `ReleaseDigestGone` | the registry no longer holds the digest that the `Suite` recorded for a release | the `Suite` keeps what it runs; see [Troubleshooting](troubleshooting.md#suite) before you accept what the tag gives now |
| `False`, `DigestMismatch` | `spec.version` pins a digest that differs from the one the `Suite` recorded for the same release | a published release never changes: pin the recorded digest (`status.releaseDigests`), or publish and use a new version. If the record is the wrong one, see [Troubleshooting](troubleshooting.md#suite) |

When the gate refuses, **nothing rolls**: every app keeps the release it has now, forward or back
(an upgrade half done stays half done), and `ReleaseResolved` and a Warning event say why. The
gate also looks at the release of each app, so asking to go back in the middle of an upgrade is a
downgrade and is refused, and a new release asked in the middle must list every release in use. Look at it with:

```sh
kubectl -n <namespace> get suite <name> -o jsonpath='{.status.version}{"\n"}{range .status.conditions[?(@.type=="ReleaseResolved")]}{.status} {.reason}: {.message}{"\n"}{end}'
```

The same check applies to a `Docs`, `Drive`, `Messages` or `FileScanner` that you manage on its
own, for the operator version only (`OperatorTooOld` in its `ReleaseResolved`).

## Pin a release by its digest

The `Suite` reads a release you name by its version once, records the digest of its manifest in
`status.releaseDigests`, and every app of the `Suite` fetches that digest from then on, never the tag. What the
gate looked at is what the apps apply, and a tag that someone moves afterwards changes nothing. To fix the
content yourself, for example from a GitOps repository, follow the version with the digest:

```sh
kubectl -n <namespace> patch suite <name> --type merge \
  -p '{"spec":{"version":"2027.1.0-alpha.12@sha256:<digest of the release>"}}'
```

The operator then fetches that digest only, and refuses a registry that returns another manifest. A digest
that differs from the one recorded for the same version is refused (`DigestMismatch`). Read the digest of a
release you already run with:

```sh
kubectl -n <namespace> get suite <name> -o jsonpath='{.status.releaseDigests}{"\n"}'
```

The apps of a `Suite` take the release from their `Suite`: a digest written on the resource of one of them is
not one the `Suite` gave, and nothing is fetched or applied from it. An app that you manage on its own
(`Docs`, `Drive`, `Messages`, `FileScanner` without a `Suite`) may carry the digest in its `spec.version`, and
otherwise records in `status.releaseVersion` and `status.releaseDigest` the digest its version resolved to.

## The signature of the releases

From `v0.11` the operator verifies the signature of every suite release it reads, whatever its source: the
manifest of the release must carry a Sigstore signature (the bundle that `cosign` v3 attaches to it in the
registry), made by the identity of the release workflow on `main`,
`https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main`, through the GitHub
issuer. A release published from another branch, or not signed, is refused: `ReleaseResolved` is `False` with the
reason `SignatureMissing` (nothing attached) or `SignatureInvalid` (signatures that are not that signer's, or not for
this release). The signature is of the digest of the release, so it holds for a release you pin by digest too.

**Before you upgrade the operator to `v0.11`, move every `Suite` to a release signed from `main`.** The releases up to
`2027.1.0-alpha.11` were published from `devel` and are not accepted; `2027.1.0-alpha.12` has the same charts and
images as `alpha.11` and is signed from `main`, so the move is an ordinary upgrade (with its backup) that rolls no app:

```sh
kubectl -n <namespace> patch suite <name> --type merge -p '{"spec":{"version":"2027.1.0-alpha.12"}}'
```

A `Suite` that still runs an older release when the operator is upgraded is not broken: its apps keep running, the
gate holds it (nothing rolls) and the log of the operator lists the release it cannot verify. Move it to
`alpha.12` and it goes on. Under automatic approval of the operator upgrade, look at the log of the operator after
the upgrade.

Settings of the operator, as arguments, or, under OLM, as the variables of the `Subscription` (`spec.config.env`):

| Argument | Variable | Meaning |
|---|---|---|
| `--release-signature` | `LSN_RELEASE_SIGNATURE` | `enforce` (default): an unverified release is refused. `warn`: it is used, and the condition and the log say it is not verified. `off`: nothing is checked, and the operator says so in its log. |
| `--release-signer-identity` | `LSN_RELEASE_SIGNER_IDENTITY` | the exact identity of the signing certificate. No pattern is accepted. |
| `--release-signer-issuer` | `LSN_RELEASE_SIGNER_ISSUER` | the exact issuer of the certificate. |
| `--sigstore-trusted-root` | `LSN_SIGSTORE_TRUSTED_ROOT` | a `trusted_root.json` of a Sigstore instance, a file in the operator pod (a `ConfigMap` of the operator namespace mounted by the `Subscription`, `spec.config.volumes`), that replaces the public-good root embedded in the operator. |

These settings belong to the cluster admin: a user of a namespace cannot change them. A mirror of the releases in another
registry keeps the signatures if it copies the referrers of each release with it (`oras copy -r`); a mirror that signs
the releases again with its own key is not supported yet, except by giving its identity to the operator.

**When Sigstore rotates its keys,** an operator whose embedded root is older than the rotation cannot verify the
new signatures, and the `Suite`s are held on what they run (the check fails closed). Upgrade the operator, which
carries a root renewed at each release, or give it a newer `trusted_root.json` with `--sigstore-trusted-root`. The
log of the operator warns when the embedded root is more than six months old.

## One app at a time

When the release changes, the apps move one at a time, in this order: FileScanner, Drive, Docs,
Messages. An app moves only when the previous one is `Available` on the new release. While it
goes on, the `Suite` is `Progressing`, and `AppsReady` says where it is:

```
upgrading to 2027.1.0-alpha.11: Drive (2 of 4); not Available yet: drive, docs, messages
```

An app that waits for its turn gets no other change of its spec either. An app that does not become `Available` stops the sequence: the apps after it stay on the old
release. Look at its own conditions (`kubectl get drive drive -o yaml`) and its pods. An upgrade that is half done can only go forward: the apps that moved do not go back, and asking
for the old release is refused. Fix the app that does not become `Available`, or ask for a later release.

## The backup before an upgrade

When the PostgreSQL of the `Suite` is managed and has `backup` settings ([below](#backups-of-the-databases)),
the apps move only after a backup of it has completed. The `Suite` takes a CloudNativePG `Backup` named
`<suite>-pre-<release>` through the plugin, and waits for it:

| `ReleaseResolved` | Meaning |
|---|---|
| `False`, `UpgradeBackupPending` | the cluster is not Ready yet, or the backup is running (its phase is in the message): the apps stay on the release they run |
| `True`, `Resolved`, "after the backup ..." | the backup completed: the apps move, one at a time |
| `False`, `UpgradeBackupFailed` | the backup failed, or did not end in 30 minutes: the upgrade stops, and the apps keep the release they run |
| `True`, `UpgradeWithoutBackup` | no backup settings, or a PostgreSQL that the operator does not manage: the upgrade goes on, with a Warning event |

After `UpgradeBackupFailed`, fix the cause, then delete the failed backup; the `Suite` takes another one. The error that
the `Backup` reports is short (`rpc error: ... exit status 1`): the cause, such as an S3 key that is refused
(`InvalidAccessKeyId`) or a bucket that is missing, is in the log of the container `plugin-barman-cloud` of the
pods of the PostgreSQL cluster, and the message of the `Suite` gives the command:

```sh
kubectl -n <namespace> logs -l cnpg.io/cluster=<suite>-postgresql -c plugin-barman-cloud --tail=50
```

While the object storage refuses the plugin, the `Cluster` also raises a Warning `RetentionPolicyFailed` about every five
minutes: it is the same cause, not another one.

```sh
kubectl -n <namespace> delete backups.postgresql.cnpg.io <suite>-pre-<release>
```

A completed backup protects the upgrade for 24 hours: if the apps have not moved by then, the `Suite` takes
another one. A backup that failed to end in 30 minutes and completes later lets the upgrade go on. A
`Backup` of the same name that the `Suite` did not make stops the upgrade: delete or rename it. Once the
backup has completed, the `Suite` writes `status.upgrade` and the upgrade is under way: deleting the backup then does
not hold it, and an app that someone edited to the new release before that does not skip the backup: the `Suite` puts it
back. The `Suite` also records the release it last wrote on each app in `status.apps[].release`; an app applies only a release that the status of its `Suite` names, so a release that someone writes on an app resource is not applied and the `Suite` puts it back. While the gate holds the `Suite`, no app moves. If you run `v0.10.0-rc.1`, finish any upgrade under way before you upgrade the operator. The gate is a safety net against mistakes, not a security boundary. The
backup protects the databases that the migrations of the new release change; there is no restore by the
operator (`v0.10`): restore from the backup with CloudNativePG.

## Backups of the databases

A `Suite` with a managed PostgreSQL can back it up to S3-compatible storage with the Barman Cloud plugin
of CloudNativePG: set `backup` on its `postgresql` component.

```yaml
spec:
  components:
    - kind: postgresql
      managed: true
      backup:
        destinationPath: s3://acme-backups           # a bucket of this Suite alone: no path (v0.11)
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

**A bucket of its own** (`v0.11`). The destination of a new database names a bucket and nothing else (`s3://acme-backups`), and the
operator adds nothing to it: the bucket belongs to that database. A destination with a path is refused (`s3://bucket/lab` says so, and
gives the bucket to name), with the reason in `InfrastructureReady` (`IdentityReady` for Keycloak) and no PostgreSQL cluster
applied. This is for two reasons. The key of a database can list the names, sizes and dates of every object of its bucket, since
Barman checks the bucket with `HeadBucket`, which carries no prefix and so needs `s3:ListBucket` on the whole bucket, which a policy
limited to a prefix does not give. And Barman refuses to archive into a path that already holds the archive of another server name
(*Expected empty archive*): two databases at the root of one bucket stop each other.

**What keeps a team out of the bucket of another is its key, not a rule of the operator.** The operator does not look at who else
uses a bucket and says nothing about it. It checks one thing: that the key of `credentialsSecretRef` opens the bucket (an S3 HEAD
request, as Barman does). That proves that the key opens it, not that the key is limited to it: limiting it is the cluster admin's
work, with one key per database. For AWS, a policy of a key limited to the bucket `acme-backups`:

```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::acme-backups"},
  {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::acme-backups/*"}]}
```

Nothing else: no other bucket, no `s3:ListAllMyBuckets`. The operator asks about the bucket when the database is new, and again when
its destination, its endpoint or the Secret of its key changes, and never otherwise: the answer is kept in the status of the `Suite`
(`status.backup`) or of the `SuitePlatform` (`status.keycloakBackup`), where a team cannot write. Whatever the answer other than success
(no such bucket, a refused key, another region, a timeout, a service that the platform does not list), the Suite says the same thing,
reason `BackupBucketUnreachable`: *the bucket cannot be reached with the key of credentialsSecretRef*; the answer of the service goes to
the log of the operator only. For AWS the region is found by the operator; if your key may not read it, add `AWS_REGION` to the Secret
(Barman ignores the key). The same bucket is not asked twice within a minute, whatever the edits of the Secret. A bucket name must be
one that S3 accepts (3 to 63 characters: lower-case letters, digits, dots and dashes), and `destinationPath` and `endpointURL` are
limited to 1024 and 2048 characters; anything else is refused before any request.

**A database that runs is never stopped for its key.** A database that runs is one that has a record (or an `ObjectStore` of its own, if
its status was lost) and a CloudNativePG cluster. When the Secret of such a database is changed (a key that was rotated, or any other write
to the Secret) and the new key does not open the bucket, or the bucket was asked a moment ago with another version of the Secret, or the
platform no longer lists its endpoint, the operator leaves the `ObjectStore` as it is, goes on with the cluster, records nothing new, and
sets the condition `BackupKeyUnverified` (`True`, a warning; reason `BackupKeyUnverified`, or `BackupEndpointNotAllowed` when the platform
no longer lists the service) on the `Suite` or the `SuitePlatform`. `Ready` and `IdentityReady` do not change. It asks again (after the
minute that is left, or within five minutes) and the condition goes when the key opens the bucket. In the same way, backup settings that
cannot be read (a name that is not a bucket, say) on a database that runs leave its `ObjectStore` as it is, and the condition
`BackupSettingsKept` says that the edit was not applied. **If the `ObjectStore` is lost** while the database is left as it is, the operator
makes it again from its record, never from the settings of the team, so that the cluster does not archive to an object store that is not
there. If it cannot (the record does not name the Secret that opened the bucket, a record that an earlier candidate of `v0.11` wrote), the
operator says so in the condition `BackupStoreLost` (`True`, a warning; reason `BackupStoreNotRestored`) on the `Suite` or the
`SuitePlatform` and goes on with the cluster. **`Ready` and `IdentityReady` do not change, so alert on `BackupStoreLost`.** It goes when
the object store is back: the cluster admin can create it again (a team cannot write an `ObjectStore`; the destination is in
`status.backup`, or `status.keycloakBackup`, and the Secret is the one that the settings name: the record that lacks its name is the
reason that it cannot be made again by itself), or `credentialsSecretRef` can be given a key that opens the
bucket, and the operator makes it again. A new database, or a destination or an endpoint that changes (another region of AWS included), is still refused until the key
opens the bucket. What is already applied is read as it was applied: a database that backs up to a bucket that an older service accepted
(an underscore in its name, more than 63 characters) keeps working, and only a name that a team writes now must be one that S3 accepts.

**Where the operator may call.** The operator itself calls the service to open the bucket, and the endpoint is written by a team. With no
list, only AWS S3 (the global and the regional endpoints, not a load balancer or a virtual host) is allowed for the backups. **With a
list, only what it names is allowed, AWS included**: a platform that sets `spec.allowedS3Endpoints` and whose Suites use AWS must add
`https://s3.amazonaws.com`, which covers the regional hosts. The list is in `spec.allowedS3Endpoints` of the `SuitePlatform`
(`https://s3.example.com`, or `http://minio.storage.svc:9000` for a service of the cluster that speaks plain HTTP); a Suite that names a
service that is not listed is refused, with the same words, and the operator makes no request. The same list limits the external
`objectStorage` of the Suites. Unset, the external object storage of a Suite must name a host with a domain, or a service of the namespace
of the Suite (`minio.<namespace of the Suite>.svc`): **a store in the cluster, in another namespace, must be listed**, for example
`allowedS3Endpoints: ["http://minio.storage.svc:9000"]`, or the Suite says that the host is a name that a team may not use here, and the
operator makes no request (action may be needed on upgrade for a Suite that names such a store). The `SuitePlatform` shows the condition
`S3EndpointsOpen` while a Suite uses an external S3 service (AWS included): **platform admins, set the list**, with the services that your
Suites use, and the condition goes.

**What the operator tells a team, and what it asks.** An endpoint that is not covered by a list is a host that a team wrote: whatever the
network or the service answered (a refused connection, a certificate, an HTTP status, a missing bucket), the team reads one text, *the
service cannot be reached, or the bucket is not there*. For an endpoint that the list names, the text is one of four classes (*the service
did not answer in time*, *the certificate of the service is not accepted*, *the service refused the credentials or the request*, *the
service cannot be reached*), and a missing bucket is said. Never a host, an address, a port or a raw error: they go to the log of the
operator, cut short. The operator keeps an answer for a minute for a bucket, a Secret and an endpoint (a failure of a bucket is asked again after 1 to 15 minutes), remembers at most 64 answers per
namespace of the Suite that asks and 1024 in all (a team that varies the names evicts its own answers first), spends at most twelve seconds of a pass on probes, and starts a check of a team only with six seconds left (what
is not asked is pending, not a failure), gives up on a probe after five seconds, with two seconds for each step of the connection, and a
write to a Secret within the minute shows the last answer, without making the condition of a Suite that works go away.
Limits on what a team writes: a bucket of the backups has the name of an S3 bucket, a bucket of the external object storage has at most 255
characters, `destinationPath` is at most 1024 characters, an endpoint at most 2048, and an endpoint holds no user name or password.

**External PostgreSQL, Valkey and OpenSearch.** The condition of a check that fails says one thing for the component, whatever the cause
(`postgresql: cannot connect to the external service (the detail is in the operator log)`, and the same for `valkey` and `opensearch`; the
Keycloak database of the platform says it in the same words): never the host, the port, the user or the text of the error, which go to the
log of the operator, cut at 512 characters. These three checks dial under the guard below too, so an external service on the loopback or on
a link-local address is refused (**action may be needed**: a Suite whose external PostgreSQL, Valkey or OpenSearch is on such an address
stops being ready; give it an address of the network). Their TLS and their credentials are as in `v0.10`.

**Action may be needed on these checks** (`v0.11`):
- The endpoint of an external OpenSearch is the address of a server: `https://host[:port]`, with no path, no query, no fragment and **no
  user name or password** (`v0.10` replaced them without saying; now the Suite stops being ready until they are removed: the credentials
  are the ones of `credentialsSecretRef`). A path prefix is no longer possible.
- The endpoint of an external object storage holds no user name or password either (`v0.10` dropped them without saying; now the Suite
  says so until they are removed: the credentials are the ones of `credentialsSecretRef`).
- The user name, the password and the database name of an external PostgreSQL, and the user name and the password of a Valkey, hold no line
  break and no NUL: the check refuses them, with no request, and the condition says the usual text. A Valkey that has a password is first sent a fixed
  `PING`, and gets its `AUTH` only when it answers as a Redis does (`+PONG`, or `-NOAUTH`, `-WRONGPASS`, `-ERR` or `-NOPERM`): a service that does not is a failed check,
  and no credential was sent to it.
- The name of an external PostgreSQL, Valkey or OpenSearch must have a domain, and a name of the cluster (`service.namespace.svc`,
  `service.namespace`) must be in the namespace of the Suite. A short name such as `pg` did resolve in `v0.10` (in the namespace of the
  operator, which is not where your service is): write `pg.<namespace of the Suite>.svc` (or its address) instead.
- The rule on the names and the wait after a failure apply to what a Suite writes. The defaults that the platform writes keep the name
  resolution of `v0.10` and are not put off; but **plain HTTP for an OpenSearch is refused for them too** (https only), and so is a
  redirect.
- What a server of a team sends is read up to a limit, and what goes over it is a failure: a line of 512 bytes for a Valkey, 64 KiB for a
  message of a PostgreSQL and 1 MiB for a whole login, 256 KiB for the body of an answer of an S3 service and 64 KiB for its headers.
- The checks of an S3 service that a Suite writes (the external object storage and the keys of the backups) are under the same wait and the
  same budget, keyed on the namespace, the endpoint (scheme, host and port, not its path), the access key ID and the bucket, whatever the region
  or the Secret. A wait gives no answer and no success: a bucket that failed says what it said at the failure (with no list, no time), and one that waits for
  the budget of the namespace is pending and says when it is asked again. The probes of a team make one try, not ten. A bucket that is not there yet counts as a failed check:
  **create the bucket before the Suite**, or expect a wait of 1 to 15 minutes
  (a namespace learns of at most 40 buckets that are not there an hour; past it its S3 checks wait, and its PostgreSQL, Valkey and OpenSearch
  checks do not; a bucket that answered is not stopped by it). A team that created its bucket after the Suite and is stuck in
  the wait is not helped by editing its Suite: the wait belongs to the key (the namespace, the endpoint without its path, the access key ID
  and the bucket), so an edit of anything else, the Secret included, leaves it; only a success of that very key, or a change of one of those
  four, starts again (a new bucket name is a new key, and it is counted in the budget of the namespace). The wait is in the memory of the
  operator, so restarting its pod clears every wait; the budget of 20 failed checks an hour comes back too. A bucket that is not there is a failure
  that is charged, with a list or not, and it does not earn the exemption of the targets that answered (only an existing bucket does); with
  no list the answer must also be that of an S3 service (`x-amz-request-id` or `x-amz-bucket-region`).
- A check that is put off (the namespace has used its time, a worker is at another check of the namespace, the pass is out of time) keeps
  the last good answer that it had to the same credentials and settings, for up to thirty minutes: a Suite that runs does not go to not ready
  (`Available` stays as it was) because of it. A check that has no such answer, a new key or a changed Secret, is pending until it is asked,
  which can take a pass or two (**action may be needed**: a Suite whose Secret of an external service is changed, or that is new, may flap
  `Available` once; a restart of the operator puts every check back in that state, and the Suites of one namespace are asked one at a time).
  The object storage does the same with the last answer of a bucket for the same Secret, at most ten minutes old, **whatever it was**: a
  bucket that was not there or a failure is shown again as it was said (with a list of services, a namespace that has used its time shows "does
  not exist" for such a bucket and not "pending").
- **Known residual of `v0.11`**: a Suite whose services work but answer slowly (about 2 to 3 seconds a check) and that has nine or more
  checks may never get ready, because a pass starts only the calls that fit in its twelve seconds and the delay between passes grows beyond the
  minute for which a good answer is kept. Make the services answer faster, or ask for fewer checks; the fix is planned for `v0.12`.
- The checks of the services that a Suite names may take at most **600 seconds of the workers an hour for a namespace** (the real time of
  each call). A namespace that has used it is not asked for anything until it has leaked: its Suites keep their state, no Secret is written
  or removed, and the condition says "not asked again before this time; next check at". An honest namespace never reaches it (four Suites
  whose services all take eleven seconds, asked every ten minutes, use 288 seconds). A PostgreSQL, a Valkey or an OpenSearch that answered
  well is not asked again for a minute with the same credentials and settings; a changed Secret is asked at once.
- The Suites are reconciled by four workers and the platforms by two (one each before): a service that answers slowly holds one of them
  for the time of the pass at most, and a Suite whose checks are cut again and again is asked again after a delay that doubles to five minutes.
- An OpenSearch that answers with a redirect (a 3xx) fails the check: the redirect is not followed. An external OpenSearch takes the port
  of its endpoint, and a PostgreSQL or a Valkey the port that the team writes.
- A check that failed is asked again after a minute, then two, four, eight and fifteen at most, per target (host, port and user), whatever
  you edit: after a fix, the Suite keeps saying *cannot connect to the external service* until then, and the condition says when: *next
  check at 14:32 UTC*. A namespace has at most twenty failed checks an hour, all targets together (ten for the targets that did not answer in
  the hour, ten more for the failures of those whose last result is an answer); past them the checks of the namespace wait. A PostgreSQL target is a host, a port, a user and a
  database. A check that is under way for another Suite of the namespace is asked again soon. The wait is in the memory of the
  operator and starts again with its restart. What the platform writes as a default is not put off.
- The records `status.backup` and `status.keycloakBackup` gain two optional fields, `credentialsSecretName` and `retentionPolicy`: no action.
- The retention of the backups (`retentionPolicy`) is at most 16 characters in the spec, as the record of the status (new in `v0.11`) is: a
  longer one that was accepted before is refused when it is next changed.
- In new backup settings the bucket is written in **lower case** (`s3://Acme-Backups` is refused): S3 names have no upper-case letter,
  and the service and the plugin of the backups would read two names. A database that backs up to such a name keeps it.
- **Known residual of `v0.11`**: the S3 list does not cover these checks, and `allow-operator` admits the operator to the pods of every
  Suite namespace, so a team can aim them at the address of a pod or a Service of another team. What the operator sends is one `GET /`
  over https (a redirect is not followed), a Redis `AUTH` and `PING`, or a PostgreSQL login, and what the team reads is one fixed text,
  after a failure at most once every one to fifteen minutes for a target. It can name the address, or a name that it controls (an
  `ExternalName` Service, a public record), and for PostgreSQL and Valkey a port of its choice. The list of the hosts and the ports of
  the policy come in `v0.12`.

**What the operator never calls.** The loopback, the link-local addresses (the metadata service of the cloud, the WireServer of Azure),
the multicast addresses, and an IPv6 address that carries one of them (NAT64 `64:ff9b::/96`, the NAT64 prefix of local use
`64:ff9b:1::/48`, `::a.b.c.d`, `::ffff:0:a.b.c.d`, 6to4 `2002::/16`), whatever name resolves to them. **It does not call by itself the pod
network, the service network, or the other private addresses**: a team can aim it at a service of the cluster; set `allowedS3Endpoints` to
keep teams off them from the S3 checks (**the list does not cover the checks of an external PostgreSQL, Valkey or OpenSearch, which dial the
host that a team writes under the guard above only**: with the policy `allow-operator`, which admits the operator to every port of the pods of
a Suite namespace, a team can aim them at a pod of another team; this is a known residual of `v0.11`, closed in `v0.12` with a list for
these hosts and the ports of the policy). **Behind a cluster-wide egress proxy** (`HTTPS_PROXY` in the Deployment of the operator, which OLM sets from the
cluster `Proxy`) the operator checks the name that a team wrote before it sends the request, but the proxy then makes the connection, and a
name that changes its address between the two (a DNS rebinding with a zero TTL) is only stopped by the proxy: **the proxy must refuse the
addresses that you do not want a team to reach**, for the services of `NO_PROXY` too, which the operator dials itself under its own guard.
The address of the proxy is the only one that the operator dials without checking it, and it comes from the environment of the operator,
never from a `Suite`, a `SuitePlatform` or a Secret. The Keycloak database of the platform is written by the cluster admin and is not
concerned by the list.

The customer creates the bucket and its key, one per database; the operator does not create buckets in `v0.11` (creation by the
operator, with a driver per provider, is planned for `v0.12`). Providers differ in what they offer:

| Provider | A key limited to one bucket | Notes |
|---|---|---|
| AWS S3 | an IAM user and the policy above | the quota of buckets per account is 100 by default |
| MinIO | a user and a policy per bucket (`mc admin`) | |
| Ceph RGW, ODF (NooBaa) | a user, or a bucket claim, per bucket | with ODF an `ObjectBucketClaim` gives both |
| Scaleway, OVH and other S3 services | per service: check that a key can be limited to a bucket | a key for the whole project defeats the point |

**A database that backs up under a prefix today** (a destination with a path, which the operator completed with `<namespace>/<name>`
for a Suite, or with the name of the platform for the Keycloak database, before `v0.11`) keeps running and keeps writing there, and is
never moved or refused by this upgrade, as long as its settings give the same destination. The operator finds it from the `ObjectStore`
that it made, and records it in the status. Its `Suite` (or `SuitePlatform`) has the condition `BackupBucketShared`, `True`, reason
`BackupPrefix`, until its backups are moved. If its `ObjectStore` is deleted while it runs, the operator makes it again at the old path
from that record. Settings that the operator cannot read leave the `ObjectStore` that runs as it is. Moving the backups:

1. create a bucket and a key limited to it, and the Secret of that key in the namespace of the Suite (the platform namespace
   for Keycloak);
2. copy the tree of the old prefix to the new bucket, with the tool of your service (`aws s3 sync`, `mc mirror`), under the same
   keys. For a Suite, `s3://old-bucket/<prefix>/<namespace>/<name>/` goes to `s3://new-bucket/`, so that the folder of the
   cluster is at `s3://new-bucket/<name>-postgresql/`. For the Keycloak database, `s3://old-bucket/<prefix>/<platform>/` goes
   to `s3://new-bucket/`, and the folder is `<platform>-keycloak-db/`. Check that both trees list the same objects;
3. change `destinationPath` to `s3://new-bucket` and `credentialsSecretRef` to the new Secret. The operator opens the bucket with the new
   key, then updates the same `ObjectStore`, and the WAL archive goes to the new bucket from there;
4. run the copy of step 2 again: the WAL that was archived to the old tree between the first copy and step 3 is only there, and a
   restore cannot replay past a gap;
5. take a backup (`kubectl cnpg backup <suite>-postgresql --method plugin --plugin-name barman-cloud.cloudnative-pg.io`, or a
   `Backup` object with `method: plugin`) and wait until it completes: a restore needs a base backup in the bucket that it reads;
6. when that backup has completed and a restore from the new bucket is tested, delete the old tree and the old key. A bucket that nobody
   uses any more is not one that is empty: the operator cannot see what is left in it, so delete the tree before another database gets
   a key to that bucket.

With the settings, the operator creates an `ObjectStore` named `<suite>-postgresql-backup` in the
namespace of the `Suite` and the plugin on the cluster: the WAL is archived to the bucket. Taking the
settings away removes the `ObjectStore` and the plugin. Scheduled base backups and a restore are not
managed by the operator in `v0.10`, except the backup before an upgrade.

**Where to look for the backups.** With the Barman Cloud plugin, the CloudNativePG `Cluster` does not fill
`status.firstRecoverabilityPoint` and `status.lastSuccessfulBackup`: they stay empty, as on the OpenShift lab with
plugin `v0.16.0`, whatever the backups. Read the `ObjectStore` of the `Suite` instead, `kubectl -n <namespace> get
objectstore <suite>-postgresql-backup -o yaml`, where `status.serverRecoveryWindow` has the first recoverability
point and the last successful backup of each cluster, and the `Backup` objects (`kubectl -n <namespace> get
backups.postgresql.cnpg.io`). The operator itself reads neither field of the `Cluster`: the backup before an
upgrade is the `Backup` that it creates, judged by its `status.phase` and by its creation time (a completed one
protects an upgrade that starts within 24 hours).

**Back up the key of Messages with its database.** Messages encrypts some fields of its database (the DKIM private keys
of the mail domains, the settings of the channels) with its salt key: the key `salt-key` of the Secret `<name>-generated`
(`messages-generated` for a `Suite`). The key is not in the database, nor in any backup that the operator makes: a restored
database without it cannot read these fields. The Secret belongs to the `Messages` resource and goes with it, when the
`Messages` is deleted, when a `Suite` stops running Messages, and when the `Suite` is deleted, **even with
`deletionPolicy: Retain`**, which keeps the database. A new `Messages` makes a new key, which cannot read what the old one
encrypted. Back the Secret up when you set up the backups of the database, and keep the copy as you keep them, as a secret:
mode 600, on an encrypted disk or in the backup store, never in a shared folder, never in Git or in a ticket. Write it
straight to a file that only you can read, without its owner and its server fields, and never print it on the terminal
(no `-o yaml` or `-o json` to the screen, no `echo` of the key):

```sh
(umask 077 && kubectl -n <namespace> get secret messages-generated -o json \
  | jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, labels: .metadata.labels}}' \
  > messages-generated.json)
```

The `umask` in the subshell makes a new file mode 600 from its creation, and does not change your shell. A file that
already exists keeps its mode: write to a new file, or run `chmod 600` on the old one first. Check the mode with
`ls -l messages-generated.json` (`-rw-------`), never with `cat`.

The key is written once and never rotated, so one copy serves as long as that Messages. From `v0.11` a `Messages` takes a
Secret of generated keys only when it controls it, or on the two halves of a restore, which only a namespace admin who may
write Secrets and the `Messages` can set (the roles of the teams grant no verb on Secrets):

1. **Put the copy back, with no owner.** If a `Messages` of that name runs with a new key, first delete it with
   `kubectl -n <namespace> delete messages <name> --cascade=orphan` (its `Suite` creates it again): its Secret is left with
   no owner. Then `kubectl -n <namespace> replace -f messages-generated.json` (or `create -f` when there is no Secret of
   that name). Use `create` or `replace`, not `kubectl apply`: a client-side apply copies the whole Secret, key included,
   into the annotation `kubectl.kubernetes.io/last-applied-configuration`, where anyone who can read the metadata of the
   Secret reads the key; if you must apply, use `kubectl apply --server-side`.
2. **The `Messages` waits.** It shows `Degraded`, reason `PolicyRefused`: the Secret is not its own. Nothing is applied in
   the meantime.
3. **Name each half to the other**, by UID (`<name>` is `messages` for a `Suite`):

   ```sh
   UID_M=$(kubectl -n <namespace> get messages <name> -o jsonpath='{.metadata.uid}')
   kubectl -n <namespace> annotate secret <name>-generated lasuite.startx.fr/generated-for="$UID_M"
   UID_S=$(kubectl -n <namespace> get secret <name>-generated -o jsonpath='{.metadata.uid}')
   kubectl -n <namespace> annotate messages <name> lasuite.startx.fr/adopt-generated="$UID_S"
   ```

4. The operator takes the Secret (the `Messages` becomes its controller) and removes both annotations. Restart the pods of
   Messages, which read the key when they start
   (`kubectl -n <namespace> rollout restart deployment -l lasuite.startx.fr/app=Messages.<namespace>.<name>`; past 63
   characters the label value is shortened with a hash: read it on a Deployment of Messages).

**A Secret restored by the procedure of `v0.10`** (no owner, used as found) stops its Messages at the upgrade to `v0.11`
(`PolicyRefused`): set the two annotations of step 3 once after the upgrade.

What a new key encrypted in between cannot be read with the old one. **The Secret that a `Messages` takes is controlled by it
and goes with it** when the `Messages` is deleted with the default cascade: keep the copy, and delete a `Messages` only with
`--cascade=orphan` ([deleting](deploying-apps.md#deleting)). Docs, Drive and the file scanner never take a Secret of
generated keys that they do not control: delete it, and new keys are generated (their keys sign sessions and tokens: the users
log in again, no data is lost).

## Upgrading the operator to v0.11: Keycloak over HTTPS on OpenShift

On OpenShift the first pass of `v0.11` makes the certificate of the managed Keycloak and moves its URL for the operator and the apps to
HTTPS (see [Keycloak over HTTPS inside the cluster](identity.md#keycloak-over-https-inside-the-cluster-openshift)). Expect two short
restarts of Keycloak, then one restart of each app. It needs the Red Hat build of Keycloak 26.6 or later ([compatibility](../compatibility.md)).
The operator needs the cluster-wide reads that the manager role now has (`networks.config.openshift.io` named `cluster`,
`ingresscontrollers.operator.openshift.io` named `default`, `nodes`); the tenant role gains nothing. The NetworkPolicy that the operator
writes for Keycloak opens the HTTPS port to the same peers as the HTTP port, and its management port to `openshift-monitoring` and
`openshift-user-workload-monitoring`.

**The second restart, which closes the HTTP port, waits for the Suites.** The platform closes the port only once every Suite that signs in
through its Keycloak has apps that run with the URL and the CA of HTTPS. A Suite that does not move (its realm is in conflict, an app does
not roll out, a CA is refused) keeps the port open **with no time limit**, and the `SuitePlatform` shows the condition `HTTPCloseBlocked` that
names it, with `IdentityReady` still `True`. Fix that Suite (its `IdentityReady` condition says what), or delete it if it is no longer used;
there is no way to force the closure, and one Suite of one team is enough to hold it for the whole platform: deleting that Suite
unblocks it, withdrawing its enrolment does not. This is a known limit of `v0.11`: until then HTTP stays open for every Suite, the
condition `KeycloakOverHTTP` stays, and the real ProConnect provider is not connected. The cluster admin deletes the Suite that
`HTTPCloseBlocked` names, or has its team fix it; an override is planned for `v0.12`. Once it is closed, it stays closed, whatever Suite comes later.

**What the operator cannot see moves before the closure, not at it.** From the moment the platform records `https` (not at the closure), the
operator writes the HTTPS URL and the `ca.crt` in every connection Secret of the Suite: the oidc Secrets of the apps, the Secrets of
`spec.identity.extraClients`, and the identity-sync Secret of Messages. An application that you installed by hand and that reads one of them
(`envFrom` or a mount) gets the new URL at its next restart, which can be days before the port is closed, and it fails unless it trusts the
CA that it now finds in `ca.crt`. A standalone Docs, Drive or Messages resource with no `Suite`, and an oidc Secret that you wrote, keeps
`http://<platform>-keycloak-service:8080` and **stops working when the port is closed**. Before you upgrade, give each of them the HTTPS URL
(`https://<platform>-keycloak-serving.<namespace>.svc:8443`) and the CA that signs it (`ca.crt` of the Secret), or have them reach Keycloak by
its public URL. Nothing in the operator warns you about them: `HTTPCloseBlocked` names only the Suites.

**The TLS verification of the OIDC calls of the apps** cannot be turned off through their values from `v0.11` (the lists of allowed values,
ADR-0029), while the cluster admin controls the release repositories and their signatures. It does not cover an oidc Secret that a team
writes, the apps that reach a managed Keycloak over HTTP, or a namespace admin who edits the workloads: see
[TLS verification of the OIDC calls](identity.md#known-limitations).

**Action may be needed** (read before you upgrade the operator to `v0.11` on OpenShift):
1. **Red Hat build of Keycloak 26.6.10 or later** (`rhbk-operator.v26.6.10-opr.1`; the earlier releases carry CVE-2026-114461 and
   CVE-2026-127227, see the [compatibility matrix](../compatibility.md)). The operator does not read the version or the schema of the Keycloak resource that it
   applies, and an older CRD drops, without an error, the fields that it does not have (`additionalOptions`, `hostname.strict`,
   `networkPolicy`): Keycloak would then trust every forwarded client address and the management port would keep its default policy.
2. **Enrol the namespaces first** (see above). A `Suite` in a namespace that is not enrolled never moves: it holds the HTTP port open with no
   time limit (`HTTPCloseBlocked` names it; withdrawing the enrolment does not unblock it, deleting the `Suite` does). The most likely cause
   of a `Suite` that blocks on an upgrade is this one, before a realm in conflict, an app that does not roll out, or a CA that is refused.
3. **Hand-installed consumers** of a connection Secret (above).
4. **`additionalOptions` of the Keycloak resource is the operator's.** The operator applies the whole list (`proxy-trusted-addresses`) with
   force: an entry that you added by hand to the resource (a log level, a cache option) is replaced at the upgrade. Set the trusted
   addresses with `spec.identity.keycloak.trustedProxies`, the supported way.
5. **The hostname of Keycloak must be a DNS name in lower case.** The API now validates `spec.identity.keycloak.hostname` (no scheme, port,
   path or upper case): a `SuitePlatform` whose hostname has an upper-case letter is refused at its next update, until you write it in lower
   case. Likewise a range of `spec.identity.keycloak.trustedProxies` of fewer than 8 bits (IPv4) or 32 bits (IPv6) is refused.
6. **A `ca.crt` in an oidc Secret that you wrote is not mounted** (`v0.10` ignored it, and so does `v0.11`). The apps mount it as the only CA of
   their pods only when the operator wrote the Secret: in `v0.11.0`, when it carried the labels of the operator; from `v0.11.1`, when it is
   the Secret that the Suite controls for that app and its `ca.crt` is, byte for byte, the bundle of the platform, at render time (see
   the [known limit](identity.md) for running pods). For an external Keycloak whose CA is private, put the CA in the trust bundle of
   the cluster (`network.tls.trustedCASecretRef`). **The upgrade to `v0.11.1` rolls every app that has an oidc connection once**, of a `Suite` or
   standalone: the hash of the pod templates now holds the UID of the oidc Secret.
7. **Two restarts of Keycloak and one rollout of each app**, then the migration and `createsuperuser` Jobs run again at the first rollout.
   Later, the oidc Secrets change again whenever the CA bundle that OpenShift injects, or the CA of the service certificates, changes (an
   OpenShift update, for instance): **every app of every `Suite` of the platform rolls at once**, with no turn between the Suites.
8. **The decided residual**: one `Suite` that does not move holds the HTTP port open for the whole platform (above).
9. **A downgrade of the operator to `v0.10`** applies `httpEnabled: true` again, and cannot write the status of the `SuitePlatform` (the API
   refuses the status that it sends without `identityTransport`, so its reconcile fails): do not downgrade after `https` is recorded.

**External Keycloak: a redirect is an error.** The operator does not follow a redirect of the Admin API of a Keycloak that you run (the
`Authorization` header and the password would follow it, possibly to HTTP). A URL that answers `301`, `302` or `307`, an HTTP address that
redirects to HTTPS or an address with a missing path, worked with `v0.10`: from `v0.11` every call fails with `a redirect is not followed`
in `IdentityReady`. Give the final URL in `spec.identity.keycloak.external.url`.

**Before HTTPS is recorded.** The first pass of `v0.11` is the first time that HTTPS is tried on the cluster: it changes the certificate, the
hostname settings, `additionalOptions`, the policy of the network and the Route (edge to re-encrypt) in one apply, and keeps applying them
while the transport is not recorded; nothing in the operator reverts it. If Keycloak does not come up (it crash-loops on a bad
`trustedProxies`, the Keycloak operator refuses the resource, the Route is wrong), `IdentityReady` says `Keycloak has errors` or what it
waits for: read the `status` of the Keycloak resource `<platform>-keycloak`, its pods and the Route `<platform>-keycloak`, and fix the cause.
Rolling back to `v0.10` is possible only **until** `status.identityTransport` is set on the `SuitePlatform`: after that it opens the HTTP
port again and cannot write the status (see 9).

**What the probe needs.** HTTPS is recorded only when the Route `<platform>-keycloak` re-encrypts to the Service of the certificate and the router has admitted it for the public host (`IdentityReady` says `has not admitted the Route` when another Route has the host), and when the operator pod can fetch
`https://<hostname>/realms/master/.well-known/openid-configuration` through the router: the operator namespace needs egress, DNS for the
public host (a split horizon that does not answer there, or a private router address that the pod does not reach, fails for ever) and a
route to the router from the pod (a hairpin). The probe honours `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` of the operator, as OLM sets them
cluster-wide: add the public host of Keycloak to `NO_PROXY`, or the probe goes through a proxy whose CA it does not trust. While it fails,
Keycloak runs with TLS and its HTTP port, the apps stay on HTTP, and `IdentityReady` says why in a note (`True`, with
`waiting for the Route of Keycloak to answer`); `HTTPCloseBlocked` is not set, since no `Suite` blocks. A `Suite` made while this happens
can write its first oidc Secrets with the HTTP URL before the platform records `https`; its next pass rewrites them.

**Client addresses.** Keycloak trusts the forwarded client address only from the routers, which the operator reads from the cluster; when it
cannot, it trusts the loopback alone and says so in `IdentityReady` (set `spec.identity.keycloak.trustedProxies`). With routers in pods, a
pod of the cluster can forge the client address that Keycloak records.

## Upgrading the operator to v0.11: NetworkPolicies

Two changes of the NetworkPolicies of the operator, both on the `SuitePlatform` (`spec.network.policies`):

- **Name the namespace of CloudNativePG** in `cloudNativePGNamespace` (and the one of the OpenSearch operator in
  `openSearchOperatorNamespace`). Until you do, the peer stays open to a pod with the label of the operator from any
  namespace, as in `v0.10`, and the `SuitePlatform` shows the condition `CloudNativePGNamespaceNotSet`. Read the
  namespace from an object that only the cluster admin or OLM writes, never from the pods (any pod can carry the
  label of the operator): the namespace of its webhook,
  `kubectl get validatingwebhookconfigurations -o json | jq -r '.items[].webhooks[] | select((.name | test("cnpg")) or (.clientConfig.service.name // "" | test("cnpg|cloudnative"))) | .clientConfig.service.namespace' | sort -u`
  (the same with `opensearch` for the OpenSearch operator). Under OLM, the CSV that is not a copy gives the same
  answer: `kubectl get csv -A -l '!olm.copiedFrom' | grep -i cloudnative`; if it lists the operator in more than one
  namespace, trust the webhook, because a namespace admin can create a CSV of their own. A wrong name cuts the
  operator off from the PostgreSQL pods without a visible error on the apps, so check the namespace before you set
  it. See
  [Network policies](network-policies.md#in-a-suite-namespace).
- **Egress policy**: every `Suite` namespace gets `<suite>-egress-no-metadata`, and the platform namespace
  `<platform>-platform-egress-no-metadata`, which allow everything except the cloud metadata addresses. A namespace
  that already has an egress policy of its own does not get it, and the `Suite` (or the `SuitePlatform`, for its
  namespace) shows `EgressPolicyByAdmin`. If the policy is refused (an admission policy), the object shows
  `EgressPolicyApplied` `False`: read its message, the block may not be in force there. Set `egressNoMetadata: false`
  to turn it off. **On Cilium** (documented, not tested), with its default `policy-cidr-match-mode` the pods are
  expected to lose the API server (an `ipBlock` of `0.0.0.0/0` does not match it): set `policy-cidr-match-mode: nodes`
  where the control plane runs on the cluster's nodes, or `egressNoMetadata: false`, which is the only way out that does
  not depend on the CNI mode, before the upgrade.

## Upgrading the operator to v0.11: the inputs of the apps of a Suite

From `v0.11`, every input of an app of a `Suite` that decides what its pods reach or who administers them comes from the
`Suite` only: every field of the spec of the app resource except `spec.values`
([created by a Suite](deploying-apps.md#created-by-a-suite)). **Action may be needed** where a team changed an app
resource of a `Suite` by hand.

- **At the upgrade**, the `Suite` records in `status.createdApps` each app resource that it controls and whose owned
  fields all equal what it computes: in the normal case every app, on the first pass, and nothing rolls. An app resource
  that differs (a field that someone wrote, such as `spec.release`, a chart, another connection, a placement) is not
  recorded and not applied: the `Suite` shows `AppsReady=False`, reason `AppConflict`, with
  *`<Kind> <name> differs from what the Suite writes in <fields>`*, and the app keeps running what it ran. Look for it
  with
  `kubectl get suites -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}: {.status.conditions[?(@.type=="AppsReady")].message}{"\n"}{end}'`.
  Fix it by removing or putting back the fields that it names (`kubectl edit`), or by deleting the app resource with
  `kubectl -n <namespace> delete <kind>/<name> --cascade=orphan` so that the `Suite` creates its own; **never delete a
  `Messages` with the default cascade** ([deleting](deploying-apps.md#deleting)). The new app does not take the
  `<name>-generated` Secret that the old one left: a new Docs, Drive or file scanner waits until you delete it (new keys
  are generated), a new Messages until a namespace admin sets the two annotations of the restore
  ([backups of the databases](#backups-of-the-databases)); do it for Messages, whose salt key is in it.
- **An app that the `Suite` has not written for its current spec at the upgrade** (the `Suite` was changed, and `v0.10`
  had not applied it yet) differs from what `v0.11` computes, and is an `AppConflict` like any other: the operator cannot
  tell that the `Suite` wrote it. Apply the change of the `Suite` with `v0.10` before the upgrade (wait for
  `status.observedGeneration` to equal `metadata.generation` and `AppsReady=True`), or take the exit above.
- **Replicas in `spec.values`** of an app of a `Suite` (`backend.replicas`, `app.replicaCount`...) are no longer applied:
  the app runs the replicas of the `Suite` and `Supported` names the values that it skipped. Move them to
  `spec.apps.<app>.values` of the `Suite` before the upgrade.
- **Messages takes only the values of the list of the operator** (user decision of 2026-12-20), in
  `spec.apps.messages.values` of the `Suite` and in `spec.values` alike, whatever its release: the replicas, the
  concurrency of the workers, the resources (CPU up to 64, memory up to 256Gi), the PodDisruptionBudgets and a few bounds
  ([created by a Suite](deploying-apps.md#created-by-a-suite)). Any other value stops Messages (`PolicyRefused`, the paths
  named), nothing is applied, and what runs is not touched. The one exception, in the values of the `Suite` only:
  `pymta.tls.enabled` and `pymta.tls.existingSecret`, which must name a Secret of type `kubernetes.io/tls` with `tls.crt`
  and `tls.key` only, not made by the operator. Before the upgrade, read the values of each Messages
  (`kubectl get messages -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}: {.spec.suiteValues} {.spec.values}{"\n"}{end}'`)
  and plan to move what is off the list into fields of the `Suite` (the relay, inbound mail, the technical domain below).
- **The technical domain of Messages becomes a field** (user decision of 2026-12-20): `spec.apps.messages.technicalDomain`
  of the `Suite` (`spec.technicalDomain` of a `Messages`), a DNS name, replaces `config.technicalDomain` in the values.
  The CRD of `v0.10` drops a field that it does not know, so the value moves **after** the upgrade, in this order:
  1. Upgrade the operator. A `Suite` whose `spec.apps.messages.values` still holds `config.technicalDomain` has its
     Messages refused (`PolicyRefused`, naming the path): nothing is applied, and the Messages that runs keeps running,
     neither uninstalled nor scaled down.
  2. **Wait** until the Messages shows `Degraded`, reason `PolicyRefused`, naming `config.technicalDomain`
     (`kubectl -n <namespace> get messages messages -o jsonpath='{.status.conditions[?(@.type=="Degraded")].message}'`), or
     until the `Suite` has recorded it (`kubectl -n <namespace> get suite <suite> -o jsonpath='{.status.createdApps.messages}'`
     prints a UID). Moving the value before that makes the Messages differ from what the `Suite` writes before it is
     recorded: an `AppConflict`, whose only exit is a delete with `--cascade=orphan` and the two annotations of the restore.
     Then move the value, in one edit:

     ```sh
     DOMAIN=$(kubectl -n <namespace> get suite <suite> -o jsonpath='{.spec.apps.messages.values.config.technicalDomain}')
     kubectl -n <namespace> patch suite <suite> --type=json -p "[
       {\"op\":\"add\",\"path\":\"/spec/apps/messages/technicalDomain\",\"value\":\"$DOMAIN\"},
       {\"op\":\"remove\",\"path\":\"/spec/apps/messages/values/config/technicalDomain\"}]"
     ```

     An empty `config` that is left is accepted. When the platform has `allowedDomains`, the technical domain must be
     inside them: otherwise the whole `Suite` is refused (`DomainNotAllowed`) once the field is set; check it first.
     A `Suite` kept in Git (Argo CD, a file applied by a pipeline) changes in its source, in the same order: a patch of the
     live object alone is reverted by the next sync.
  3. The `Suite` writes the field on its Messages, and Messages is applied again with the same domain.
- **`null`, a scalar or a list in `spec.values` where `spec.apps.<app>.values` of the `Suite` holds a map**
  (`backend: null`) stops the app (`PolicyRefused`): set the keys under it instead.
- **The list of `2027.1.0-alpha.13` on an app of a `Suite` whose release has none** (Docs, Drive and the file scanner on
  `2027.1.0-alpha.1` to `alpha.12`; user decision of 2026-12-20): the operator holds the lists of `alpha.13` and applies
  them to these apps, on `spec.apps.<app>.values` of the `Suite` and on `spec.values` alike. The lists hold the replicas,
  the PodDisruptionBudgets, the resources and, for the file scanner, the three `AlertEncrypted*` options; any other value
  stops the app (`PolicyRefused`, the paths named, nothing applied). Replicas in `spec.values` are dropped, not refused (they
  come from the `Suite`), outside lists. A release that has its own list keeps it, and drops what it does not allow. The
  lists serve the charts that `alpha.1` to `alpha.12` pin only, by their digest: a release without a list that pins another
  chart is refused. Apps of `v0.10` on these releases had no such limit: a value such as `malwareDetection.fileScanner.jwtIssuer`,
  which the charts put raw inside a JSON variable that Kubernetes expands, could reach the scanner and the secrets of the
  app. Before the upgrade, read the values of each app of each `Suite`, the `Suite`'s and the app's
  (`kubectl get docs,drives,filescanners -A -o jsonpath='{range .items[*]}{.kind} {.metadata.namespace}/{.metadata.name}: {.spec.suiteValues} {.spec.values}{"\n"}{end}'`),
  and move what is off the list away, or move the `Suite` to `alpha.15` after the upgrade (`alpha.13` and `alpha.14` have
  the same lists; `alpha.14` carries the Docs backend with the fix of GHSA-j526-gmx6-hcrv, and `alpha.15` also pins the
  images of Docs by digest).
- **An empty map (`{}`) that sets nothing passes every list** (the built-in lists, the list of a release, the list of
  Messages; on `spec.apps.<app>.values` of the `Suite` and on `spec.values`): an empty map where the values of the chart or
  of the release hold a map at that path, at any depth (`backend: {envVars: {}}`, a leftover of an edit), is no value and is
  dropped; so is an empty map of `spec.values` where `spec.apps.<app>.values` of the `Suite` holds a map (from `v0.11.1`; in
  `v0.11.0` it is refused or dropped by the list). Anywhere else it is a value and goes through the list, even above a listed path: the built-in lists and the list
  of Messages refuse it (`PolicyRefused`; Messages from `v0.11.0`), the list of a release drops it (`ValueNotAllowed`). Over a
  list or a scalar it would replace it, and where nothing is set it adds a key. A map with a key is never dropped, and `[]` and `null` under a key off the list are still
  refused. A refusal names the field it comes from: `spec.apps.drive.values of the Suite: backend.envVars`.
- **A bucket of the object storage in upper case is refused** (from `v0.11.1`): `bucket.<app>` in the settings of an external
  object storage is refused before any call, with *`settings bucket.<app> must be written in lower case`*, as the bucket of the
  backups already was. On AWS, only old buckets of the region us-east-1 can have upper case; an S3-compatible store with
  relaxed naming (for example Ceph RGW with `rgw_relaxed_s3_bucket_names`) can too, and `v0.11.0` may have used such a
  bucket: such a `Suite` stops at the upgrade until its apps move to a bucket in lower case.
  The backups are not touched: a destination that is already applied keeps its name.
- **An immutable Secret of a `Suite` stops it** (from `v0.11.1`): a Secret that the `Suite` controls and that someone made
  immutable is no longer applied over, as `v0.11.0` did when its data had not changed, except the oidc and identity-sync Secrets,
  which the `Suite` deletes and makes again with no action. The `Suite` is `Degraded`, reason `SecretNotControlled`, until you
  delete that Secret. The keys Secret of the file scanner stops it only when the `Suite` must add a key (a new app that sends
  files to the scanner). Before the upgrade, list them with this read-only command, which prints the names and the flag only:
  `kubectl get secret -n <suite-namespace> -l lasuite.startx.fr/suite=<suite> -o custom-columns=NAME:.metadata.name,IMMUTABLE:.immutable`.
  **Know what a delete does before you run it**; the `Suite` makes the Secret again at its next pass:
  - a connection Secret that holds only what the `Suite` derives (the cache, durable cache, object storage, search and apps
    Secrets, and the second database connection of a role, such as the collaboration database of Docs) comes back with the same
    content, and nothing rolls;
  - the database Secret of a role of a managed PostgreSQL, `<suite>-<role>-database`, holds the role password, which the `Suite`
    generated once: a delete gives a **new password**. CloudNativePG sets it on the role through `passwordSecret`, and the apps that
    use the role roll. Anything else that still uses the old password loses access: a client outside the `Suite`, or a database that
    a `Suite` kept with `deletionPolicy: Retain` for a later `Suite`;
  - the Valkey Secret, `<suite>-valkey-<instance>`, gives a **new password**: Valkey restarts with it (its configuration is hashed
    into its pods) and the apps roll. The `cache` instance has no persistence, so its content goes, sessions included: users sign
    in again. The `durable` instance keeps its data on its volume;
  - the keys Secret of the file scanner, `<suite>-filescanner-keys`, gives **new keys**: the signing key of the scanner and the key
    of each app. The scanner, Docs and Drive roll with them.
- **Standalone apps on a release without a list of allowed values stop** (user decision of 2026-12-20). An app that no
  `Suite` manages is refused (`PolicyRefused`, nothing applied) when its suite release has no `allowedValues` for it:
  Docs, Drive and the file scanner need `2027.1.0-alpha.13` or later, and **a standalone Messages stops being applied
  in every release**. A refused app keeps running what was rendered before, but no change reaches it: before the
  upgrade, list the standalone apps and their release with
  `kubectl get docs,drives,messages,filescanners -A -o custom-columns=KIND:.kind,NAMESPACE:.metadata.namespace,NAME:.metadata.name,CONTROLLER:.metadata.ownerReferences[?(@.controller==true)].kind,VERSION:.spec.version`
  (`<none>` under `CONTROLLER` is standalone), and audit their `spec.values` (`extraVolumes`, `valueFrom`, `envFrom`,
  `existingSecret`): delete an app that mounts or names a Secret that is not its own. **After the upgrade** (`alpha.13`
  needs operator `0.11.0`), move a standalone Docs, Drive or file scanner to `2027.1.0-alpha.15` (`alpha.13` lists the
  same values, but its Docs backend lacks the fix of GHSA-j526-gmx6-hcrv; `alpha.15` also pins the images of Docs by
  digest). A standalone Messages
  moves into a `Suite`, which is a migration: back up its Secret of generated keys
  ([backups of the databases](#backups-of-the-databases)) and, if the standalone was not named `messages`, change
  `metadata.name` in the backup to `messages-generated` (the Messages of a `Suite` is always `messages`); delete it with
  `--cascade=orphan`, enable Messages in the `Suite` (the `Suite` gives it its own connections), and hand it its Secret
  with the two annotations of the restore. Until then the `Suite` shows `AppConflict` if the old `Messages` is still there.
- **A standalone app that names a Secret of the operator** in its connections, its relay or its pymta certificate (a
  connection Secret of a `Suite`, an `extraClients` Secret, a Secret of CloudNativePG) stops (`PolicyRefused`, with the
  field): give it Secrets that you wrote. The check reads those fields, not `spec.values`. A standalone app named like an
  app that a `Suite` of the namespace enables stops as well, whatever its kind, and so does one whose
  `<name>-generated` Secret it does not control.
- **Before the upgrade, list the Secrets of the `Suites` that no `Suite` controls**: `v0.11` neither uses nor takes them over
  (`SecretNotControlled`), except those that a `Suite` released with `deletionPolicy: Retain`:
  `kubectl get secrets -A -l lasuite.startx.fr/suite -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,SUITE:.metadata.labels.lasuite\.startx\.fr/suite,CONTROLLER:.metadata.ownerReferences[?(@.controller==true)].kind`
  (`<none>` under `CONTROLLER`): find who made each one, and delete it unless a deleted `Suite` released it with `Retain`.
- **A Secret that a `Suite` writes or reads and does not control** (made by someone else under the name of a connection
  Secret, of the keys of the file scanner or of a client Secret of the `Suite`) is neither used nor taken over: the
  `Suite` shows `Degraded`, reason `SecretNotControlled`, naming the Secret, does not record its generation as observed,
  and its apps wait; the apps that it no longer enables are still deleted. Delete that Secret. The Secrets that a `Suite`
  released with `deletionPolicy: Retain` (no controller, the label `lasuite.startx.fr/suite` of that `Suite`) are taken
  back by the `Suite` of that name made again, with their whole content replaced ([infrastructure](infrastructure.md)).
- The proof that a `Suite` made an app is its status, which no role of a team may write (the roles of
  `config/rbac/delegation_roles.yaml` grant no verb on a status). A cluster that aggregates a status verb of
  `suites/status` into a role of a team breaks it.

## Upgrading the operator to v0.12: the identity that a Suite leaves

`v0.12` cleans up what the operator made in Keycloak for a `Suite` once the `Suite` no longer uses it (F20, F24;
[identity](identity.md#when-a-suite-leaves-its-realm-f20-f24)). Read before you upgrade:

- **The first pass of each `Suite` records its realm** in `status.managedIdentity`. The operator later acts only on what this
  record names, on the Keycloak that it names. A `Suite` that left the managed identity before `v0.12` has no record: its
  clients are revoked in the realm that its spec names, and that realm is never deleted.
- **A `Suite` that already gives its own clients or provider loses the clients of its old realm** on its first pass: the
  ones that its apps no longer use go at once, the others once the app runs on the Secret of the team. A team that copied
  the client and secret of the operator into its own Secret keeps that client (`ClientsKept`). Check first which apps still
  name a Secret of the operator:
  `kubectl get docs.lasuite.startx.fr,drives.lasuite.startx.fr,messages.lasuite.startx.fr,grists.lasuite.startx.fr -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,OIDC:.spec.connections.oidc.name'`.
  Such an app waits from `v0.12` (`OIDCSecretWaiting`), whatever its kind, and keeps its pods, until the team gives its own Secret.
- **`deletionPolicy: Retain` revokes the clients** of a deleted `Suite` and deletes their Secrets; it keeps the realm and
  its users (user decision B). Before, they stayed. A deletion that Keycloak refuses (403) no longer holds the `Suite`: it
  is released, and an entry in `status.identityResiduals` of the `SuitePlatform` says what is left. Setting `Retain` no
  longer unblocks a deletion, since `Retain` calls Keycloak too.
- **`serviceaccount-messages` and `<suite>-messages-identity-sync` go** (F28): nothing used them. An application that you
  installed by hand and that read that Secret stops working; it has to get its own client. The client goes from every realm
  that the `Suite` names or records on the Keycloak of its platform, its default realm `<namespace>-<name>` included,
  whatever the tag or the UID of that realm (only the client
  tagged with the `Suite` exactly), and a `Suite` of the same name on another cluster that uses this Keycloak loses its unused
  one too. A deleted `Suite` revokes it before it is released. A Secret of it that an earlier operator released holds a dead
  credential once its client is gone (the operator deletes that client in every realm that the `Suite` names on this
  Keycloak, whoever owns the realm: [identity.md](identity.md)): delete it then. A deleted `Suite` whose platform Keycloak
  the operator cannot act on is held until that client is revoked, and switching the management of the realms off, or
  pointing the platform at another Keycloak, stops that revoke for every `Suite` of the platform: list their realms before
  ([the ways out](identity.md#a-deletion-held-on-the-identity-sync-client)).
- **`spec.identity.realm` is at most 255 characters, and the URL of an external Keycloak has no `user:password@`**: the
  API server refuses them from `v0.12` (an object stored before keeps working until it changes), and that URL is at most
  2048 characters. Once `spec.identity.realm` is set, `spec.identity` cannot be removed either. A kept client needs the `issuer` key in the Secret of the team, equal to the issuer of the realm on the
  Keycloak of the platform.
- **Install the CRDs of `v0.12` before its operator**: the whole record of a Suite (`status.managedIdentity`, with
  `verified`) and `status.identityResiduals` (with `identityResidualsDropped`) of a `SuitePlatform` are new in `v0.12` (and the URL of an external Keycloak
  gains its length bound). OLM orders this. With any other install path, the CRDs of `v0.11` would prune those fields without
  a word: the operator writes them with strict field validation, so the API server refuses such a write, and the Suite is held
  (the operator log says to install the CRDs, and names the unknown fields) rather than released with nothing recorded. Every
  status write of a Suite that has a record is refused then, not only the record: its conditions stay as they were until the
  CRDs of `v0.12` are in. An app that a Suite creates then is deleted at once, its record refused, and created again on the
  next pass, until the CRDs of `v0.12` are in. Before a rollback to `v0.11`, export
  `status.managedIdentity` of the Suites and `status.identityResiduals` of the platforms: `v0.11` drops them.
- **A Suite that moved from one realm to another under `v0.11`** records only the realm of its spec at its first pass of
  `v0.12`: the operator never learns the former one, and leaves the clients of the Suite there. Revoke them by hand
  ([identity.md](identity.md#cleaning-up-by-hand)).
- **A realm of the operator `v0.5`** (attribute `true`) is no longer taken by name: the cluster admin names it for its Suite
  in the annotation `lasuite.startx.fr/adopt-legacy-realms` of the `SuitePlatform` (`namespace/name=realm`). A `Suite` that
  had taken it already keeps it (the realm carries its name since). Taken, it gets the name and the UID of the Suite in the
  same write.
- **A realm carries the UID of its Suite** (decision I, [identity](identity.md#the-uid-of-the-suite-on-its-realm-decision-i)):
  a `Suite` made again under the same `namespace/name`, by a team, a restore (Velero) or GitOps, no longer takes the realm that
  the former one kept with `Retain`. It reports `RealmReleased`, whose message gives the entry
  `namespace/name=realm@<UID>` that the cluster admin adds to the annotation `lasuite.startx.fr/adopt-released-realms` of the
  `SuitePlatform`. Add that step to your restore runbook
  ([after a restore](identity.md#after-a-restore-or-a-suite-made-again-by-gitops)): the apps of such a Suite do not sign users
  in until the entry is there. Add the entry only for your own restore, your own re-creation by GitOps or the same owner: the
  earlier Suite is one of that name that kept the realm (deleted with `Retain`, or with `Delete` while another Suite kept the realm
  or Keycloak refused its delete, or one that only named it), or one of that name live on another cluster that uses this Keycloak,
  so ask its owner, and remove the entry once the realm is taken. An Argo CD `Replace` sync keeps the UID; only `Replace` with `Force`, or a delete and a
  create, changes it.
- **Each `SuitePlatform` marks the realms of its Suites** on its first passes (`status.identityFirstStart` and
  `status.identityStamping`, mirrored in the annotations `lasuite.startx.fr/identity-first-start`,
  `lasuite.startx.fr/identity-stamping-since` and `lasuite.startx.fr/identity-stamps-complete`): it writes the UID of each
  `Suite` made before the upgrade into the realms that it uses. The first start is written at the very first pass of `v0.12`,
  even on a platform that waits for something else, does not manage the realms or is being deleted, as the earliest of the
  cluster, and never moves, whatever Keycloak the platform names later. A `Suite` waits (`RealmMarkingPending`) until the
  platform has written its start, a pass or two, and its deletion waits too. A `Suite` made in the 2 minutes before that first
  pass, or that did not use the managed identity or had a record that named other realms when the marking ran, is refused on its own realm and needs the entry
  above; its message says that the realm may be its own. The platform asks for a pass every 2 minutes on a Keycloak that the
  operator runs, every 3 minutes on an external one, until the marking is complete. To see, read only, the realms that carry the tag of a `Suite` and no UID, list the names of the realms of your
  Keycloak with their attributes `lasuite.startx.fr/managed` and `lasuite.startx.fr/suite-uid` only
  ([identity](identity.md#the-uid-of-the-suite-on-its-realm-decision-i)); once the marking is complete, they are protected.
  `v0.13` removes the window of the migration ([identity](identity.md#the-realms-of-the-suites-before-v012)).
- **The `SuitePlatforms` of a cluster** share its earliest first start, whatever their Keycloak: on a platform made later, a `Suite`
  made after that first start needs the entry for its realm. Each platform marks, and completes, on its own.
- **A realm that only the spec of a connection-only `Suite` names is no longer written** (decision I,
  [identity](identity.md#the-realms-of-the-suites-before-v012)): `v0.11` revoked the clients tagged with the `Suite` there; `v0.12`
  writes nothing in such a realm unless it carries the UID of the `Suite`, and reports the clients that are left there in the
  condition `IdentityLeftover` of a live `Suite`, or with the Warning `IdentityLeftUntouched` at its deletion, never in
  `status.identityResiduals` of the `SuitePlatform`: a namespace given to another team keeps the realms of the team before it. Ask
  the owner of the realm first; then delete those clients by hand after the checks of
  [cleaning up by hand](identity.md#cleaning-up-by-hand), or give the realm by the entry.
- **`status.identityFirstStart` and `status.identityStamping` are new in the CRDs of `v0.12`**: with the CRDs of `v0.11` they are
  pruned, and the marking lives in its annotations only: the status does not win over them, removing
  `identity-stamps-complete` reopens the window, and the roles `suiteplatform-admin-role` and `suiteplatform-editor-role` can move
  both starts. When the annotations cannot be written either, nothing is marked. Install the CRDs of `v0.12` first.
- **A rollback to `v0.11.4`** drops `status.identityFirstStart` and `status.identityStamping` at its first status write, and keeps
  the annotations that mirror them: the next `v0.12` takes them back from there (a start later than now counts as absent). While
  `v0.11.4` runs it takes realms by their tag again, as before decision I; its drift repair merges the attributes of a realm, so
  it never strips `lasuite.startx.fr/suite-uid`. A `Suite` made during the rollback has a `creationTimestamp` after the first start: after
  the upgrade again, it is refused on the realm that `v0.11.4` made for it (`RealmReleased`, kept before `v0.12`), which fails
  closed. Its message then means that the realm is probably its own: check it as for a restore, and add the entry.
- **A client Secret that `v0.11` released with `Retain`** has no controller: the operator revokes its client in a realm that is
  the `Suite`'s, and leaves the Secret, which holds a dead credential once its client is revoked (there, or by hand:
  [cleaning up by hand](identity.md#cleaning-up-by-hand)); delete it then.
- **A realm is never shared across namespaces**: a deleted `Suite` with `Delete` deletes its realm even when a `Suite` of
  another namespace names it or uses it as its provider (event `RealmSharedAcrossNamespaces`).
- **One external Keycloak per cluster.** The attribute `<namespace>/<suite>` that tags a realm and its clients names no
  cluster: on one external Keycloak shared by two clusters, a `Suite` of one cluster can revoke or delete what a `Suite`
  of the same namespace and name made from the other. Give each cluster its own Keycloak, or distinct namespaces.

## Upgrading the operator to v0.11.4

`v0.11.4` has one fix and nothing to do unless a platform was ever in `NamespaceConflict`, or had a `cnpgClusterRef` into the namespace of
another platform. Nothing in the API, in the suite release (`2027.1.0-alpha.15`) or in the charts changes.

From `v0.11.4`, the SuitePlatform and Suite controllers read and write nothing, for that platform and its `Suite`s, in the namespace
of a `SuitePlatform` in `NamespaceConflict`. That platform's conditions say `NamespaceConflict`, and its `IdentityReady` is removed. The residual
until `v0.12` is the read, by the controllers of the apps, of the CA bundles that they trust in that namespace: the ConfigMap `lsn-trusted-ca`, the
ConfigMap `openshift-service-ca.crt`, and the Secret that `network.tls.trustedCASecretRef` names.

To find out whether this concerns you, the cluster admin lists names only:
`KUBERC=off command kubectl get suiteplatforms.lasuite.startx.fr -o custom-columns='NAME:.metadata.name,NS:.spec.namespace,CNPG:.spec.identity.keycloak.database.cnpgClusterRef.namespace'`.
A `CNPG` namespace that is the namespace of another `SuitePlatform`, or a platform that ever showed `NamespaceConflict`, is
a case below.

- **If a platform was ever in `NamespaceConflict` before `v0.11.4`, or had a `cnpgClusterRef` into the namespace of another
  `SuitePlatform`.** This applies when a `SuitePlatform` (here B) had a `spec.namespace` labelled
  `lasuite.startx.fr/platform` for another `SuitePlatform` (here A), or an empty label, while an earlier operator ran; or
  when B's `cnpgClusterRef` named a cluster in A's namespace, with no conflict needed. The cluster admin who owns A's
  namespace decides what to do. The operator cleans up nothing, and cannot tell what was sent. The label race of
  `v0.11.3` may also have given the label to the wrong platform: the platform now "in conflict" may be the real owner of that
  namespace, which the cluster admin checks before acting on B.
  - **B with `spec.identity.keycloak.external` and `realmManagement: Managed`.** The operator read the Secret of A's
    namespace that B's `adminSecretRef` names, and logged in with its `username` and `password` at B's
    `spec.identity.keycloak.external.url`. Treat that password as known to whoever runs that URL: change it in the Keycloak
    where that admin lives. If that URL is a Keycloak that you run, the operator also made the client `lsn-operator-<B>`
    there, in the master realm. Delete that client unless B is meant to keep it, and delete the Secret
    `<B>-keycloak-operator-client` of A's namespace, after a dry run:
    `KUBERC=off command kubectl -n <namespace of A> delete secret <B>-keycloak-operator-client --dry-run=server -o name`,
    then the same without `--dry-run=server`.
  - **B with a managed Keycloak and `spec.identity.keycloak.database.external`.** The operator read the Secret of A's
    namespace that `credentialsSecretRef` names, and logged in with it at B's `database.external.host`. Change that
    password on that database server, then in that Secret. B's Keycloak pods used that credential the whole time, so the change stops
    them until B is deleted or fixed.
  - **B with a managed Keycloak and a managed database with `database.backup`.** The operator read the Secret that
    `backup.credentialsSecretRef` names in A's namespace. Change those keys where they live (the object store), then in that
    Secret; and decide with the owner of the bucket of B's `destinationPath` what happens to the backups there.
  - **B with a managed Keycloak.** The operator applied objects of B in A's namespace (`<B>-keycloak-db`, `<B>-keycloak`,
    the Secrets `<B>-keycloak-*`). They are owned by B and go with B. On OpenShift, with a Keycloak that the operator runs, one of them has a fixed name: the ConfigMap `lsn-trusted-ca`, which OpenShift fills with the
    trusted CA bundle of the cluster. A's own pass writes a ConfigMap of the same name in its namespace. B's pass applied it with forced
    ownership, so B may now be its controller. Before deleting B, check whose it is (names only):
    `KUBERC=off command kubectl -n <namespace of A> get configmap lsn-trusted-ca -o custom-columns='NAME:.metadata.name,OWNER-KIND:.metadata.ownerReferences[*].kind,OWNER:.metadata.ownerReferences[*].name'`.
    If its owner is B, deleting B also deletes A's ConfigMap. A's next pass makes it again, and until then the apps of A's `Suite`s
    wait for it. This was not tested on a cluster.
  - **B with a managed OpenSearch.** The operator applied B's shared OpenSearch objects in A's namespace (the cluster
    `<B>-opensearch`, a name cut short for a long B, and the users, roles and role bindings of B's `Suite`s). They are owned by B or its `Suite`s and go
    with them.
  - **A `Suite` of B with an external PostgreSQL, Valkey, S3 service or OpenSearch set in B's `spec.components`.** For
    each of these components, the operator read the Secret of A's namespace that `credentialsSecretRef` names. It sent the
    keys of that Secret to the endpoint that B names, and wrote them into the connection Secrets of that `Suite`, in the
    `Suite`'s namespace. Those Secrets are:
    - for PostgreSQL, `<suite>-docs-database`, `<suite>-docs-collaboration-database`, `<suite>-drive-database` and
      `<suite>-messages-database`;
    - for Valkey, `<suite>-<app>-cache` and `<suite>-<app>-durable-cache` for each app that has a cache, and
      `<suite>-filescanner-durable-cache`;
    - for S3, `<suite>-<app>-object-storage`;
    - for OpenSearch, `<suite>-messages-search`, whose `url` holds the credentials.

    Change those credentials where they live. Then delete those connection Secrets: only those names, only in the
    namespaces of B's `Suite`s, and only after a dry run. Use
    `KUBERC=off command kubectl -n <namespace of the Suite> delete secret <name> --dry-run=server -o name`, then the same
    without `--dry-run=server`; never read their values. The apps of those `Suite`s stop once their Secrets are gone: the
    team of that namespace and the admin of B decide when.
  - **B with `spec.identity.keycloak.database.cnpgClusterRef` into a namespace of another platform.** The operator wrote,
    in that namespace, the role password Secret `<B>-keycloak-db-role`, the role `<B>_keycloak` (the dashes of B's name as
    underscores) in that `Cluster`, and the `Database` `<B>-keycloak`. The owner of that cluster decides whether they stay,
    and changes the password of that role if it stays.
  - **While B exists, list what it left (read only, names only):**
    `KUBERC=off command kubectl get secrets,configmaps -n <namespace of A> -o custom-columns='KIND:.kind,NAME:.metadata.name,OWNER-KIND:.metadata.ownerReferences[*].kind,OWNER:.metadata.ownerReferences[*].name'`.
    Keep the lines whose OWNER-KIND is `SuitePlatform` and whose OWNER is not `<A>`. Never `-o yaml` or `-o json` on these
    Secrets: they print the values. Once B is deleted these objects are gone; the credentials that were sent, and the
    Keycloak client, are not.
- **The delete of B's `Suite`s, from `v0.11.4`.** While B's namespace is another platform's (or its label is empty, or B
  reports `NamespaceConflict`), deleting a `Suite` of B releases it at once: the operator cleans up only in the `Suite`'s own
  namespace (as its `deletionPolicy` says: with `Retain` it keeps the data there), and does nothing on the platform side. A Warning
  `PlatformCleanupSkipped` names what is left for the owner of A's namespace and the admin of B: the clients of that `Suite`
  in Keycloak, whose secrets stay VALID until someone removes them, its realm, and its OpenSearch user. If B's namespace no
  longer exists, the `Suite` is released the same way, with no platform-side cleanup. While B's namespace has no label yet,
  the delete waits for B's next pass, with a Warning `PlatformCleanupHeld`. When B is being deleted, it is released as above instead. A
  read of B's namespace that is forbidden or fails holds the delete the same way (the operator needs `get` on namespaces). Known limit
  until `v0.12`: a `Suite` whose own namespace is being deleted is held too while B cannot label its namespace, so the deletion of that
  namespace waits for the cluster admin, who fixes B or deletes it.
- **To end the conflict.** `spec.namespace` is immutable, so the cluster admin deletes B (its `Suite`s first, which are
  released as above) and creates it again on a namespace of its own.
- **The release.** `v0.11.4` is cut from the branch `release/0.11`, not from `main`
  ([ADR-0032](../adr/ADR-0032-patch-releases-from-a-release-branch.md)). Its images are signed by the workflow of the tag as before
  (`release.yml@refs/tags/v0.11.4`); the release notes name the branch, and the exact list of its commits is in the summary of the job
  `Check the tagged commit` of the release run and in `git log origin/main..v0.11.4`. The next minor lists `v0.11.4` in its catalog, so a
  cluster on `v0.11.4` has an upgrade path.

## Upgrading the operator to v0.11.3

`v0.11.3` has one exception to the patch rule, accepted by the user on 2026-12-22: a `Suite` with a hostname that breaks
the rule below stops as a whole. Some of these hosts worked in `v0.11.2`, with an internal DNS that resolves them (an
address, a single label, an `xn--…` top-level domain on a Route; a wildcard on an Ingress). Run the checks below before the
upgrade; they only read.

- **Hostnames.** The `hostname` of each enabled app of a `Suite` (or `<app>.<domain>` when it sets none) and the `hostname`
  of each app without a `Suite` must be a public DNS name: lower case, at most 253 characters, labels of 1 to 63 characters
  of `a-z`, `0-9` and `-` that start and end with a letter or a digit, at least two labels, and a last label of two letters
  or more. An address (`10.0.0.1`), a single label (`docs`), a wildcard (`*.example.com`), an internationalized top-level
  domain written `xn--…`, upper case or a trailing dot is refused.
  - **What you see**: the `Suite` is `Degraded`, reason `DomainNotAllowed`, and its message names the host (its first 80
    bytes) and the rule it breaks; its apps are `Degraded` with the same reason (`the Suite <name> is refused`). Their
    pods keep running, but nothing is applied to them: no repair of a deleted object, and an upgrade in progress waits. An
    app that the `Suite` disables is still deleted (while its platform exists and is not being deleted); its Keycloak
    client goes once the refusal ends. An app without a `Suite`
    with such a `spec.hostname` is `Degraded` with the same reason.
  - **The fix**: correct the hostname in the `Suite` (or the app), or disable that app.
  - **Check** (read-only): list the hostnames and keep those that break the rule.

    ```sh
    rule='^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?([.][a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*[.][a-z]{2,63}$'
    kubectl get suites.lasuite.startx.fr -A -o go-template='{{range .items}}{{$s := printf "%s/%s" .metadata.namespace .metadata.name}}{{range $app, $v := .spec.apps}}{{if or (eq $app "docs") (eq $app "drive") (eq $app "messages")}}{{$s}} {{$app}} {{if $v.enabled}}true{{else}}false{{end}} {{printf "%q" (or $v.hostname "")}}{{"\n"}}{{end}}{{end}}{{end}}' |
      gawk -v rule="$rule" '{ h = substr($4, 2, length($4) - 2) } $3 == "true" && (NF != 4 || $4 !~ /^".*"$/ || (h != "" && (h ~ /[\\"]/ || h !~ rule || length(h) > 253)))'
    kubectl get docs.lasuite.startx.fr,drives.lasuite.startx.fr,messages.lasuite.startx.fr -A -o go-template='{{range .items}}{{.metadata.namespace}}/{{.kind}}/{{.metadata.name}} {{printf "%q" (or .spec.hostname "")}}{{"\n"}}{{end}}' |
      gawk -v rule="$rule" '{ h = substr($2, 2, length($2) - 2) } NF != 2 || $2 !~ /^".*"$/ || (h != "" && (h ~ /[\\"]/ || h !~ rule || length(h) > 253))'
    ```

    An app of a `Suite` that sets no hostname gets `<app>.<domain>`, which the first command does not print: it breaks the
    rule only when a label of the domain is longer than 63 characters or when `<app>.<domain>` is longer than 253 characters
    (the pattern of `spec.domain` keeps the rest valid). Each hostname is printed quoted, with its special characters
    escaped (`%q`), so a hostname with a blank, a quote or a line break cannot split its line or hide the next one: such a
    line is printed. The commands use GNU awk (`gawk`): some other awks have no interval expressions and print every host.
    Both commands print nothing when every host passes.
- **What an earlier version made for such a host stays as it was** (the Route or Ingress, the Keycloak client and its
  redirect URIs, the Secrets): the next pass after the fix updates them. On a Kubernetes cluster, an Ingress that a refused
  app made keeps serving: `kubectl get ingress -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.rules[*].host}{"\n"}{end}'`
  lists their hosts.
- **The apps of a `Suite` that `allowedDomains` refuses** (a hostname, a mail domain or the technical domain) now apply nothing
  while it is refused, as [onboarding](onboarding.md#limit-what-a-platform-accepts) says of a refused `Suite`, and the apps
  that it disables are deleted at once (while its platform exists and is not being deleted).
- **A `Suite` that gives `spec.identity.clients` to a platform that manages the realms**, without `spec.identity.external`: its
  apps wait (`Progressing`, reason `ComponentNotReady`, warning event `OIDCSecretWaiting`) until `clients` is removed, then
  render on the client Secrets that the operator writes and roll (L2). The check reads `IdentityReady`, which a `Suite` refused
  earlier in its pass (by a guardrail) does not update: check those `Suite`s again after their refusal is fixed. Check: `kubectl get suites -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {.status.conditions[?(@.type=="IdentityReady")].reason}{"\n"}{end}' | grep ClientsNotAllowed`.
- **The leader election Role** (F19) reaches only its own Lease. After the upgrade, a cluster admin can check the ClusterRole
  that OLM made from it (`AllNamespaces`). OLM names its ClusterRoles after the CSV, so
  `kubectl get clusterroles -o name | grep '/lsn-operator.v0.11.3'` lists more than one; `kubectl get <name> -o yaml` on each
  shows which one holds `leases`. That one has `leases`
  with `create`, and `get`, `update`, `patch` on `resourceNames: [2360727b.startx.fr]` only, `events` `create` and `patch`,
  and no `configmaps`.
- **Known gap F20**: see [identity](identity.md), with the manual cleanup once the `Suite` is deleted (while it exists,
  these objects stay until `v0.12`).

## Upgrading the operator to v0.11.2

- **The yhub pods (server and worker) of every Docs with `collaborationDatabase`, so of every `Suite` with Docs, roll once,
  and the yhub init-db Job runs again.** yhub connects only to its own database: `POSTGRES` names no
  database and `PGDATABASE` names it. Its init Job no longer goes through the maintenance database `postgres`, which
  CloudNativePG 1.31.0 and later close to `PUBLIC` on the clusters that they bootstrap ([compatibility](../compatibility.md)).
  On such a cluster, the Docs of a `Suite` made under `v0.11.0` or `v0.11.1` never became `Available` (*User does not have
  CONNECT privilege*); it starts after the upgrade, with nothing else to do. No privilege is granted. A standalone Docs with no
  `collaborationDatabase` keeps the database in the URL: its role needs `CREATEDB` and `CONNECT` on `postgres`
  ([connections](connections.md)).
- **ClusterRoles left over from `v0.10` and earlier.** Up to `v0.10.x` the operator shipped the scaffolded roles
  `lsn-operator-<kind>-admin-role`, `-editor-role` and `-viewer-role` for `docs`, `drive`, `messages`, `filescanner` and
  `suite` (15 ClusterRoles). `v0.11` replaced them with the delegation roles of
  [ADR-0028](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md) (`lsn-operator-docs-admin` and the others, without
  `-role`). They may stay after an upgrade (on the lab they were still there after the upgrades from `v0.10`), and a re-apply of
  `install.yaml` (server-side, no prune) keeps them too. The operator no longer uses them, and a cluster admin may delete
  them. First, read-only, the ones that exist, and the bindings that still name one:

  ```sh
  kubectl get clusterrole -o name | grep -E '/lsn-operator-(docs|drive|messages|filescanner|suite)-(admin|editor|viewer)-role$'
  kubectl get clusterrolebindings,rolebindings -A \
    -o custom-columns=NAME:.metadata.name,NAMESPACE:.metadata.namespace,ROLE:.roleRef.name \
    | grep -E 'lsn-operator-(docs|drive|messages|filescanner|suite)-(admin|editor|viewer)-role\b'
  ```

  With no binding left, a server dry run of the delete, by fixed names (`--ignore-not-found` skips a name that does not
  exist; the dry run deletes nothing):

  ```sh
  kubectl delete clusterrole --dry-run=server --ignore-not-found \
    lsn-operator-docs-admin-role lsn-operator-docs-editor-role lsn-operator-docs-viewer-role \
    lsn-operator-drive-admin-role lsn-operator-drive-editor-role lsn-operator-drive-viewer-role \
    lsn-operator-messages-admin-role lsn-operator-messages-editor-role lsn-operator-messages-viewer-role \
    lsn-operator-filescanner-admin-role lsn-operator-filescanner-editor-role lsn-operator-filescanner-viewer-role \
    lsn-operator-suite-admin-role lsn-operator-suite-editor-role lsn-operator-suite-viewer-role
  ```

  The real delete is the same command without `--dry-run=server`. Do not delete `lsn-operator-suiteplatform-admin-role`,
  `-editor-role` or `-viewer-role`: `v0.11` still ships them.

## Known behaviour

- **The built-in Valkey moves to 8.1.13 in `v0.11.0`** (since `rc.2`): at the upgrade of the operator, the durable and the cache
  Valkey StatefulSets of every `Suite` roll once (a short restart of each; the cache loses its keys, the durable Valkey
  keeps its append-only file). Messages keeps the Valkey that its suite release pins.
- A `Suite` made before `v0.10` has no `status.version`: its first reconcile by `v0.10` takes its
  current `spec.version` as the release it runs, with no check. Change the version afterwards.
- A new `Suite` is not gated: it can start on any release the operator can read.
- A `Suite` made again after `deletionPolicy: Retain` sees the `<suite>-pre-<release>` backups of its
  predecessor as not its own: delete them with `kubectl delete backups.postgresql.cnpg.io`, or the upgrade to
  that release stops at `UpgradeBackupFailed`.
- Taking `backup` away deletes the object store a moment before the cluster drops the plugin: one WAL archive
  error may show in the cluster in between.
- Only operators from `v0.10` say `OperatorTooOld`. `v0.8` and `v0.9` refuse a release with a
  field they do not know as an unknown field.
- A `Grist` that is rolling out when the operator restarts (an upgrade of the operator that changes the Grist chart or its render does it) shows `PolicyRefused` until its rollout ends: the operator keeps
  the check of the render before in memory only, and refuses the Pods of that render when it has none. The message says so, and the state clears by itself when every Pod is the new render.
- A release candidate of the operator counts as its release: `v0.10.0-rc.1` accepts a release that
  needs `0.10.0`.
