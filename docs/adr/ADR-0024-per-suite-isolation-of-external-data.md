# ADR-0024: Per-`Suite` isolation of external data components

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (decisions of 2026-12-12, on the security audit of lsn-security), lsn-main
- Related: [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md),
  [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)

## Context and problem

A `SuitePlatform` can name an external PostgreSQL, Valkey, S3 or OpenSearch as the default of its
`Suite`s. Today each `Suite` that does not override it receives a copy of the platform's credentials
in its own namespace. It also gets the same database names (`docs`, `drive`, `messages`), the same
buckets and the same Valkey database numbers. Two `Suite`s of one platform therefore share their data,
and the admin of either namespace can read the other's.

## Considered options

1. Isolation per `Suite`: the operator creates a role, a database, a bucket or prefix, a Valkey user
   and an index prefix for each `Suite`. The admin credentials stay in the platform namespace.
2. Sharing refused by default, and allowed when the platform says `shared: true`.
3. One `Suite` per platform that has external components, documented and enforced.

## Decision

Chosen option 1 (the user, 2026-12-12). It is the partitioning that SecNumCloud expects between
tenants.

**The platform's admin credentials** stay in the platform namespace, read by the operator only. They
are never copied into a `Suite` namespace.

**What the operator creates for each `Suite` and component:**

| Component | Created per `Suite` | Rights |
|---|---|---|
| PostgreSQL | a role and a database per app, named `<suite>-<app>` (with the namespace if needed) | the role owns its database and nothing else |
| S3 | a bucket, or a prefix, per app | a policy limited to that bucket or prefix. Where the provider has no per-bucket identities, the platform must say so, and the `Suite` gets a Warning condition. |
| Valkey | an ACL user per `Suite` | limited to its key prefix, or to its database number |
| OpenSearch | an index prefix and a user per `Suite` | limited to that prefix |

**Credentials:** only the credentials of these per-`Suite` identities are written in the `Suite`
namespace. They are generated with `crypto/rand`.

**Refusal:** when the operator cannot create such an identity (no admin credentials, or a provider
that cannot do it), it refuses the default for a second `Suite` and says why, rather than share.

**Existing `Suite`s:** they keep running. A one-time migration, run per `Suite`, creates the new
identity, grants it the existing data, and then removes the shared credentials from the namespace.
The upgrade guide gives the steps.

## Consequences

- Good: one `Suite` can no longer read another's data, or its credentials.
- Good: deleting a `Suite` removes its identities; nothing shared is left behind.
- Bad: the platform needs admin credentials for each external component, and providers differ (S3
  per-bucket identities above all). The compatibility guide lists what each provider supports.
- Bad: a migration for the existing `Suite`s that use a platform default.
- Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (task D5). The idea of an S3
  Secret per app ([WP-0012](../wp/WP-0012-security-review-follow-ups.md)) is part of this decision.

## Amendment (2026-12-13): one bucket per `Suite` for the backups of the databases

The lab showed that the Barman Cloud plugin checks its bucket with `HeadBucket`, which needs
`s3:ListBucket` on the whole bucket, and that an IAM policy cannot narrow that right to a prefix. With a prefix for
each `Suite` in a bucket that the `Suite`s share, the key of every `Suite` can therefore list the names of the objects
of every other `Suite`: their contents stay out of reach, since the object rights are limited to the prefix, but
their names, sizes and dates are not.

**Decision:** for the CloudNativePG backups, each `Suite` gets a bucket of its own, with a key limited to it. In the
table above, "a bucket, or a prefix" reads "a bucket" for the backups of the databases; a prefix is no longer
offered for them, whatever the provider. The platform must therefore let the operator create buckets (admin
credentials, or a provider with a bucket per tenant), and a platform that cannot gets the refusal described above rather
than a shared bucket. A `Suite` that backs up to a shared bucket today keeps running; its migration (D5) moves its
backups to a bucket of its own.

Consequences: more buckets for the provider to hold (a quota to check in the compatibility guide), and a cost for
the `Suite`s that use a prefix today. Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) D5, whose
text lsn-security keeps.

## Amendment (2026-12-13, second): the isolation is the key

The first design of D5 also refused a bucket that another database already used. The independent review found that this rule needs a
view of the objects of other tenants, gives an oracle, and was the source of the bugs: it is dropped. The operator does not decide who
may use a bucket and says nothing about who does.

**Decision:** a new database names a bucket and no path, and the operator adds nothing to it. The operator opens the bucket with the key
of the database (an S3 HEAD) when the database is new and when its destination, endpoint or Secret changes, never on a timer, and
answers the same words, reason `BackupBucketUnreachable`, to every failure. **That proves that the key opens the bucket, not that it is
limited to it.** Limiting the key to one bucket is the duty of the cluster admin, and one key per database is the isolation boundary
(`s3:ListBucket` on the bucket and Get, Put and Delete on its objects, nothing else). A database that backs up under a prefix since
before v0.11 keeps it, recorded in the status, with a Warning until its backups move. The record of a prefix is in the status of the
owner, which only the operator writes; an object store that a team makes can only make its own database legacy, and a legacy database
is never called by the operator (no HEAD), so a forged one gains nothing: the backups still go where the key of that team lets them.
A team cannot write an `ObjectStore` of the Barman Cloud plugin (the roles of the plugin are in neither `admin` nor `edit` on OpenShift, read
on the single-node cluster of the lab, 2026-12-13), so it cannot forge one at all; it **can** write a CloudNativePG `Cluster` (the roles of
CloudNativePG are in both). A `Cluster` that a team made is not a database that runs, and neither is one that says that the owner controls it:
Kubernetes does not authorize the references to an owner (a user who can create clusters and read the Suite made one, in envtest, that
`IsControlledBy` believed, and a lost store of a delisted endpoint would have been restored for it). The operator records the identity (the
UID) of the `Cluster` that it made in `status.backup.clusterUID` (and `status.keycloakBackup`), written with the object store, and counts a
database as running only when the `Cluster` has that identity and is controlled by the owner (`runningCluster`); a `Cluster` made again
has another identity and is a new database, asked as such. The operator does not take over a `Cluster` of its name that it did not make: if one is
there that the owner does not control, the Suite says so and nothing is applied to it, so that the identity that is recorded is the one of
the `Cluster` that the operator created, read after its own apply in the same pass. A record that predates the identity takes the one of
the `Cluster` that the owner controls at the first pass after the upgrade, whatever that pass decides about the backups (the operator
stamps the record before it places them, and a pass that keeps, refuses or waits does too), and so does a Suite that turns the backups on
over a `Cluster` that already runs. A recorded identity is never replaced by none. Until a record has one it is believed for nothing but to
leave a database as it is: nothing is made again from it, and the condition `BackupStoreLost` says so. The first pass over an owner that is **new** (no condition yet) writes `status.databaseCluster`, empty,
which a team cannot write; from then on, whatever the passes write, a `Cluster` of its name whose identity is not the one in that record is
foreign, even one that says that the owner controls it, since a team that creates a Suite can read its identity and forge the reference
before the first pass: the operator only creates, records the identity of the `Cluster` that it created (a merge patch of that field,
which a conflict cannot lose), and never takes over. The record, and not the conditions, says that the owner is new: a refusal writes a
condition, and the next pass must not take that for an upgrade. The invariant that holds this is that **the record and the first
condition are one write of the status**: the record is set in memory at the start of the pass, after the patch of the finalizer (which
returns the object as the server has it) and before any return, and the only writes that persist conditions (`writeStatus` of the Suite,
`updateStatus` of the platform) write the whole status in one update; the other writes of the status (`persistStatus`, the merge patch of
the identity) carry no condition. A write that would persist the first conditions of an owner without the record is refused
(`errUnmarked`), and a test makes the first write of a pass fail and checks that the next pass still takes the owner for new and refuses the
forged cluster. For an owner that **upgrades** (conditions and no record) the first pass
cannot tell a `Cluster` that the operator made under v0.10 (no identity is recorded yet) from one that a team made before the
upgrade and gave a forged controller reference: both carry a reference to the owner, and a reference is all that v0.10 left to go by. So the
first pass of v0.11 **trusts the reference once**, and records the identity that it finds; that is the accepted upgrade residual (low,
decided with lsn-security), and it closes with that pass. If the operator makes the `Cluster` and cannot write the identity (the patch fails after the
apply), the next pass finds a `Cluster` that it cannot match, says that it does not take it over, and the Suite stays so until the
`Cluster` is removed: it fails closed. **The operator never deletes a `Cluster`.** Whoever can delete clusters in the namespace removes it
(the cluster admin does, and so does a project admin, since the roles of CloudNativePG are in `admin` and `edit`), after checking that
nothing in it is wanted (a `Cluster` that the operator half made holds nothing yet; one that a team made is the team's to decide):
`kubectl -n <namespace> delete clusters.postgresql.cnpg.io <suite>-postgresql` (for the platform, `<platform>-keycloak-db`, in the
namespace of the platform). The text of the condition gives the command. The residual is exact: **a team that
forged a `Cluster` (one that says that the owner controls it) before the first pass after the upgrade, or before it turned the backups on
over a running `Cluster`, gets its identity recorded** (the managed fields can be forged too, so they are not read). A lost object store that is not made again is said in `BackupStoreLost`, a Warning that stops neither the reconcile of the
cluster nor the identity of the platform. A team that edits the `Cluster` of the
operator gets back the fields that the operator owns (`spec.plugins`, which names the object store, is applied again at each pass); the
fields that it never wrote (`spec.backup.barmanObjectStore`, `externalClusters`, `bootstrap.recovery`) stay where the team put them, as
server-side apply leaves what it does not own, and none of them is read by the operator. They give the team nothing that it does not
have already: it can write a `Cluster` of its own, with the destination and the credentials of its choice, and CloudNativePG, not the
operator, makes the calls. The spec `inf-ssa` of the controller tests shows it.
The S3 services that the operator calls are listed by the platform (`allowedS3Endpoints`; with no list, AWS over HTTPS alone for the backups, and with a list only what it names, AWS included). **The list covers the S3 checks only**: the checks of an external PostgreSQL, Valkey and OpenSearch dial the host that a team writes, under the dial guard (never the loopback, link-local, multicast or metadata addresses) but not under the list, and the NetworkPolicy `allow-operator` admits the operator to every port of every pod of a Suite namespace. So a team can aim them at a pod or a Service of another team **by its address, or by a name that it controls** (an `ExternalName` Service in its namespace, a record of a public DNS zone that points to the address of a pod; CoreDNS resolves the target of an `ExternalName`, not run on a cluster: stated as likely), and, for PostgreSQL and Valkey, on a port of its choice. What `v0.11` closes (decided by the user, 2026-12-13): the OpenSearch check is one `GET /` over https, with no path and no query, and a redirect is not followed (it is a failure), so the request is not the team's to choose; a name of the cluster (`service.namespace.svc`, a pod name, `service.namespace` and a name with no domain, which the search domains of the pod of the operator resolve in any namespace) is refused unless it is the namespace of the team, and any other name is resolved as an absolute name; a check that failed is not asked again for a minute, then two, four, eight and fifteen, per namespace, component and target (the host, the port and the user), whatever the team edits, and only a success of that same target starts it again; a namespace also has ten failed checks an hour across all its targets, which no success gives back, so that several names for one victim do not add up to a faster guess. This is a brake and not a proof, with an exact bound: **at most twenty failed tries an hour for a namespace**. Ten are the budget of the targets that did not answer; ten more are the failures of the targets whose last result is an answer, which have a cap of their own (a name that a team points at a server of its own that accepts any login, then at a victim, earns the exemption and spends it: one failure puts the target back under the budget, and a success earns the exemption again, so the alternation costs at most those ten, with one name or with twenty, and a host written in another case or with a final dot is the same target). A check is reserved before the call, so that workers that run together do not add up, and only one worker asks a target at a time: the others say that the check is under way and ask again in a moment, which is neither a failure nor a wait. The key of a PostgreSQL check is the host, the port, the user and the database. A call that panics releases its reservation. A restart of the operator gives the budget back. A call that the deadline cut counts for nothing, so a team that makes a victim's check always end at the deadline sends logins that cost it nothing: that is the residual of the cuts, bounded by the deadline of the pass. It is not meant to stop a guess, only to make it too slow to be worth it; and N namespaces of one tenant give N times as many, which is bounded because a team cannot enrol a namespace itself (ADR-0028, S9, verified live on the single-node cluster on 2026-12-13). The budget stops the targets that did not answer in the hour: a service that works stays checked while another of the namespace is misconfigured. The name rule and the wait apply to what a Suite writes; the defaults that the cluster admin writes in the platform keep the name resolution of `v0.10` and are not put off. The wait is in the memory of the operator: it starts again with a restart or a change of leader. What stays until `v0.12`: a team that knows the address of a pod or a Service of another team can send it one `GET /` (OpenSearch), a Redis `AUTH` and `PING` (Valkey) or a PostgreSQL login with credentials of its choice, and read only whether it worked, as one fixed text, after a failure at most once every one to fifteen minutes for a target and ten times an hour for a namespace. `v0.12` limits `allow-operator` to the ports that the operator uses and adds a list of the external PostgreSQL, Valkey and OpenSearch hosts, as `allowedS3Endpoints` is for S3 (WP-0013: the ports alone do not close it, since 5432 and 9200 stay open to every team; only the list does).
the operator never calls the loopback, link-local, multicast or metadata addresses. Fixes after the independent review of `d5-v2` (lsn-main and lsn-security, 2026-12-13):
- What a team writes is bounded before it is read: `destinationPath` is at most 1024 characters, `endpointURL` 2048, a bucket name is
  one of S3 (3 to 63 characters, `[a-z0-9.-]`), and the answers that the operator remembers are keyed by a hash of the namespace, the
  Secret, the endpoint and the bucket, so that no edit of a team grows the memory of the operator.
- The answer of a key is the answer of that version of its Secret: within the floor of a minute, another version is "not yet" and the
  operator asks again after what is left of it. A version is never recorded from an answer that another version made.
- A database that runs, whose destination and endpoint are those that its key opened, is never stopped by an advisory check that fails
  after a change of its Secret, or by settings that cannot be read: its object store is left as it is, nothing new is recorded, and a
  Warning (`BackupKeyUnverified`, `BackupSettingsKept`) says so; the key is asked again.
- The external object storage and the backups answer a team with one of four fixed texts, and never with what the network said; the
  same service is asked at most once a minute.
- The proxy of the environment of the operator (`HTTPS_PROXY`, set by OLM from the cluster `Proxy`) is the only address that the dial
  lets through unchecked; behind it the dial sees nothing else, so the name of a team is checked before the request, and the proxy is
  the only control after it (a name that rebinds with a zero TTL gets past the check, since the proxy resolves it again): it must refuse
  the addresses that the cluster admin does not want a team to reach, for `NO_PROXY` hosts too, which stay under the dial guard. The
  guard of the operator itself refuses the loopback, the link-local, multicast and metadata addresses (the WireServer of Azure
  included), and the IPv6 forms that carry them (NAT64, the NAT64 prefix of local use, IPv4-compatible, IPv4-translated, 6to4); it does
  not refuse the private ranges, the pod network or the service network, which `allowedS3Endpoints` keeps teams off.
Second round of fixes (lsn-main, lsn-security, 2026-12-13):
- With a list, AWS is allowed only when it is listed (`https://s3.amazonaws.com` covers its regional hosts), for the backups and for the
  external object storage alike; with no list nothing changes (AWS only for the backups, no limit for the external storage, with the
  condition `S3EndpointsOpen`). Decided by the user, on the advice of lsn-security.
- With no list, a team reads one text for any failure of an endpoint that it wrote; the four classes are for the endpoints that the list names.
- What the operator remembers of a service is a verdict of a fixed size (whether the bucket is there, a class of failure, what the CORS
  rules say about the origin of the app), never an error, a body or rules: they can be a megabyte. The answers are kept per namespace at
  most (64) against the namespace of the Suite that asks, never the one of the platform that holds the credentials, and when the cache
  is full the oldest answer of the namespace that holds the most goes first, so that a team evicts its own and sixteen teams that fill
  their share do not push out the others. A probe that panics gives the failure, is not kept and never leaves its key held; a caller that
  waits gives up with its context.
- A database that runs is one with a record (or an object store of its own) **and** a cluster. It is never stopped by a check that is
  only advisory, its lost object store is made again from the record, and what is applied is read without the rule on the name of a
  bucket.
- A pass spends at most six seconds on all its checks of the services of a team (the object storage, the buckets of the backups,
  PostgreSQL, Valkey, OpenSearch), as one deadline that starts with the first of them and that a caller who waits for the call of another
  worker is under too; a check that is cut is no answer and is not kept, and it is said as "ran out of time", never as a failure of the
  service, and it does not start the wait of the failures. Each check is at most five seconds (two for each step), and the
  Suites are reconciled by four workers and the platforms by two.
- What a server of a team sends is read up to a bound: a line of 512 bytes (Valkey), a message of 64 KiB (PostgreSQL), 256 KiB of an
  answer and 64 KiB of headers (S3, OpenSearch).
- The record keeps the NAME of the Secret and the retention with which the bucket was opened, and a lost object store is made again with
  them, never with a Secret that was written to the settings since and was not checked. A database whose record predates them (a legacy
  database, or one made by an earlier `v0.11` candidate) follows the settings: it is trusted with the Secret of the settings only while
  that Secret is at the version that opened the bucket; otherwise the object store is not made again, the Suite says so, and a key that
  opens the bucket makes it again. It is made again whatever is decided about the settings that are
  written now, a refusal included, and a refusal of new settings leaves the warning about the key of a database that runs.
