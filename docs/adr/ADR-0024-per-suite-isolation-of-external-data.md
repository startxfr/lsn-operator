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
| S3 | one bucket per app, made by the cluster admin (the operator makes none: see the amendment of 2026-12-19) | the key of the app opens its bucket and nothing else; limiting it is the duty of the admin. Where the provider has no per-bucket identities, the platform must say so, and the `Suite` gets a Warning condition. |
| Valkey | NOT an isolation: the claim of an ACL user limited to its database number is struck, because an ACL user cannot be limited to a database index (lsn-security tested it, 2026-12-19). An index separates the applications of a `Suite`; it does not isolate them: any client that has the password can `SELECT` another index. Whether a key prefix can be given to the clients of the apps is not established. Grist has an instance of its own per `Suite` ([ADR-0031](ADR-0031-grist-as-an-app-of-the-suite.md)); the other apps (the scanner queue of [ADR-0018](ADR-0018-filescanner-in-a-suite.md)) keep the shared instance as a documented limit until a decision | the password of the instance of the `Suite`; for Grist, the instance is of its own and its Secret is mounted by the Grist pods only |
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
of the database (an S3 HEAD) when the database is new and when its destination, endpoint or Secret changes (and again every five minutes while its key is unverified, `BackupKeyUnverified`), and
answers the same words, reason `BackupBucketUnreachable`, to every failure. **That proves that the key opens the bucket, not that it is
limited to it.** Limiting the key to one bucket is the duty of the cluster admin, and one key per database is the isolation boundary
(`s3:ListBucket` on the bucket and Get, Put and Delete on its objects, nothing else). A database that backs up under a prefix since
before v0.11 keeps it, recorded in the status, with a Warning until its backups move. The record of a prefix is in the status of the
owner, which only the operator writes; an object store that a team makes can only make its own database legacy, and a legacy database
is never called by the operator (no HEAD), so a forged one gains nothing: the backups still go where the key of that team lets them.
A team cannot write an `ObjectStore` of the Barman Cloud plugin (the roles of the plugin are in neither `admin` nor `edit` on OpenShift, read
on the single-node cluster of the lab, 2026-12-13), so it cannot forge one at all; it **can** write a CloudNativePG `Cluster` (the roles of
CloudNativePG are in both).

**The residual of the cluster of a team (low, rated by lsn-security; decided by the user, 2026-12-14).** As in v0.10, a `Cluster` that the
owner controls is the owner's, and that reference can be forged: Kubernetes does not authorize the references to an owner, and a team that
creates a Suite can read its identity. A team that deletes its database `Cluster` and makes one with a forged controller reference gets it
taken for its running database: the object store is kept, and a lost one is made again from the record, **even when its endpoint was
removed from `allowedS3Endpoints` since**. This goes round the list for the team's **own** data and its own bucket, not across tenants: the
key remains the boundary of what the team can reach. A database that really runs already keeps its object store, and has it made again
when it is lost, when its endpoint leaves the list (it is a warning, `BackupEndpointNotAllowed`: an advisory check must not stop a database
that backs up), so the forge adds nothing there (the residual assumes that a tenant cannot write an `ObjectStore`, which is the case on OpenShift, read on the single-node cluster of the lab); what a team gains is only to call a new `Cluster` by the old name, which a new database of
that endpoint would be refused. The design that closes it (the identity of the `Cluster` that the operator made, recorded where a team
cannot write, and the clusters that Retain keeps recorded the same way) was built and set aside for v0.11, because each round found a way
round it and its states and upgrade paths cost more than this residual: it is the subject of an ADR of v0.12 (WP-0013). The operator never
deletes a `Cluster`.

A lost object store that is not made again is said in `BackupStoreLost`, a Warning that stops neither the reconcile of the cluster nor the
identity of the platform. A team that edits the `Cluster` of the operator gets back the fields that the operator owns (`spec.plugins`, which
names the object store, is applied again at each pass); the fields that it never wrote (`spec.backup.barmanObjectStore`,
`externalClusters`, `bootstrap.recovery`) stay where the team put them, as server-side apply leaves what it does not own, and none of them is
read by the operator. They give the team nothing that it does not have already: it can write a `Cluster` of its own, with the destination
and the credentials of its choice, and CloudNativePG, not the operator, makes the calls. The spec `inf-ssa` of the controller tests shows it.
The S3 services that the operator calls are listed by the platform (`allowedS3Endpoints`; with no list, AWS over HTTPS alone for the
backups, and with a list only what it names, AWS included). **The list covers the S3 checks only**: the checks of an external PostgreSQL,
Valkey and OpenSearch dial the host that a team writes, under the dial guard (never the loopback, link-local, multicast or metadata
addresses) but not under the list, and the NetworkPolicy `allow-operator` admits the operator to every port of every pod of a Suite
namespace. So a team can aim them at a pod or a Service of another team **by its address, or by a name that it controls** (an `ExternalName`
Service in its namespace, a record of a public DNS zone that points to the address of a pod; CoreDNS resolves the target of an
`ExternalName`, not run on a cluster: stated as likely), and, for PostgreSQL and Valkey, on a port of its choice.

What `v0.11` closes of that (decided by the user, 2026-12-13):
- the OpenSearch check is one `GET /` over https, with no path and no query, and a redirect is not followed (it is a failure), so the
  request is not the team's to choose;
- a name of the cluster (`service.namespace.svc`, a pod name, `service.namespace` and a name with no domain, which the search domains of the
  pod of the operator resolve in any namespace) is refused unless it is the namespace of the team, and any other name is resolved as an
  absolute name;
- **the guessing is slowed down**, for the checks of a PostgreSQL, a Valkey, an OpenSearch and an S3 service that a Suite writes. A check that
  failed is not asked again for a minute, then two, four, eight and fifteen, per namespace, component and target (the host, the port and the
  user; for S3 the endpoint (scheme, host and port), the access key ID and the bucket, whatever the region or the Secret; for PostgreSQL the database too), whatever
  the team edits, and only a success of that same target starts it again. A namespace also has a budget of failed tries an hour across its
  targets. The defaults that the cluster admin writes in the platform keep the name resolution of `v0.10` and are not put off.

This is a brake and not a proof. The wait of a key is not its bound (a team that makes up many names flushes a key in a moment: the keys of a
namespace are 256), the budget of the namespace is: **at most twenty failed tries an hour for a namespace** (ten for the targets that
did not answer in the hour, ten more for the failures of the targets whose last result is an answer, which have a cap of their own: a name
that a team points at a server of its own that accepts any login, then at a victim, earns the exemption and spends it, and the alternation
costs at most those ten, with one name or with twenty; a host written in another case or with a final dot is the same target). A check is
reserved before the call, so that workers that run together do not add up, and only one worker asks a target at a time: the others say that
the check is under way and ask again soon, which is neither a failure nor a wait; and **one check of a team runs at a time for a
namespace**, so that a namespace holds one worker of the four with its probes whatever the number of its Suites. A call that panics releases its reservation. A check
of a team starts only when the pass has at least the time of a check and a second left (six seconds): it then runs under a timeout of its
own, five seconds, and not under the deadline of the pass, so that only the stop of the reconcile cuts it, and a call that times out is an
answer that is charged. A team cannot make a target cost nothing by making the pass late with a slow service of its own. What is not
started is a cut, which counts for nothing, and a Suite whose checks are cut is asked again after a delay that doubles from five seconds
to five minutes. The S3 probes of a team make one try for each question where the library tries ten times (at most three requests when no
region is set: the location, the HEAD, the CORS rules); the admin's own keep the retries of the library. A residual that stays: the budget of the buckets that are not there is 40 an hour, and a key that answered is exempt from it, so a namespace
whose buckets vanish after they answered can charge one more for each of its exempt keys (at most 256 keys); and a check that is put off
may report the kept answer once when it meets the begin of another worker. Another: the time
that a team makes a check take decides whether the next one starts, a server of a team sees when the requests arrive, and the time that the
status takes to be written shows how long the call took (a refused, a filtered and an open port differ by it). Another: with no list a missing
bucket is charged to its own budget (40 an hour) and any other failure to the twenty tries an hour, so a team that reaches the limit of one
learns which kind of answer it was getting; the two are not told apart in any text, and the bound is the budgets. Behind `HTTPS_PROXY` the
proxy is asked for the name as the team wrote it, and not for the absolute name that the operator checks and dials: the resolver of the
proxy must not apply the search domains of a cluster (an admin's proxy resolves names on its own network). The keys of the backoff are at most 256 for a namespace and 4096 in all, and
a team that makes up names loses its own. The backoff is in the memory of the operator: it starts again with a restart or a change of leader.
N namespaces of one tenant give N times as many tries, which is bounded because a team cannot enrol a namespace itself (ADR-0028, S9,
verified live on the single-node cluster on 2026-12-13).

What stays until `v0.12`: a team that knows the address of a pod or a Service of another team can send it one `GET /` (OpenSearch), a Redis
`AUTH` and `PING` (Valkey) or a PostgreSQL login with credentials of its choice, and read only whether it worked, as one fixed text, after a
failure at most once every one to fifteen minutes for a target and twenty times an hour for a namespace.
What the checks send is bounded in what it can say to a service that is not the one that was named: the user, the password and the database
name hold no CR, LF or NUL (they are refused before any connection), and a Valkey that has a password is first sent a fixed `PING` and gets its
`AUTH` only if the first line of its reply is exactly what a Redis gives: `+PONG`, or an error that starts with `-NOAUTH`, `-WRONGPASS`, `-ERR` or
`-NOPERM`. A line-oriented service (a cache that says `ERROR`) and a service with a banner (a POP3 server says `+OK`) are sent three fixed lines
and no credential. What stays is a service that answers a `PING` as a Redis does and is not one (a proxy that says `+PONG` to anything), and a line service with no
banner that answers a command that it does not know with `-ERR …`: it then
reads the lines of an `AUTH` (`*3`, `$4`, `AUTH`, the user and the password, each its own line), a word of the team's choice one at a time,
which is the residual that `v0.12` closes with the list. `v0.12` limits `allow-operator` to
the ports that the operator uses and adds a list of the external PostgreSQL, Valkey and OpenSearch hosts, as `allowedS3Endpoints` is for S3
(WP-0013: the ports alone do not close it, since 5432 and 9200 stay open to every team; only the list does).

The operator never calls the loopback, link-local, multicast or metadata addresses. Fixes after the independent review of `d5-v2` (lsn-main and lsn-security, 2026-12-13):
- What a team writes is bounded before it is read: `destinationPath` is at most 1024 characters, `endpointURL` 2048, a bucket name is
  one of S3 (3 to 63 characters, `[a-z0-9.-]`), and the answers that the operator remembers are keyed by a hash of the namespace, the
  Secret, the endpoint and the bucket, so that no edit of a team grows the memory of the operator.
- The answer of a key is the answer of that version of its Secret: within the floor of a minute, another version is "not yet" and the
  operator asks again after what is left of it. A version is never recorded from an answer that another version made.
- A database that runs, whose destination and endpoint are those that its key opened, is never stopped by an advisory check that fails
  after a change of its Secret, or by settings that cannot be read: its object store is left as it is, nothing new is recorded, and a
  Warning (`BackupKeyUnverified`, `BackupSettingsKept`) says so; the key is asked again.
- The external object storage and the backups answer a team with one of four fixed texts, and never with what the network said; the
  same answer is kept for a minute for a namespace, a Secret, an endpoint and a bucket (the floor is per key of the answer cache: a team that
  varies the region or the Secret asks again), and only the failures of a bucket are spaced, 1 to 15 minutes as for the other checks. A wait is
  a pending check, never a success. With no list, a bucket that waits, for whatever reason, reads the one text of any failure and no time, as a
  failure and a bucket that is not there do, and the name of the bucket is written in one form (cut at 64 characters) in all of them; with a
  list, a bucket that waits for its own failures says that the last check failed and when it is asked again, one that waits for the budget
  of the namespace is pending, with the time, and a wait of the backups for a failure of the key says the refusal that the failure said.
  **With no list** the endpoint of a team can be any HTTP host of the network, so an answer is accepted only when it is the answer of an
  S3 service (an `x-amz-request-id` or an `x-amz-bucket-region` header: MinIO, Ceph and AWS send them): a web server answers 200 or 404 to
  any path, and neither tells anything. **With a list or not**, a bucket that is not there is a failure that is charged to its key, with no exemption:
  a 404 that costs nothing would let a team test names of buckets on a shared service that the admin listed, at thousands an hour. It is
  counted in **a budget of its own**, 40 an hour for a namespace, and not in the twenty failed tries: past it the S3 checks of the
  namespace (the storage and the backups) wait for the hour to give one back, with no request, and its PostgreSQL, Valkey and OpenSearch
  checks are not deferred by it. A bucket that answered (its key's last result is an answer) is not stopped by it, so a namespace at the limit keeps
  the Suites that work; one failure, a missing bucket included, puts the key back under it. A namespace therefore learns of at most 40 buckets that are not there an hour, whatever the names that it makes up.
  Four buckets that a Suite asks for before they are made use about 30 of them in the first hour (each key waits 1, 2, 4, 8, 15 minutes), so
  a bucket made late is seen within the wait of its key.
- The proxy of the environment of the operator (`HTTPS_PROXY`, set by OLM from the cluster `Proxy`) is the only address that the dial
  lets through unchecked; behind it the dial sees nothing else, so the name of a team is checked before the request, and the proxy is
  the only control after it (a name that rebinds with a zero TTL gets past the check, since the proxy resolves it again): it must refuse
  the addresses that the cluster admin does not want a team to reach, for `NO_PROXY` hosts too, which stay under the dial guard. The
  guard of the operator itself refuses the loopback, the link-local, multicast and metadata addresses (the WireServer of Azure
  included), and the IPv6 forms that carry them (NAT64, the NAT64 prefix of local use, IPv4-compatible, IPv4-translated, 6to4); it does
  not refuse the private ranges, the pod network or the service network, which `allowedS3Endpoints` keeps teams off.
Second round of fixes (lsn-main, lsn-security, 2026-12-13):
- With a list, AWS is allowed only when it is listed (`https://s3.amazonaws.com` covers its regional hosts), for the backups and for the
  external object storage alike; with no list, the backups go to AWS only, and the external object storage of a team follows the names
  that a team may use for its other external services (round 9, S6; condition `S3EndpointsOpen`): a host with a domain, or a service of
  its own namespace. A service of another namespace is listed by the admin, who then owns the names. What the platform wrote is not
  limited. (The first version of this rule left the external storage with no limit when the list was unset.) Decided by the user on
  2026-12-14 (asked by lsn-main).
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
- A pass spends at most twelve seconds on all its checks of the services of a team (the object storage, the buckets of the backups,
  PostgreSQL, Valkey, OpenSearch), as one deadline that starts with the first of them and that a caller who waits for the call of another
  worker is under too (a caller of a key of the platform whose call was cut asks the service itself, at most `flightRetries` = 2 times, and one
  that has less time than the call under way is given the last answer, not older than ten minutes); a check that the pass has no time for is not started: it says "the checks of this pass ran out of time", and is no failure of the
  service, and it does not start the wait of the failures. Each check is at most five seconds (two for each step of an S3 call and for the connection of an OpenSearch; PostgreSQL has its own five), and the
  Suites are reconciled by four workers and the platforms by two.
  **Worst case of the pass budget** (what a team controls is how slow its own services are, and how often a pass runs):
  - There are four workers for the Suites (`suiteWorkers`), which is 14 400 seconds of worker an hour, in one first-in first-out queue
    where a Suite is never reconciled by two of them at once. A pass of a Suite costs at most twelve seconds of one worker for its checks.
  - A Suite that is ready is asked again every ten minutes (`infraResyncDelay`), and at every change of what it owns or of itself, which a
    team can make as often as the API server allows. The operator sets no limit on the number of Suites of a namespace.
  - **The probing time of a namespace** is limited to 600 seconds an hour (a leaking bucket, which gives back a sixth of a second a second):
    the real time of every check of a team, a cut one and a panic included, is charged to its namespace, and a namespace that has used it
    is not asked for anything until it has leaked. What is deferred decides nothing: no Secret is written or removed, a Suite that runs
    keeps its state (a check that is put off keeps the last good answer that it had to the same inputs, the same digest, for up to thirty
    minutes: `okKeep`; a new key or a changed input is pending), and the condition says "not asked again before this time; next check at" (pending, not a failure). The namespaces are
    kept like the failures are (at most 4096), and one that has used half of its time, half of its failures, half of the failures of its keys
    that answered, or half of its buckets that are not there is never the one that goes; when no namespace may go, a new one is deferred. It is a brake on the time that a team takes from the others, not on what it may guess.
  - **Why 600 seconds**: an honest namespace of four Suites whose services all take eleven seconds (a pass of twelve) and that are asked
    every ten minutes takes 4 x 6 x 12 = 288 seconds an hour; 600 is twice that, rounded. Services that answer in milliseconds take nothing.
  - **A good answer of a PostgreSQL, a Valkey or an OpenSearch** is served for a minute to the same inputs: the digest of the target, the
    user, the password, the TLS settings and the endpoint. Another password is another question, and a failure ends what was good. So an
    edit loop on a Suite asks a slow service once a minute at most, not at every edit.
  - **Effect on the others**, for N namespaces that spend all their time. One check of a team runs at a time for a namespace
    (`namespaceInFlight`, `begin` in `external_check.go`): the other Suites of a namespace, whatever their number, are told at once that the
    check is under way (a cut, no wait: the same for a bucket that another Suite asks, `answers.check`), so they cost a worker the
    moment of a reconcile and not a pass of twelve seconds, and **a namespace holds at most one worker of the four with its probes**
    (a quarter of the workers at one instant, 600 seconds an hour at most). The rows are the same for one Suite or four of a namespace.
    The wait of a full queue is one place of twelve seconds for each namespace that probes, on four workers:

    | N | most that they ask an hour | share of the four workers | most that another tenant waits |
    |---|---|---|---|
    | 1 | 600 s | 4 % | 3 s |
    | 10 | 6 000 s | 42 % | 30 s |
    | 50 | 30 000 s | 208 % | 150 s |

    Without the limit a single namespace of four Suites could hold all four workers. With it, **24 namespaces at the limit** are needed
    to hold them (24 x 600 = 14 400), and fewer than that leave the others a share of the queue, but **the longest wait of a full queue
    is not brought down by it**: at N = 50 the others wait up to two and a half minutes if all 50 are at their limit together. That
    residual of `v0.11` is bounded by the number of namespaces that the admin enrols (a team cannot enrol one, ADR-0028, S9), and it is
    closed by a pool of workers of its own for the checks (WP-0013, `v0.12`).
  - **Residual of `v0.11`: slow services that work.** A Suite whose services work but answer slowly (about 2 to 3 seconds a check) and that
    has many checks (nine or more: PostgreSQL for each database, Valkey, OpenSearch, the buckets) may never get ready. A pass starts only
    the calls that fit with six seconds left of its twelve, so it starts three or four; the delay after a pass with cuts doubles from five
    seconds to five minutes, past the minute that a good answer is served, so the same first checks run in every pass and the others never do.
    The probing time of a namespace bounds what a slow service costs the others, so the delay no longer has to; the fix is the pool of
    workers of its own for the checks and a delay that does not grow while a pass moves on (WP-0013, `v0.12`).
  - A good answer that is served skips the call: a password revoked on the server, a change of its address or of the policy on the names
    shows up to a minute late.
- What a server of a team sends is read up to a bound: a line of 512 bytes (Valkey), a message of 64 KiB and 1 MiB for a whole login (PostgreSQL), 256 KiB of an
  answer and 64 KiB of headers (S3, OpenSearch).
- The record keeps the NAME of the Secret and the retention with which the bucket was opened, and a lost object store is made again with
  them, never with a Secret that was written to the settings since and was not checked. A database whose record predates them (a legacy
  database, or one made by an earlier `v0.11` candidate) follows the settings: it is trusted with the Secret of the settings only while
  that Secret is at the version that opened the bucket; otherwise the object store is not made again, the Suite says so, and a key that
  opens the bucket makes it again. It is made again whatever is decided about the settings that are
  written now, a refusal included, and a refusal of new settings leaves the warning about the key of a database that runs.

## Amendment (2026-12-19): the operator checks the buckets of the apps, it does not make them

The table above said that the operator makes "a bucket, or a prefix, per app". It does not, and no code does: the operator has no
managed object storage (the `obc` provider is planned for `v0.12`, see the user guide on infrastructure). The admin of the cluster
makes one bucket per enabled app and names it in the settings of the `Suite` (`bucket.docs`, `bucket.drive`, `bucket.messages`,
`bucket.grist` from the Grist work, WP-0014 T5); the operator checks each one with the keys of the apps (`HeadBucket`, and the CORS rules where an app needs them), under
the budgets of D5. What the table calls the isolation of S3 is therefore the duty of the admin: one key for each bucket, limited to it.
The operator proves that a key opens its bucket, not that the key is limited to it (as for the backups, above).

Grist keeps its documents in one bucket with versioning (its snapshots are the object versions, ADR-0031). From WP-0014 T5, the operator reads the
versioning of that bucket and never turns it on: a bucket that is not versioned holds back the creation of Grist only, with the reason
`BucketNotVersioned`, and the other apps of the `Suite` keep their state.

The prefix in the table is not offered for the apps: a prefix needs `s3:ListBucket` on the whole bucket, which is the reason of the
amendment of 2026-12-13 for the backups. A provider that has no bucket for each tenant is a compatibility question for the admin, not
something that the operator fixes.

## Amendment (2026-12-22): one S3 key for every app, and the platform-default external services of Grist

The table of the decision says that the key of an app opens its bucket and nothing else. The code does not do that: a `Suite` has one `credentialsSecretRef` for its object storage, and every app of the `Suite` gets it
(`suite_infra.go`). The same holds for an external PostgreSQL: one user for the whole `Suite`. This stays true until the user decision of 2026-12-22 (D1) is done: credentials of the S3 service per app, an API addition, in v0.12 and
before Grist is turned on for real tenants. Until then it is a residual, documented here and in ADR-0031, and accepted for the lab only. It matters most for Grist, whose pyodide sandbox runs the formulas of documents.

Until option 1 is implemented (D5 slice 2, WP-0013), a platform-default external PostgreSQL or S3 gives every `Suite` the same database, the same bucket and the same credentials. The user decided on
2026-12-22 (D2) that Grist refuses such a platform-default service, with a condition that says why, until that slice is done; it fails closed. Grist alone refuses it: Docs, Drive and Messages keep that sharing
between Suites on a platform-default external service until D5 slice 2, a known open residual (WP-0013, D5). D2 stops the default, not a deliberate copy of credentials that a team already holds: they are in the connection Secrets of its Docs, Drive and Messages on that platform default, and a team that copies them into a
Suite-level component, or into a standalone Grist, reaches the shared server on purpose. That is the same residual, and D2 cannot close it.
