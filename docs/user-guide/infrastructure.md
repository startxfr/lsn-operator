# Infrastructure components

A `Suite` needs PostgreSQL, Valkey and S3 object storage for its apps, and OpenSearch for
Messages. Each component is either **managed**, created by the operator through a
provider, or **external**, given by you. The operator then writes the
[connection Secrets](connections.md) of the apps.

> Status: from operator `v0.4`, the `Suite` provides PostgreSQL (CloudNativePG), Valkey
> (built in) and external S3; from `v0.6`, OpenSearch for Messages; since `v0.7`, it also
> creates the resources of its apps on these Secrets. Managed object storage through
> ObjectBucketClaim comes in `v0.12`.

## Where components are set

`SuitePlatform.spec.components` holds the defaults for every `Suite` of the platform.
`Suite.spec.components` overrides them per `kind`, field by field: a field set on the
`Suite` wins, the others come from the platform.

| `kind` | Managed `provider` | Managed by the operator | External |
|---|---|---|---|
| `postgresql` | `cnpg` | One CloudNativePG `Cluster` per `Suite`, PostgreSQL 16, one role and one database per enabled app | Your server, one database per app |
| `valkey` | `builtin` | Two StatefulSets per `Suite`: a durable one (append-only file, no eviction) for the Docs collaboration server, and a cache | Your Valkey or Redis |
| `objectStorage` | `obc`, or `auto` | Not yet: reported as `ProviderMissing` (planned for `v0.12`) | Your S3 service, one bucket per app |
| `opensearch` | `opensearch-operator` | One `OpenSearchCluster` per `SuitePlatform`, shared by its `Suite`s with Messages, each with its own user and index prefix; or one per `Suite` with `dedicated: true` | Your OpenSearch, with a user for the `Suite` |

The operator never installs a provider. When a managed component needs a provider whose
API the cluster does not serve, the `Suite` reports `ProviderAvailable=False`, reason
`ProviderMissing`, naming it.

## Sizes

Managed components take three optional fields. CEL refuses them on an external component.

| Field | Applies to | Default |
|---|---|---|
| `instances` | `postgresql`, `opensearch` (nodes) | 1 |
| `storage: {size, storageClassName}` | `postgresql`, `opensearch`, durable `valkey` | 10Gi for PostgreSQL, 20Gi per OpenSearch node, 1Gi for Valkey; the cluster default storage class |
| `resources` | `postgresql`, `opensearch`, `valkey` | none |

```yaml
spec:
  components:
    - kind: postgresql
      managed: true
      provider: cnpg
      instances: 2
      storage: {size: 20Gi}
```

The Valkey cache keeps no data, and runs one replica, as does the durable Valkey. PostgreSQL
backups to S3 come with `v0.10` ([Upgrading a Suite](upgrading.md#backups-of-the-databases)). OpenSearch needs 3 nodes at least to stay available when one
fails: its cluster managers need a quorum.

## OpenSearch

Messages searches its mails in OpenSearch, run by the
[OpenSearch operator](https://github.com/opensearch-project/opensearch-k8s-operator)
(`opensearch.org/v1`, tested with its chart `3.0.14` and OpenSearch `2.19.2`), which you
install. By default the `Suite`s of a platform share one cluster, `<platform>-opensearch`
in the platform namespace, created by the `SuitePlatform` when its first `Suite` enables
Messages, and deleted only with the platform. The settings of the `opensearch` component
of the `SuitePlatform` size it, and it takes the placement of the platform.

Each `Suite` gets, next to the cluster, an OpenSearch user `<namespace>.<name>` and a role
that allows only the indices `<namespace>_<name>_*`, its index prefix: Messages puts the
prefix before the name of its index. A `Suite` cannot read or write the indices of
another. The role holds what Messages needs: `crud`, `create_index`, `indices:admin/get`
and `indices:admin/delete` on its indices, and nothing at the cluster level.

Sharing needs a Messages that reads the prefix, which its suite release declares with the
capability `opensearch-index-prefix`. Without it, the `Suite` reports `SearchReady=False`,
reason `ComponentCheckFailed`, and asks for a dedicated cluster; the operator never falls
back to one by itself. A dedicated cluster, `<suite>-opensearch` in the `Suite` namespace, with the
placement of the `Suite`:

```yaml
spec:
  components:
    - kind: opensearch
      managed: true
      dedicated: true
      instances: 3
      storage: {size: 50Gi}
```

An external OpenSearch takes an `https://` endpoint and a credentials Secret with
`username` and `password`; give that user the same rights on the indices
`<namespace>_<name>_*`.

**On OpenShift**, the OpenSearch image runs as the user 1000, which only the SCC
`lsn-opensearch` of the cluster baseline allows (lsn-startx-context
[ADR-0020](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0020-opensearch-dedicated-scc.md)).
In each namespace that runs a cluster, the platform namespace and, for a dedicated
cluster, the `Suite` namespace, create the ServiceAccount `opensearch` and grant it that
SCC:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: opensearch, namespace: <namespace>}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-scc-lsn-opensearch, namespace: <namespace>}
rules:
  - apiGroups: [security.openshift.io]
    resources: [securitycontextconstraints]
    resourceNames: [lsn-opensearch]
    verbs: [use]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-scc-lsn-opensearch, namespace: <namespace>}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-scc-lsn-opensearch}
subjects:
  - {kind: ServiceAccount, name: opensearch, namespace: <namespace>}
```

The operator creates none of them. It checks the ServiceAccount, and asks the API server
whether it may use the SCC; until then it creates no cluster, and the platform reports
`ProviderAvailable=False`, reason `ProviderMissing`, naming what is missing. The sysctl
`vm.max_map_count` of the nodes is the platform's job too.

When a `Suite` is deleted, its OpenSearch user, role and binding go, whatever its
`deletionPolicy`, but its indices stay in the shared cluster: delete them with the admin of
the cluster (Secret `<cluster>-admin`) if you do not keep them. A dedicated cluster
follows the `deletionPolicy` like the other components.

## PostgreSQL

A managed PostgreSQL is one CloudNativePG cluster per `Suite`, named `<suite>-postgresql`,
running PostgreSQL 16. Each enabled app gets a login role named after it (`docs`,
`drive`, `messages`) and its database; Docs also gets `docs_yhub`, the database of its
collaboration server, owned by the `docs` role. The password of a role is generated once
and kept in the app's database connection Secret, which CloudNativePG reads: change it
there and CloudNativePG applies it. A database is kept when its `Database` object is
deleted. The apps verify the server certificate (`verify-full`) against the CA that
CloudNativePG creates for the cluster; only its certificate is copied, never its key.

An external PostgreSQL holds one database per app, created by you:

```yaml
spec:
  components:
    - kind: postgresql
      managed: false
      external:
        endpoint: postgres.example.com:5432   # the port defaults to 5432
        sslMode: verify-full                  # default; or verify-ca, require, disable
        caSecretRef: {name: acme-postgresql-ca}   # key ca.crt
        settings:
          database.docs: docs                  # defaults: the app name
          database.docs-collaboration: docs_yhub   # default: <docs database>_yhub
          database.drive: drive
          database.messages: messages
        credentialsSecretRef: {name: acme-postgresql}
```

The Secret holds `username` and `password`; the apps use these credentials. By default
the server certificate must be signed by the CA of `caSecretRef` and name the endpoint
host (`verify-full`); `caSecretRef` is required unless `sslMode` is `require` (encrypted,
not verified) or `disable`. Both Secrets are in the `Suite` namespace, or in the platform
namespace for a platform default.

The operator logs in to each database as the apps would, with the same TLS, and copies
the credentials, the sslmode and the CA into the connection Secrets. A failed login
gives `InfrastructureReady=False`, reason `ComponentCheckFailed`, naming the database.

> Limit: the Docs collaboration server has no `verify-ca` mode; with `verify-ca` it also
> checks the host name, like `verify-full`. Prefer `verify-full`.

## Valkey

A built-in Valkey is two StatefulSets in the `Suite` namespace, each with one pod and its
own generated password, running `valkey/valkey` 8.1:

- `<suite>-valkey-durable`, for what must survive a restart: the Celery task queues of
  the apps (outbound and inbound mail for Messages) and the live state of collaborative
  documents in Docs. Append-only file on a volume (`storage`, default 1Gi), no
  eviction: when it is full, writes fail rather than lose tasks.
- `<suite>-valkey-cache`, for the caches and the sessions of the apps. It keeps no data
  (a restart signs the users out) and, with a memory limit in `resources`, uses four
  fifths of it and evicts the least recently used keys.

Each app has a database of its own in each instance (cache: Docs 1, Drive 2, Messages 3;
durable: Docs 0, Drive 2, Messages 3).

The size of the volume is set when the `Suite` creates it; a later change of `storage`
does not resize it. With `deletionPolicy: Delete` the volume goes with the `Suite`.

An external Valkey or Redis serves both uses, or two servers do:

```yaml
spec:
  components:
    - kind: valkey
      managed: false
      external:
        endpoint: valkey.example.com:6379          # the port defaults to 6379
        settings:
          durableEndpoint: valkey-durable.example.com:6379   # optional
        credentialsSecretRef: {name: acme-valkey}  # keys password, optional username
```

The durable server holds the task queues and must not evict keys (`noeviction`, or a
`volatile-*` policy when it also holds the caches). The operator authenticates and sends `PING` to each server; a
failure gives `InfrastructureReady=False`, reason `ComponentCheckFailed`. TLS to an
external Valkey is not supported yet.

### Grist

Grist (ADR-0031) keeps in Valkey which worker serves which document, and the sessions of its users, and Valkey has no way to give a client a part of
a server: a client that has the password reads and writes every database of it. So Grist never shares a Valkey. Its Valkey is a third instance
of the `Suite`, next to the cache and the durable one (`<suite>-valkey-grist`), that the operator builds in the namespace of the `Suite`
**whatever the `valkey` component says**: with an external Valkey, Docs, Drive and Messages use it, and Grist keeps its own. It has a password of
its own, generated once, which only that Valkey and the Secret `<suite>-grist-cache` hold. It keeps its data on a volume (the sessions of the users of
Grist are in it, and so is the routing of its documents to its workers); the size (`1Gi`) and the storage class (the default of the cluster) are the
operator's, and a size or a class that you write for the `valkey` component does not apply to it. **If you lose that volume, every user of Grist is
logged out** and signs in again; no document is lost, since the documents are in the bucket. It evicts nothing. With the NetworkPolicies of the platform,
only the pods of Grist reach it, on port 6379, as far as the namespaces of your cluster go: the pods of the operator and of monitoring (the policies that
let them into every pod of the namespace) reach it as they reach every other pod. Without the platform policies, the password is its only protection.

## External S3

You create one bucket per enabled app, and the CORS rules of the buckets that browsers
upload to. The operator needs no right to create them: it checks them.

```yaml
spec:
  components:
    - kind: objectStorage
      managed: false
      external:
        endpoint: https://s3.eu-west-3.amazonaws.com
        settings:
          region: eu-west-3
          bucket.docs: acme-docs
          bucket.drive: acme-drive
          bucket.messages: acme-messages
          # signatureVersion: s3v4 (default)
        credentialsSecretRef: {name: acme-s3}
```

- `endpoint` is a URL. The apps address their bucket path-style on it: on AWS, give the
  regional endpoint.
- Each `bucket.<app>` is written in lower case, as S3 names are: a name with an upper-case
  letter is refused before any call (from `v0.11.1`), as the bucket of the backups is.
- The Secret `acme-s3`, in the `Suite` namespace, holds `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY`. For a platform default, it is in the platform namespace.
- The credentials need `s3:ListBucket` and `s3:GetBucketCORS` on each bucket for the
  checks, and `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on its objects for the
  apps.
- CORS: Drive and Messages upload from the browser with presigned `PUT` requests. Their
  buckets need a rule that allows the app origin, such as `https://drive.acme.example.com`,
  with the method `PUT` and the headers `*`. Expose the `ETag` header as well: Messages
  reads it for multipart imports. Docs uploads through its backend, so its bucket needs
  no CORS rule. No app sends a cross-origin `GET`: downloads go through the media
  proxies of the apps.

```json
[{"AllowedOrigins": ["https://drive.acme.example.com"], "AllowedMethods": ["PUT"],
  "AllowedHeaders": ["*"], "ExposeHeaders": ["ETag"]}]
```

The operator checks each bucket (`HeadBucket`) and the CORS rules of the Drive and
Messages buckets (`GetBucketCors`), with the credentials of the apps and path-style
addressing, as the apps do. The origin of an app is `https://` and its hostname
(`spec.apps.<app>.hostname`, or `<app>.<domain>`). A missing bucket or rule gives
`InfrastructureReady=False`, reason `ComponentCheckFailed`, with the expected rule in
the message. When the credentials cannot read the CORS rules (no `s3:GetBucketCORS`), the
message says so; the operator does not skip the check. An app whose bucket exists gets
its connection Secret even while its CORS rule is missing or unreadable; uploads from the
browser fail until the rule is there.

**The bucket of Grist** is `bucket.grist`: one bucket for the documents, with **versioning enabled**, because the snapshots of a document are the
versions of its object. The credentials need `s3:GetBucketVersioning` on it as well. The operator only reads the versioning, with the keys of the
app: it never sets it, and it never writes the connection Secret of Grist (`<suite>-grist-object-storage`) for a bucket that is not versioned,
or whose versioning it cannot read. The condition `GristInfrastructureReady` of the `Suite` is then `False` with the reason `BucketNotVersioned`
and a message that says which of the two it is, and **only Grist waits**: it is not created, and the other apps and the infrastructure of the other apps
keep their state (`InfrastructureReady` does not mention it). `GristInfrastructureReady` also tells when the bucket of Grist cannot be reached
(`ComponentCheckFailed`) or its Valkey is not ready (`ComponentNotReady`). A Grist that already runs is kept in step whatever the condition says.
Enable versioning on the bucket, or give the credentials the right to read it. On a PostgreSQL that the operator
manages, the database and the role of Grist are `grist`; on an external PostgreSQL, the database is `database.grist` (`grist` by default) and the login is the one user of the
component, shared by every app of the Suite.

**Turning Grist off deletes the `Grist` resource and keeps the data.** A `Suite` that disables Grist deletes the `Grist` resource that it made, and with it its workloads (the deletion is in the foreground: the Deployments,
the StatefulSet and the pods go before the resource, whatever other finalizer holds it). The operator does the same, whatever the state of the rest of the `Suite`, when it runs without `--enable-grist`: the flag is a kill switch
for what a `Suite` made, and the `Suite` says it once in the event `GristDeleted`. A Grist that no `Suite` made is not touched. What the operator made around the resource stays until you remove it by hand:
the claims of the doc workers (the volume claim templates of a StatefulSet are not garbage-collected), the Valkey of Grist (StatefulSet, volume and the Secret `<suite>-valkey-grist`), the connection Secrets
`<suite>-grist-database`, `<suite>-grist-cache` and `<suite>-grist-object-storage` (the Keycloak client of Grist and its oidc Secret `<suite>-grist-oidc` go with the Grist, when the identity step of the `Suite` runs), the database and the role `grist` in PostgreSQL (the role can still log in with the password of `<suite>-grist-database`) and the documents in the bucket. Two events say what cannot proceed:
`GristDeleteHeld` (a finalizer that is not the operator's holds the `Grist`: its workloads are deleted first, and the `Grist` resource itself stays until that finalizer is removed; check that its pods are gone) and `GristKillSwitchForbidden` (the operator may not delete Grist in a
namespace that is no longer enrolled for the platform: enrol it again, or delete the `Grist` by hand; it keeps running until then).

**Grist does not run on a service that the platform gives to every Suite.** Until the isolation per `Suite` is done (ADR-0024, D5 slice 2), a `Suite` that enables Grist must have its own PostgreSQL and its own object storage
in `spec.components`: an external one with its own endpoint and credentials, or a managed PostgreSQL. If the effective PostgreSQL or object storage is an external service that the `SuitePlatform` gives to every `Suite`
and the `Suite` lists no component of that kind, the `Suite` makes nothing for Grist (no database, role, Valkey, bucket or Secret) and `GristInfrastructureReady` says `False` with the reason `PlatformDefaultServiceRefused`;
the other apps are not affected. This stops the default, not a deliberate copy of credentials that a team already holds (the existing residual of D5).

**The Valkey of Grist has a memory of its own.** Its memory limit is 256Mi (request 128Mi) and its `maxmemory` 80% of it, whatever the Valkey component of the `Suite` or the platform says (an external component has no
resources and Grist always runs its own instance). The volume is 1Gi. The instance keeps `noeviction` and an append-only file: when it is full it refuses writes rather than evict.

An S3 service behind a private CA is not supported yet.

## Placement

The pods of a managed PostgreSQL, of a built-in Valkey and of a dedicated OpenSearch
follow the placement of the `SuitePlatform`, where each field that `Suite.spec.placement`
sets replaces the same field
(`nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`,
`priorityClassName`). On a CloudNativePG cluster, the node selector, the tolerations, the
node affinity and the pod affinity terms go to its `affinity` section; CloudNativePG keeps
its own anti-affinity between instances. The shared OpenSearch takes the placement of the
`SuitePlatform` only.

## Status

| Condition | On | Meaning |
|---|---|---|
| `ProviderAvailable` | `SuitePlatform`, `Suite` | The providers of the managed components are served |
| `InfrastructureReady` | `Suite` | Every component is ready and the connection Secrets are written, OpenSearch apart |
| `SearchReady` | `Suite` with Messages | OpenSearch is ready and the `search` Secret is written. Messages runs without search, so this condition does not change `Available` |

Reasons when `InfrastructureReady` is `False`: `ProviderMissing`, `ComponentNotReady`
(a managed component is being created) and `ComponentCheckFailed` (an external component
failed its check; the message never contains credentials).

A `Suite` is `Available` when its `SuitePlatform` is, its infrastructure and identity are
ready, and, since `v0.7`, its apps are Available (`AppsReady`, [deploying an
app](deploying-apps.md#created-by-a-suite)). While
a component is being created it is `Progressing`; with a missing provider or a failed
check it is `Degraded`, with the same reason and message as `InfrastructureReady`. A
`Suite` without apps needs no infrastructure.

## Connection Secrets

The `Suite` writes one Secret per enabled app and connection, in its namespace, named
`<suite>-<app>-<connection>`, such as `acme-docs-database` or `acme-docs-durable-cache`,
with the keys of [connection Secrets](connections.md). The database Secrets have the
`kubernetes.io/basic-auth` type. An app resource names them:

```yaml
spec:
  connections:
    database: {name: acme-docs-database}
    collaborationDatabase: {name: acme-docs-collaboration-database}
    cache: {name: acme-docs-cache}
    durableCache: {name: acme-docs-durable-cache}
    objectStorage: {name: acme-docs-object-storage}
```

## Deletion

`Suite.spec.deletionPolicy` decides what happens to the data when the `Suite` is deleted:
`Retain` (default) keeps the CloudNativePG cluster, the volumes and the password Secrets;
`Delete` removes them with the `Suite`.

**`Retain` does not keep the salt key of Messages.** The Secret `messages-generated` belongs to
the `Messages` resource, which goes with the `Suite`: the database that `Retain` keeps cannot
read its encrypted fields without that key. Back it up before deleting the `Suite`
([backups of the databases](upgrading.md#backups-of-the-databases)).

**How the `Suite` made again takes back its Secrets.** A Secret that a `Suite` released with `Retain` has no controller
and the label `lasuite.startx.fr/suite` of that `Suite`; the `Suite` of that name made again takes it back and replaces its
whole content. Known limit: a Secret released with `Retain` is recognised by its label, so anyone who can create a Secret of
that name and label before the new `Suite` can make the `Suite` take it; the `Suite` then replaces its whole content with
what it writes, which keeps the values that it reads from the Secret first (the password of a kept database, of the
Valkey, and of the admin and the user of a dedicated OpenSearch, which `Retain` must keep): whoever plants such a Secret
before the new `Suite` chooses those passwords. A controller that makes Secrets without an owner and with labels that a user chooses (External Secrets with
`creationPolicy: Orphan`, an Argo CD `Application`, the Helm release of a team) widens who can make such a Secret. An
unforgeable mark of the Secrets that `Retain` releases is planned for `v0.12`. Any
other Secret of a name that the `Suite` uses, which it does not control, stops it with `Degraded`, reason
`SecretNotControlled`, naming the Secret.

**What a deleted `Suite` leaves behind**, even with `Delete`:

- the Secrets you made yourself (the S3 credentials of the components, the backup credentials): the operator only
  refers to them, it never created them;
- the S3 buckets, which the operator never touches;
- **`docs-jwt-keys`**, the Secret that holds the signing key pair of Docs. It is not made by the operator: a Job of the
  Docs chart (the `jwt-keys` Job, in the `pre` phase) generates the pair and creates the Secret itself, so the Secret is in
  no inventory of the operator and has no owner, and it stays when the `Docs` goes. It holds the private signing key of
  Docs: delete it by hand with `kubectl -n <namespace> delete secret docs-jwt-keys` once the `Suite` is gone, above all
  before the namespace is reused by another team or deployed again, since a Docs that finds it signs tokens that the old
  pair also verifies. If you deploy Docs again in that namespace, the Job leaves an existing Secret alone and the same keys serve; delete it first to start with new ones (the
  tokens signed with the old pair no longer verify). The charts of Drive, Messages and the file scanner create no Secret
  at run time (checked on `2027.1.0-alpha.12`).

> Warning: do not uninstall CloudNativePG with its CRDs while a `Suite` has a managed
> PostgreSQL. Deleting the `clusters.postgresql.cnpg.io` CRD deletes every CloudNativePG
> `Cluster` in the cluster, then their pods and volume claims, which the `Cluster` owns,
> whatever the `deletionPolicy`; with a storage class whose reclaim policy is `Delete`, the
> default of most classes, the data is lost. The `Suite` reports `ProviderMissing`. When
> CloudNativePG is installed again, the `Suite` creates an empty cluster with the same
> passwords, from its connection Secrets. Upgrade CloudNativePG in place, never by an
> uninstall, and back up the databases first.
