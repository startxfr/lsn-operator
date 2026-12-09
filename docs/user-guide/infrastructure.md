# Infrastructure components

A `Suite` needs PostgreSQL, Valkey and S3 object storage for its apps, and OpenSearch for
Messages. Each component is either **managed**, created by the operator through a
provider, or **external**, given by you. The operator then writes the
[connection Secrets](connections.md) of the apps.

> Status: from operator `v0.4`, the `Suite` provides PostgreSQL (CloudNativePG), Valkey
> (built in) and external S3. OpenSearch comes in `v0.6`; managed object storage through
> ObjectBucketClaim comes later. Until `v0.7` you still create the app resources, such as
> `Docs`, yourself, naming the Secrets that the `Suite` writes.

## Where components are set

`SuitePlatform.spec.components` holds the defaults for every `Suite` of the platform.
`Suite.spec.components` overrides them per `kind`, field by field: a field set on the
`Suite` wins, the others come from the platform.

| `kind` | Managed `provider` | Managed by the operator | External |
|---|---|---|---|
| `postgresql` | `cnpg` | One CloudNativePG `Cluster` per `Suite`, PostgreSQL 16, one role and one database per enabled app | Your server, one database per app |
| `valkey` | `builtin` | Two StatefulSets per `Suite`: a durable one (append-only file, no eviction) for the Docs collaboration server, and a cache | Your Valkey or Redis |
| `objectStorage` | `obc`, or `auto` | Not yet: reported as `ProviderMissing` (planned after `v0.4`) | Your S3 service, one bucket per app |
| `opensearch` | `opensearch-operator` | From `v0.6`; in `v0.4` a `Suite` with Messages only checks that the provider is installed | From `v0.6` |

The operator never installs a provider. When a managed component needs a provider whose
API the cluster does not serve, the `Suite` reports `ProviderAvailable=False`, reason
`ProviderMissing`, naming it.

## Sizes

Managed components take three optional fields. CEL refuses them on an external component.

| Field | Applies to | Default |
|---|---|---|
| `instances` | `postgresql` only | 1 |
| `storage: {size, storageClassName}` | `postgresql`, durable `valkey` | 10Gi for PostgreSQL, 1Gi for Valkey; the cluster default storage class |
| `resources` | `postgresql`, `valkey` | none |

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
backups come with `v0.8`.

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

An S3 service behind a private CA is not supported yet.

## Placement

The pods of a managed PostgreSQL and of a built-in Valkey follow the placement of the
`SuitePlatform`, where each field that `Suite.spec.placement` sets replaces the same field
(`nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints`,
`priorityClassName`). On a CloudNativePG cluster, the node selector, the tolerations, the
node affinity and the pod affinity terms go to its `affinity` section; CloudNativePG keeps
its own anti-affinity between instances.

## Status

| Condition | On | Meaning |
|---|---|---|
| `ProviderAvailable` | `SuitePlatform`, `Suite` | The providers of the managed components are served |
| `InfrastructureReady` | `Suite` | Every component is ready and the connection Secrets are written |

Reasons when `InfrastructureReady` is `False`: `ProviderMissing`, `ComponentNotReady`
(a managed component is being created) and `ComponentCheckFailed` (an external component
failed its check; the message never contains credentials).

A `Suite` is `Available` when its `SuitePlatform` is and its infrastructure is ready. While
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

> Warning: do not uninstall CloudNativePG with its CRDs while a `Suite` has a managed
> PostgreSQL. Deleting the `clusters.postgresql.cnpg.io` CRD deletes every CloudNativePG
> `Cluster` in the cluster, then their pods and volume claims, which the `Cluster` owns,
> whatever the `deletionPolicy`; with a storage class whose reclaim policy is `Delete`, the
> default of most classes, the data is lost. The `Suite` reports `ProviderMissing`. When
> CloudNativePG is installed again, the `Suite` creates an empty cluster with the same
> passwords, from its connection Secrets. Upgrade CloudNativePG in place, never by an
> uninstall, and back up the databases first.
