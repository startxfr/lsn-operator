# Connection Secrets

An app resource (`Docs`, `Drive`, `Messages`, `FileScanner`) reaches its database, caches,
object storage and identity provider through **connection Secrets**, named in
`spec.connections`. A `Suite` writes them for its apps. An app resource created on its
own refers to Secrets that you write.

The keys do not depend on the app, and they match what the usual providers already write:
the application Secret of a CloudNativePG cluster for a database, and the Secret of an
ObjectBucketClaim for object storage.

> Status: the layout is fixed from operator `v0.3`. `Docs` uses it since `v0.3`, `Drive` and
> `Messages` since `v0.7`.

## Keys

| Connection | Keys | Notes |
|---|---|---|
| `database` | `host`, `port`, `dbname`, `username`, `password`; optional `sslmode`, `ca.crt` | PostgreSQL. A CNPG `<cluster>-app` Secret has these keys. `sslmode` is a libpq sslmode, such as `verify-full`; `ca.crt` is the CA of the server certificate. Without them the apps use the libpq default (`prefer`). |
| `collaborationDatabase` (Docs) | same as `database` | Database of the Docs collaboration server. Optional: by default it is `<dbname>_yhub` on the `database` server, with the `database` credentials, which then need the `CREATEDB` privilege, and `CONNECT` on the maintenance database `postgres`, through which the init Job of yhub creates it (CloudNativePG 1.31 no longer gives that to `PUBLIC`, see the [compatibility matrix](../compatibility.md)). With `collaborationDatabase`, which a `Suite` always gives, the database exists and yhub connects to it alone (from `v0.11.2`): `POSTGRES` names no database and `PGDATABASE` names it. |
| `cache` | `url` | Redis or Valkey URL, such as `redis://:password@valkey:6379/0`. |
| `durableCache` | `url` | Valkey with persistence, for the Celery task queues of the app and, in Docs, the live state of collaborative documents. Optional: by default the `cache` URL, which loses the queued tasks if that Valkey restarts without persistence. |
| `objectStorage` | `endpoint`, `region`, `bucket`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`; optional `signatureVersion` (default `s3v4`) | One bucket per app. `endpoint` is a URL, such as `https://s3.eu-west-3.amazonaws.com`: the apps address their bucket path-style on that endpoint, so give the regional endpoint on AWS. |
| `oidc` | `issuer`, `clientId`, `clientSecret`; optional `internalIssuer`, `ca.crt` | `issuer` is the realm URL as the browser reaches it, such as `https://sso.example.com/realms/acme`. `internalIssuer` is the same realm as the pods reach it, when they cannot use the public URL. `ca.crt`, which the operator writes for a managed Keycloak that it reaches over HTTPS on OpenShift, is the CA bundle that the pods trust: the system roots, the CA of the service certificates and `network.tls.trustedCASecretRef`; Docs, Drive and Messages mount it as `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, so it **replaces the trust store of the backend pods** (S3 and the other HTTPS endpoints still verify, since the system roots are in it). **The apps mount it only for the oidc Secret that the operator writes for that app of its Suite, and only when its `ca.crt` is, byte for byte, the bundle of the platform**: the Secret `<suite>-<app>-oidc`, with the labels of that Suite, that the Suite controls, for a Suite that gives no clients of its own, and whose `ca.crt` is the bundle that the platform gives now (read from its namespace and its status, which no team writes). Over HTTP the platform gives none, and no `ca.crt` is mounted. A `ca.crt` in any other oidc Secret is ignored, as it was before `v0.11`, since a file that you write has no system roots and would replace the whole trust store of the pods; for a private CA of an external Keycloak, use `network.tls.trustedCASecretRef`. The labels are not a proof: a standalone app that names a Secret with those labels is refused, and the client Secret that a `Suite` gives in `spec.identity.clients.<app>` is never mounted, whatever its labels (from `v0.11.1`; in `v0.11.0` its `ca.crt` was mounted when the team copied the labels of the operator onto it). A `ca.crt` that a team adds to the Secret of the operator, writes into a Secret that it creates before the Suite, or edits and makes immutable is not rendered (from `v0.11.1`): over HTTPS the app waits (`Progressing`, with `Available` as it was: it applies nothing, and its pods run as before) until the Suite writes the bundle again (and while the bundle of the platform is not there, rather than drop its CA); an immutable oidc Secret that the Suite controls is deleted and made again, while any other immutable Secret that the Suite controls is not: the Suite is `Degraded`, reason `SecretNotControlled`, until you delete it (a delete of a Secret that holds a credential that the Suite generated once, a database or Valkey password or the keys of the file scanner, gives a new one: read the [upgrade guide](upgrading.md) first); a `ca.crt` that is present but not used gives the warning event `CANotTrusted` on the app. For a `Suite` whose identity the operator manages, `issuer` and `internalIssuer` must be those of the platform too, or the app waits. A `Suite` that gives `spec.identity.clients` to a platform that manages the realms, unless it gives `spec.identity.external`, is refused (`ClientsNotAllowed`), and its apps wait rather than render those Secrets (from `v0.11.3`); an app rendered on them before keeps them until `clients` is removed. Each wait gives the warning event `OIDCSecretWaiting`. This holds at render time: the pods mount the Secret itself, so a writer that can update Secrets of the namespace can change what the running pods trust until the Suite writes the bundle back, a known limit of `v0.11.1` ([identity](identity.md)); a Secret that the Suite makes again rolls the pods. The operator also writes one per entry of `spec.identity.extraClients` of a Suite, `<suite>-<clientId>-oidc`, for an app that the Suite does not deploy ([identity](identity.md#clients-for-other-apps)). |
| `search` (Messages) | `url`, `indexPrefix`; optional `ca.crt` | `url` is the OpenSearch URL with the credentials of the user of the Suite, such as `https://<namespace>.<suite>:<password>@<cluster>.<namespace of the cluster>.svc:9200`, for `OPENSEARCH_URL`. `indexPrefix` goes before the name of each index, for `OPENSEARCH_INDEX_PREFIX`. `ca.crt` is the CA of a managed cluster; the `Suite` also writes it alone in the ConfigMap `<suite>-opensearch-ca`, for `OPENSEARCH_CA_CERTS`. Written by the operator from `v0.6`. |
| `apps` (Messages) | `driveURL` | The public URL of the Drive of the Suite, such as `https://drive.example.com`, for `DRIVE_BASE_URL`: Messages attaches files from Drive. Written by the `Suite` from `v0.7` when it runs both apps, as `<suite>-messages-apps`. The picker of Drive also needs Drive to serve it: from `v0.8.1` the `Suite` then sets `SDK_ENABLED` and `SDK_CORS_ALLOWED_ORIGINS` (the URL of Messages) in the values of Drive, unless its values set them; in `v0.8.0` set them yourself in `spec.apps.drive.values.backend.envVars` of the `Suite`, or the picker answers 404. Picking a Drive file in Messages makes its link public: see the [app notes](deploying-apps.md#app-notes). |
| `apps` (Docs, Drive) | optional `fileScannerURL`, `fileScannerIssuer`, `fileScannerPrivateKey`, `fileScannerWebhookURL` | The file scanner ([ADR-0018](../adr/ADR-0018-filescanner-in-a-suite.md)): its URL, such as `http://filescanner.<namespace>.svc`, the name of the app in the scanner's `JWT_ISSUER_KEYS`, the Ed25519 private seed of the app (base64url), and the origin of the app as the scanner reaches it, such as `http://docs-backend.<namespace>.svc`. With `fileScannerURL`, the app scans its uploads with the scanner and allows the in-cluster names of its backend Service; without it, the app keeps the Dummy backend, which reports every file safe. Written by the `Suite` from `v0.8` once its `FileScanner` is `Available`, as `<suite>-<app>-apps`. |
| `identitySync` (Messages) | `url`, `realm`, `clientId`, `clientSecret`; optional `ca.crt` | **Not written from `v0.12`** (F28). An operator before `v0.12` wrote it, as `<suite>-messages-identity-sync`, for the client `serviceaccount-messages`, which could manage the users of the realm; nothing gave it to Messages (no app field, no chart value), so Messages never used it. From `v0.12` the operator revokes that client and then deletes this Secret ([identity](identity.md#what-the-operator-owns-in-a-realm)). |

The operator passes passwords and keys to the app containers as references to these
Secrets; it never copies them into other objects. It reads only the values that end up in
the configuration of the app: `endpoint` and `bucket` of `objectStorage`, `issuer` and
`internalIssuer` of `oidc`, and `sslmode` and `ca.crt` of the databases. A CA is a public
certificate: the operator copies it into the ConfigMap `<app>-database-ca`, which the
pods mount. When one of these Secrets changes, the app is rendered again, and the pods
that read them at start roll: a hash of their data is a pod annotation of these
components (`lasuite.startx.fr/connections-hash`; in Docs, the backend with its workers
and Jobs, and yhub). The hash is keyed with a secret key that only the operator reads
(in the generated Secret of the app), so it tells nothing about the credentials. The backend Jobs run again before the pods roll.

## Example

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: docs-db
  namespace: acme
stringData:
  host: postgres.acme.svc
  port: "5432"
  dbname: docs
  username: docs
  password: change-me
---
apiVersion: v1
kind: Secret
metadata:
  name: docs-s3
  namespace: acme
stringData:
  endpoint: https://s3.eu-west-3.amazonaws.com
  region: eu-west-3
  bucket: acme-docs
  AWS_ACCESS_KEY_ID: AKIA...
  AWS_SECRET_ACCESS_KEY: change-me
```

The `Docs` resource then names them:

```yaml
spec:
  connections:
    database: {name: docs-db}
    objectStorage: {name: docs-s3}
```
