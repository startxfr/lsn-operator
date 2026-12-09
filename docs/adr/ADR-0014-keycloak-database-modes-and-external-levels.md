# ADR-0014: Keycloak database modes and external Keycloak levels

- Status: accepted
- Date: 2026-12-08
- Deciders: STARTX La Suite numérique team
- Amends: [ADR-0005](ADR-0005-infrastructure-components.md) (Keycloak row),
  [ADR-0007](ADR-0007-identity-keycloak-admin-api.md) (Keycloak instance)
- Related: [WP-0004](../wp/WP-0004-identity.md),
  [user guide: identity](../user-guide/identity.md)

## Context and problem

ADR-0007 gives the managed Keycloak a CNPG cluster in the platform namespace. Nothing in
the API configures that database, or lets Keycloak use a database that already exists.

ADR-0007 also assumes that an external Keycloak comes with admin rights. Some customers
only give a realm and clients, and keep the Admin API to themselves.

The per-app client Secrets of a Suite exist only for an OIDC provider other than
Keycloak (`Suite.identity.external.clientSecretRefs`). A connection-only Keycloak needs
the same list.

## Considered options

1. Database of the managed Keycloak:
   - (a) always a managed CNPG cluster;
   - (b) three modes: a managed CNPG cluster, a role and a database in an existing CNPG
     cluster, or any PostgreSQL.
2. External Keycloak:
   - (a) Admin API only;
   - (b) two levels: Admin API (`Managed`) or connection only (`None`).
3. Adding the role to an existing CNPG cluster. `Cluster.spec.managed.roles` is an atomic
   list in CNPG 1.30 (no `x-kubernetes-list-type: map`), checked on v1.30.2 and on `main`
   on 2026-12-08. A server-side apply of one role would therefore own and replace the
   whole list. Options:
   - (a) server-side apply;
   - (b) a JSON Patch that appends only the operator's role;
   - (c) the customer declares the role.

## Decision

Options 1b, 2b, and 3b with 3c as an alternative (user decisions of 2026-12-08).

### Database of the managed Keycloak

`SuitePlatform.spec.identity.keycloak.database`, allowed only when `keycloak.managed` is
true. It keeps the shape of a `Component` (ADR-0005): `managed`, `provider`, `external`.
CEL enforces that exactly one mode applies.

1. **Managed** (default: `managed: true`, `provider: cnpg`). The operator creates a CNPG
   `Cluster` in the platform namespace, with:
   - `instances`, default 1;
   - `storage.size` and `storage.storageClassName`;
   - an optional `backup` to S3: `destinationPath`, `endpointURL`, `retentionPolicy`
     (default `30d`), and a credentials Secret with `AWS_ACCESS_KEY_ID` and
     `AWS_SECRET_ACCESS_KEY`, as for the S3 components (WP-0003).

   The backup implementation is chosen in `v0.5`: the CNPG Barman Cloud plugin, or the
   in-tree `barmanObjectStore` while CNPG supports it.
2. **Existing CNPG cluster**: `managed: false`, `cnpgClusterRef: {name, namespace,
   roleManagement}`. The cluster may be in any namespace, and `namespace` defaults to the
   platform namespace. The operator:
   - generates the role password Secret in the cluster namespace (CNPG reads
     `passwordSecret` from there), with the label `cnpg.io/reload: "true"`: without it
     CNPG does not pick up a changed password. A rotation writes one value to that
     Secret and to the copy in the platform namespace;
   - declares the role in `spec.managed.roles`, as below;
   - creates a CNPG `Database` owned by that role, in the cluster namespace;
   - copies the credentials that Keycloak needs into the platform namespace;
   - never uses a superuser.

   **Adding the role**, with `roleManagement`:
   - `Operator` (default): a JSON Patch with a `test` on `metadata.resourceVersion`, then
     `add` at `/spec/managed/roles/-`. The patch fails on any concurrent change; the
     operator reads the cluster again and retries. To remove or retire the role, it tests
     that the entry at index `i` has its role name, then replaces or removes only that
     index. It never rewrites other roles.
   - `Customer`: the operator never patches the cluster. It generates the password Secret
     and the `Database`, and the status gives the role entry to add to the cluster
     manifest (reason `DatabaseRoleMissing` until it appears). This suits clusters owned
     by a GitOps tool.

   With `Operator`, a tool that applies its own `roles` list removes the operator's entry
   on every sync. CNPG then keeps the role in PostgreSQL but stops managing it: Keycloak
   keeps working, and only password changes and deletion stop. The operator detects it
   from the cluster spec (its entry is missing), not from a failure. It puts the entry
   back; when the entry disappears again within a short interval, it stops and reports
   `IdentityReady=True`, reason `DatabaseRoleConflict`, while `Degraded` stays false (as
   amended below). The
   message says that password rotation and deletion are no longer managed, and asks the
   customer to declare the role or switch to `Customer`.

   **Deletion** follows the platform `deletionPolicy`:
   - `Retain`: the `Database` keeps `databaseReclaimPolicy: retain` and the role stays.
   - `Delete`: `databaseReclaimPolicy: delete`, then the operator waits until the
     `Database` object is gone before it sets `ensure: absent` on the role entry: CNPG
     does not retry a failed `ensure: absent`, and the role of a database owner cannot be
     dropped. If the role is still pending afterwards, the operator touches the cluster
     (an annotation) to make CNPG reconcile again, then removes the entry.

   A missing or not ready cluster gives `IdentityReady=False`, reason
   `DatabaseUnavailable`.

   > Amended on 2026-12-09 at implementation (WP-0004 T11): the conflict is reported as
   > `IdentityReady=True`, reason `DatabaseRoleConflict`, not as `Degraded`, since the
   > identity of a platform never turns its `Available` false (lsn-main, 2026-12-09). The
   > `SuitePlatform` has no `deletionPolicy`: the role and the database in the customer's
   > cluster are always kept, with `databaseReclaimPolicy: retain`, and the identity guide
   > tells how to remove them by hand (lsn-main, 2026-12-09). A platform `deletionPolicy`
   > is deferred, possibly to `v0.8` with the backups before an upgrade. The role is named
   > `<platform>_keycloak`.

   **RBAC** (cluster-wide, because the cluster may be in any namespace):
   - `patch` on `clusters.postgresql.cnpg.io`, plus `get`, `list` and `watch`. With
     `roleManagement: Customer` the operator never patches the cluster. RBAC cannot
     depend on that setting, so the rule stays.
   - `create`, `update` and `delete` on `databases.postgresql.cnpg.io`, plus `get`, `list`
     and `watch`;
   - `create` and `get` on Secrets, already granted for the connection Secrets.

   The CSV description lists these rights.
3. **External PostgreSQL**: `managed: false`, `external: {host, port, database,
   credentialsSecretRef, sslMode, caSecretRef}`. Any PostgreSQL works, with a database and
   a user created by the customer:
   - the credentials Secret holds `username` and `password`;
   - `sslMode` defaults to `verify-full`;
   - `verify-ca` and `verify-full` need `caSecretRef` (key `ca.crt`).

   > Amended on 2026-12-09 with the lab findings of lsn-assist (lsn-startx-context
   > `docs/analysis/openshift-readiness/keycloak-v0.5-lab-findings.md`, T3 and T3b), and
   > applied to the managed mode too (WP-0004 T7):
   >
   > - The connection is a JDBC URL in `spec.db.url`, with the `usernameSecret` and
   >   `passwordSecret` of the `Keycloak` resource still used:
   >   `jdbc:postgresql://<host>:<port>/<database>?sslmode=<sslMode>`, plus
   >   `&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory` with a CA. The host must be
   >   a name of the server certificate: `verify-full` with an IP fails.
   > - The CA reaches the driver through `spec.truststores`, a supported field, and the
   >   SSL factory, which makes pgjdbc use the JVM trust store that the Keycloak operator
   >   builds; without them `verify-full` fails (the driver looks for `~/.postgresql/root.crt`,
   >   and `HOME` is `/` under `restricted-v2`). `spec.unsupported.podTemplate` is not used.
   > - The Keycloak operator mounts the whole Secret named by a truststore. The operator
   >   therefore copies only the `ca.crt` of `caSecretRef` (or of the CNPG CA Secret) into a
   >   Secret of its own, and never points a truststore at a Secret that holds a key.
   > - A wrong TLS setting or URL does not show in the `Keycloak` status (`Ready=False`,
   >   `HasErrors=False`, the cause only in the pod log). `DatabaseUnavailable` comes from
   >   the operator's own connection test, with the same host, credentials, sslmode and CA,
   >   before it creates or changes the `Keycloak` resource.
   > - A `Keycloak` resource patched from a failing URL to a working one keeps its pod in
   >   `CrashLoopBackOff` until the pod is deleted (the StatefulSet waits for it). The
   >   operator refuses a database change that fails its connection test, so that it never
   >   brings a broken connection to a running Keycloak.
   > - The credentials are read when the pod starts: a new password needs a restart of
   >   Keycloak. A keyed hash (HMAC-SHA256, with a key generated once in the Secret
   >   `<platform>-keycloak-hash-key` of the platform namespace) of the connection (URL,
   >   credentials, CA) is an environment variable
   >   of the `Keycloak` resource (`spec.env`, a supported field), so a change rolls its pods
   >   through the Keycloak operator, in every mode, without rights on pods for the
   >   operator. A pod already stuck in `CrashLoopBackOff`, such as after an outage of the
   >   database during a rollout, is deleted by hand (implementation, WP-0004 T11).

If a later CNPG release makes `managed.roles` a map-list keyed by `name`, the operator
can switch to server-side apply. Nothing changes for users.

### External Keycloak levels

`SuitePlatform.spec.identity.keycloak.external.realmManagement`, default `Managed`:

- **Managed**: the ADR-0007 behaviour. `adminSecretRef` is required. The operator
  bootstraps its `lsn-operator` client, then manages realms, clients, mappers and
  ProConnect through the Admin API.
- **None** (connection only): `adminSecretRef` is refused, and the operator never calls
  the Admin API.
  - Each Suite names its existing realm (`identity.realm`) and one Secret per app.
  - ProConnect brokering, the Messages `identity_sync` service account and the repair of
    deleted clients are unavailable.
  - A Suite in public-sector mode configures ProConnect in its own realm.
  - The Suite reports `IdentityReady=True`, reason `ConnectionOnly`, with a message that
    lists the unavailable features.

Both levels accept an optional `caSecretRef` (key `ca.crt`) for a Keycloak behind a
private CA.

### Where each case is declared

The `SuitePlatform` declares the Keycloak once: managed or external, URL and level. Each
`Suite` declares its side in `identity`:

- `clients: {docs, drive, messages}`: one Secret per app, with `clientId` and
  `clientSecret`. It replaces `external.clientSecretRefs`, so a connection-only Keycloak
  and an OIDC provider other than Keycloak share one shape.
- `external: {issuerURL}`: only for a provider other than Keycloak.

CEL checks what the Suite alone can tell:
- `proconnect` and `clients` are exclusive;
- public-sector mode needs one of the two;
- `external` needs `clients`;
- `clients` for the platform Keycloak need `realm`.

CEL cannot see the platform, so the controller checks the rest:
- `clients` are refused when the operator manages the realm (`ClientsNotAllowed`);
- `clients` are required with `realmManagement: None` (`ClientsRequired`).

## Consequences

- Good: Keycloak can use the database the customer already runs, CNPG or not, without a
  superuser.
- Good: customers who keep their Keycloak admin rights can still use the operator.
- Good: one client Secret shape for every connection-only case.
- Bad: three database modes and two external levels to test in `v0.5`.
- Bad: cluster-wide `patch` on CNPG clusters. The JSON Patch only touches the operator's
  role entry, but OperatorHub reviewers will see the rule.
- Bad: with the `Operator` mode, a GitOps-owned cluster removes the operator's entry until
  the customer declares the role. Keycloak keeps working; detection turns the loss of
  password rotation and deletion into a clear condition.
- Breaking, allowed in `v1alpha1` (ADR-0011): `Suite.identity.external.clientSecretRefs`
  moves to `Suite.identity.clients`, and `external.adminSecretRef` becomes optional.
- Checked by hand on the SNO lab on 2026-12-08 (CNPG 1.30.2, RHBK 26.6.9, lsn-startx-context
  WP-0007): the atomic `roles` list, the guarded JSON Patch (a stale `resourceVersion`
  is refused with 422), a role-owned `Database` without superuser, the deletion order,
  the `cnpg.io/reload` label and the behaviour of a rewritten `roles` list. The external
  PostgreSQL mode was checked on 2026-12-09 (amendment above). Not yet: a real GitOps
  re-apply and the Barman backups.
- Follow-up: the API, samples and user guide in `v0.3`; the controller in `v0.5`
  ([WP-0004](../wp/WP-0004-identity.md)).
