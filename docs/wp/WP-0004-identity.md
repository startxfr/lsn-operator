# WP-0004: Identity: Keycloak instance, realms and clients

- Status: in progress
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-09
- Target: `v0.3` (2026-12-23) for the API of ADR-0014; `v0.5` (2027-01-08 at the latest), private mode; `v0.6` for single sign-on and global logout (lsn-startx-context WP-0013), delivered on 2026-12-10 in `v0.6.0`; `v0.7` for the client settings in the periodic recheck, delivered on 2026-12-10 in `v0.7.0`; `v0.10` (2027-02-05) for the S3 backup of the Keycloak database; `v0.11` (2027-02-19) for ProConnect, first planned for `v0.6` and then `v0.8`; `v0.12` (2027-03-05) for the hardening before `v1.0` (lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md), [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0007](../adr/ADR-0007-identity-keycloak-admin-api.md),
  [ADR-0014](../adr/ADR-0014-keycloak-database-modes-and-external-levels.md),
  [user guide: identity](../user-guide/identity.md),
  lsn-startx-context [ADR-0011](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0011-identity-federation-keycloak-broker.md)
  and [WP-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0007-identity-keycloak-realm.md)

## Objective

The `SuitePlatform` provides a Keycloak, managed or external. Each `Suite` gets its realm,
one client per app with its Secret, and in public-sector mode the ProConnect broker. All
of it is reconciled continuously through the Admin API.

## Scope

- In:
  - managed `Keycloak` resource and its database: managed CNPG cluster, existing CNPG
    cluster or external PostgreSQL (ADR-0014);
  - external Keycloak, through the Admin API or for connection only (ADR-0014);
  - the `lsn-operator` admin client bootstrap;
  - Admin API client;
  - realm, clients, `serviceaccount-messages`, mappers;
  - ProConnect identity provider and first-login flow;
  - ownership tagging;
  - other OIDC providers (client Secrets supplied);
  - `IdentityReady` condition.
- Out: the realm content itself, which is validated by hand in lsn-startx-context WP-0007
  and then encoded here. People's resource server (wave 2).

## Tasks

`v0.3` (API only, ADR-0014, decided 2026-12-08):

- [x] `SuitePlatform.spec.identity.keycloak.database`: `managed` with `provider`,
      `instances`, `storage` and `backup`; `cnpgClusterRef` with `roleManagement`;
      `external` PostgreSQL with `sslMode` and `caSecretRef`. CEL: exactly one mode.
- [x] `external.realmManagement: Managed|None`, `adminSecretRef` required or refused,
      `caSecretRef`.
- [x] `Suite.identity.clients` replaces `external.clientSecretRefs`; CEL rules on
      `proconnect`, `clients`, `external` and `realm`.
- [x] Condition reasons: `DatabaseUnavailable`, `DatabaseRoleConflict`,
      `DatabaseRoleMissing`, `ConnectionOnly`, `ClientsRequired`, `ClientsNotAllowed`.
- [x] User guide with five cases, one sample per case in `config/samples/identity/`,
      checked by envtest and by a server-side dry run in the kind e2e; invalid cases in
      `test/e2e/testdata/invalid/`.

`v0.5` (controller; private mode, user decisions of 2026-12-09: release as early as
possible, 2027-01-08 at the latest; the three database modes and the S3 backup of the
Keycloak database are in, the backup moved to `v0.8` later that day; the hand-made realms of `lasuite-dev` are deleted and created
again by the operator). The T numbers are those of the `v0.5` plan, shared with
lsn-assist (T1, T2 and T4 are its tasks, in lsn-startx-context
[WP-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0007-identity-keycloak-realm.md)):

- [x] T5, decision: the Admin API client is gocloak (`v15.0.0` while the operator builds
      with Go 1.26), behind an internal interface in `internal/keycloak`
      ([ADR-0016](../adr/ADR-0016-keycloak-admin-api-client.md), user decision of
      2026-12-09).
- [x] T5, code: gocloak `v15.0.0`, and `internal/keycloak`: the `Admin` interface with the
      operator's own types, its gocloak implementation (token source with the password
      grant for the bootstrap and client credentials afterwards, cached and renewed, one
      retry on 401; the `caSecretRef` CA; errors matching `ErrUnauthorized`,
      `ErrForbidden`, `ErrNotFound` and `ErrConflict`), the calls of T8, and an in-memory
      `Fake` for the reconcilers' tests. T9 and T10 add their calls.
- [ ] T6: Managed Keycloak: `Keycloak` resource, hostname, `instances`, placement, `caSecretRef`
      trust for an external database.
  - [x] The provider check: RHBK is installed per namespace (below), so before it
    creates a `Keycloak` in a platform namespace, the controller checks that the Keycloak
    API is served and, on OLM, that a Keycloak operator watches that namespace: a
    ClusterServiceVersion that owns `keycloaks.k8s.keycloak.org` in phase `Succeeded` in
    the namespace (OLM copies it into every watched namespace), or, with copied CSVs
    disabled, a Subscription to `rhbk-operator` or `keycloak-operator` whose
    OperatorGroup targets the namespace or all namespaces. Without OLM the API is enough.
    Otherwise `IdentityReady=False`, reason `ProviderMissing`, with a message that names
    what is missing, repeated in `ProviderAvailable`, and a new check every minute (no
    watch on the OLM objects). The `SuitePlatform` stays `Available` (lsn-main,
    2026-12-09): a missing or unready Keycloak operator, and later the `Keycloak`
    resource, show in `IdentityReady` and `ProviderAvailable` only, never in the
    platform's `Available`, so that Suites with an external Keycloak or no identity never
    turn `PlatformNotReady`. From T10, a `Suite` that uses the platform's managed identity
    (its realm and clients) reports it on itself, `IdentityReady=False` with the reason
    `PlatformIdentityNotReady`, which gates its own `Available`; the identity guide's
    condition table gets that row with T10. Read-only RBAC on the OLM objects. The operator
    never installs RHBK, and never changes the OperatorGroup or the Subscription that the
    baseline put in an adopted namespace.
  - [x] The `Keycloak` resource `<platform>-keycloak`, applied with server-side apply in
    the platform namespace and owned by the `SuitePlatform`: `instances`, the hostname
    as `https://<hostname>` with `backchannelDynamic`, HTTP behind the router or ingress
    (`proxy.headers: xforwarded`, the CR's own ingress off), the resources of the lab
    (300m and 768Mi requested, 1536Mi limit), the platform placement in
    `spec.scheduling` (the node selector becomes a required node affinity, added to each
    term of the placement's own), and the database of T7 (`<platform>-keycloak-db-rw`,
    database `keycloak`, Secret `<platform>-keycloak-db-app`). A Route with edge TLS on
    OpenShift, an Ingress on Kubernetes, to `<platform>-keycloak-service`.
    `IdentityReady` follows the `Ready` condition of the resource (`ComponentNotReady`
    with its message, or with `HasErrors`), polled every 30 s while it is not ready: the
    operator does not watch the resource, whose API may not be served when it starts.
  - [ ] Delete the `Keycloak` resource and its Route or Ingress when the platform moves to
    an external Keycloak (today they stay until the `SuitePlatform` is deleted). Not done
    in `v0.6`; target `v0.12`, with the hardening before `v1.0` (ADR-0023).
  - [x] `caSecretRef` trust for an external database: done with T11 (the `ca.crt` of `caSecretRef` is copied without its key into the trust Secret; checked in the code and its tests, 2026-12-09).
  - [x] TLS of the Kubernetes Ingress: the `Keycloak` resource announces
    `https://<hostname>` but the Ingress has no TLS block, so on plain Kubernetes
    something else must terminate TLS (noted in the identity guide). Fix it with
    `network.tls.issuerRef`: a cert-manager certificate for the host and the Ingress TLS
    block (review of e7569f9, lsn-main 2026-12-09). Target `v0.6`, with the platform
    prerequisite checks of [WP-0003](WP-0003-infrastructure-components.md) (cert-manager
    present when `issuerRef` is set). Done: with `issuerRef`, the Ingress has a TLS block
    for the host, with the Secret `<platform>-keycloak-tls`, and the annotation
    `cert-manager.io/cluster-issuer` or `cert-manager.io/issuer`; the platform checks
    cert-manager and the issuer (exists, `Ready`), in `ProviderAvailable`.
  - [ ] `v0.12` (the hardening before `v1.0`): a `resources` field on the managed Keycloak, as the components
    have, instead of the lab values (300m and 768Mi requested, 1536Mi limit) written in
    the `Keycloak` resource.
- [ ] T7: Database, managed mode: CNPG `Cluster` in the platform namespace, `instances`,
      `storage`, S3 `backup` (with the CloudNativePG Barman Cloud plugin, in `v0.10`).
  - [x] Without the backup: the CloudNativePG cluster `<platform>-keycloak-db` in the
    platform namespace, owned by the `SuitePlatform` (`initdb` of the database `keycloak`
    owned by the role `keycloak`, whose password CloudNativePG writes in
    `<platform>-keycloak-db-app`), with the PostgreSQL image of the Suite clusters,
    `instances`, `storage` (10Gi by default) and the platform placement. CloudNativePG
    must be installed (`IdentityReady=False`, `ProviderMissing`, otherwise). Keycloak is
    only created once the cluster is ready and its CA is there (`DatabaseUnavailable`
    until then): starting it before its database leaves its pod crash-looping (T3). It
    connects with `verify-full` through `spec.truststores`, with the JDBC URL
    `jdbc:postgresql://<platform>-keycloak-db-rw:5432/keycloak?sslmode=verify-full&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory`
    (T3b): the truststore is the operator's Secret `<platform>-keycloak-db-trust` with
    only the `ca.crt` of the cluster CA Secret, never its `ca.key`, since the Keycloak
    operator mounts the whole Secret. The other database modes answer
    `DatabaseUnavailable` until T11.
  - [ ] The S3 backup, in `v0.10` (2027-02-05, ADR-0023; before that `v0.8`) with the other CloudNativePG backups of
    [WP-0007](WP-0007-suite-upgrades.md) (user decision, 2026-12-09; first planned for
    `v0.5.1`). lsn-assist found that the in-tree `barmanObjectStore` is deprecated (removed
    in CloudNativePG 1.32) and fails with the standard PostgreSQL image, which has no
    barman tools, and that the Barman Cloud plugin (`v0.16.0`) is not in OLM, must run in
    the namespace of the CloudNativePG operator and needs cert-manager. So:
    - the backup uses the plugin, never `barmanObjectStore`;
    - the plugin is a cluster prerequisite that the operator checks (`ProviderMissing`)
      and never installs;
    - needs T4 (lsn-assist): the backup bucket and its credentials on the SNO.
    Until then, the `backup` field is accepted and not acted on.
  - [ ] `v0.12` (the hardening before `v1.0`): follow a rotation of the database CA. CloudNativePG renews the CA of
    `<cluster>-ca`, but the trust Secret is only refreshed on a later reconcile and
    Keycloak reads its truststore at start only. Watch or re-read `<cluster>-ca`,
    update the trust Secret, and roll Keycloak when `ca.crt` changes: a hash of it in a
    pod-template annotation through the resource's pod template, if the Keycloak
    resource supports it, or the deletion of its pod (review of df81157, lsn-main
    2026-12-09). WP-0003 has the same gap for the Docs `<docs>-database-ca` ConfigMap.
- [x] T8: Bootstrap the `lsn-operator` client from the initial admin Secret through the Admin
      API (RHBK writes `keycloak-initial-admin` itself; a `KeycloakRealmImport` cannot
      import into `master`, checked on the SNO on 2026-12-08): service account,
      `create-realm`, and `kc-admin-api` as a default client scope, without which every
      Admin call returns 401; rotate its secret.
      Done once the `Keycloak` resource is ready, through its Service
      (`http://<platform>-keycloak-service.<namespace>.svc:8080`): the operator generates
      the client secret in its Secret `<platform>-keycloak-operator-client` (read without
      cache; deleting it rotates the secret), logs in with `<platform>-keycloak-initial-admin`,
      creates or realigns the confidential client `lsn-operator` tagged
      `lasuite.startx.fr/managed`, grants `create-realm` to its service account, adds
      `kc-admin-api` as a default scope, checks that the client logs in, and records the
      UID of the `Keycloak` resource in the Secret. Later reconciles only log in with the
      client; the initial admin is used again only when Keycloak refuses it, or for a new
      `Keycloak`. A client `lsn-operator` that the operator did not create is left alone and
      reported. `IdentityReady=True` once the client works.
  - [ ] `v0.12` (the hardening before `v1.0`): TLS between the operator and Keycloak. The bootstrap sends the
    initial admin password, and later the client secret, over HTTP to the Keycloak
    Service on port 8080. Plan a certificate on the Service (the OpenShift
    service-serving certificate, with the service CA as the operator's trust; a
    certificate from the platform issuer on Kubernetes). Until then the NetworkPolicies of
    `v0.8` must restrict who reaches port 8080 (review of 940ebf8, lsn-main 2026-12-09).
  - [ ] `v0.12` (the hardening before `v1.0`): restrict the admin console. The Route or Ingress exposes `/admin`
    and the master realm publicly: a separate admin hostname (the Keycloak
    `hostname-admin` option), or path rules. Known limitation in the identity guide.
  - [ ] `v0.12` (the hardening before `v1.0`), with an ADR: the lifecycle of the temporary initial admin that the
    Keycloak operator writes (Keycloak 26 shows it as temporary in the console). It is kept,
    since a new bootstrap and the rotation of the client secret need it; the options are
    to replace it with a permanent break-glass admin kept in a Secret, or to keep it as
    it is. The client secret is rotated by deleting its Secret; no periodic rotation in
    `v0.5`.
- [x] T9: Realm reconciler, from lsn-startx-context
      `environments/openshift/identity-test/realm/realm-template.yaml.tpl`: realms created
      only through the Admin API by `lsn-operator` (others answer 403; adoption not
      supported); managed settings; user profile with `siret` and `proconnect_roles`; the
      operator's own copy of first-broker-login with "detect existing user".
      Needs T5 and T8, and T2 (lsn-assist): the reference dump of the hand-made realms.
      Done (6437a88, 5dfb71c) in the Suite controller, for a Suite that uses the platform's
      managed Keycloak (no external OIDC provider, no client Secrets, an app that signs
      users in):
  - the realm `spec.identity.realm`, or `<namespace>-<name>`, with the settings of the
    reference (§1) and the ownership tag, the user profile, and `lsn first broker login`
    with its sub-flows; its two authenticator configurations are set and read back
    (reference §5.1); the flow stays unbound until the ProConnect provider (`v0.11`);
  - each pass reads the realm once: owned settings changed in the console are set back
    (only the declared fields are compared, so Keycloak defaults and the `+` that
    Keycloak adds are never drift), a realm deleted in the console is created again on
    the next pass (its clients come back with new secrets in T10); the profile and the
    flows are checked again when the realm is created or the Suite changes; the Suite
    looks again every 10 minutes (3 minutes since the gate, below);
  - a realm without the ownership tag, or answering 403, is never adopted
    (`RealmConflict`); a flow whose steps differ is reported (`RealmDrift`): delete it in
    the console and the operator creates it again;
  - `deletionPolicy: Delete` deletes the realm, only when it carries the ownership tag;
    `Retain`, the default, keeps it;
  - the kind e2e platforms moved to a connection-only external Keycloak: kind has no
    Keycloak operator until T12.
- [x] T10: Clients per enabled app, redirect URIs `/api/v1.0/callback/` (and
      `/api/v1.0/logout-callback/` for Messages), `siret` mapper on each client; write the
      OIDC connection Secret in the tenant namespace.
      Needs T9.
- [x] T10: `serviceaccount-messages` with exactly `query-users`, `manage-users`, `view-users`
      and `view-realm`, and `kc-admin-api` as a default client scope.
- [x] T10: Reconcile only objects tagged `lasuite.startx.fr/managed`; tests prove admin objects are untouched.
      Done (99dd7a5): the secrets are generated by Keycloak and written, owned by the
      Suite, to `<suite>-<app>-oidc` (`issuer`, `internalIssuer`, `clientId`,
      `clientSecret`) and, for Messages, `<suite>-messages-identity-sync` (`url`, `realm`,
      `clientId`, `clientSecret`). Each pass lists the clients of the realm once: a client
      deleted in the console is created again, with its new secret in its Secret (the done
      criterion); owned fields are realigned and the Secrets read back when the Suite
      changes or a Secret is missing. A client without the ownership tag is never adopted
      (`RealmConflict`); the built-in clients and the users are never touched. The pods
      read the secret at start: for Docs, which the operator deploys, a hash of the
      connection Secrets is a pod annotation, so a new secret rolls the backend and yhub
      (review of 99dd7a5); Drive and Messages, installed by hand until `v0.7`, are rolled
      by hand at the gate.
  - [x] Delete the client and its Secret when an app is disabled; today they stay until
    the realm goes. Target `v0.6`, under O3 below, which makes it the rule for a removed
    `extraClients` entry too. Done with O3.
- [x] T11: the other database and Keycloak modes, as three pull requests to `devel`; they may
      come in a `v0.5.0-rc.2`:
  - [x] Database, `cnpgClusterRef` mode: password Secret in the cluster namespace; role by
        JSON Patch (`test` on `resourceVersion`, append, index-checked removal) with
        `roleManagement: Operator`, or the role to declare in the status with `Customer`;
        CNPG `Database`; credentials copied to the platform namespace; the role password
        Secret labelled `cnpg.io/reload: "true"` and rotated with its copy from one value;
        `deletionPolicy` (`databaseReclaimPolicy`; `ensure: absent` only once the `Database`
        is gone, then an annotation on the cluster if the role stays pending);
        `DatabaseRoleConflict` detected from the cluster spec, as the reason of
        `IdentityReady=True`, with `Degraded` still false (ADR-0014 amendment);
        `DatabaseUnavailable`. RBAC and CSV text as in ADR-0014.
        Done: the role `<platform>_keycloak`, its password Secret `<platform>-keycloak-db-role`
        in the cluster namespace (`cnpg.io/reload`), the copy
        `<platform>-keycloak-db-credentials` in the platform namespace, the entry added by a
        JSON Patch tested on the `resourceVersion` (the other roles kept, `spec.managed` or
        its `roles` created when absent), `DatabaseRoleMissing` with the entry to declare
        for `Customer`, the `Database` (retain), the CA copied without its key, Keycloak
        on `<cluster>-rw.<namespace>.svc` with `verify-full`; a role removed again within
        10 minutes is left out and reported (`IdentityReady=True`, `DatabaseRoleConflict`,
        ADR-0014 amendment). Left: the role and database are never removed (no
        `deletionPolicy` on the `SuitePlatform`: to decide), the password rotation, and
        the restart of Keycloak on new credentials.
  - [x] Database, external mode: JDBC URL with `sslMode` and the CA.
        Done: the URL with `sslMode` (and the `DefaultJavaSSLFactory` with a CA), the
        credentials Secret of the customer, the `ca.crt` of `caSecretRef` copied without its
        key into the trust Secret, and the operator's own connection test (pgx, the same
        host, credentials, sslmode and CA) before the `Keycloak` resource is created or
        changed: a failing test leaves it as it is (`DatabaseUnavailable` with the error).
        In every mode, a hash of the connection is in `spec.env` of the `Keycloak`
        resource, so new credentials, a new CA or a new URL restart Keycloak through its
        operator (the rotation of the cnpgClusterRef line). A pod already stuck in
        `CrashLoopBackOff` is deleted by hand: no rights on pods (ADR-0014 amendment).
  - [x] External Keycloak `realmManagement: None`: no Admin API call; realm and client
        Secrets from the Suite; `IdentityReady=True`, reason `ConnectionOnly`; refuse
        `clients` when the realm is managed (`ClientsNotAllowed`) and require them with
        `None` (`ClientsRequired`).
        Done, with case 4 (an external Keycloak with `realmManagement: Managed`): the
        SuitePlatform bootstraps the `lsn-operator` client against the external URL with the
        admin of `adminSecretRef`, trusting the `ca.crt` of `caSecretRef`, and the Suites get
        their realm and clients there as with a managed Keycloak (the issuer is the external
        URL, without `internalIssuer`). With `None`, the SuitePlatform reports
        `IdentityReady=True`, reason `ConnectionOnly`, and each Suite too once it gives a
        Secret with `clientId` and `clientSecret` per enabled app (`ClientsRequired`, looked
        at again every 30 s, until then); a Suite that gives clients to a platform that
        manages the realms gets `ClientsNotAllowed`. The kind e2e platforms are connection
        only, so their Suites give their client.
  - [x] Proof on a real cluster (checked 2026-12-09 by lsn-assist against the code): the three
        modes above and the external Keycloak with `realmManagement: Managed` are covered by
        the controller tests with fake CloudNativePG objects and a fake Admin API, not by a
        kind e2e or a lab run through the operator. The SNO gate proved the managed mode and
        `ConnectionOnly`. The by-hand test of an external PostgreSQL (lsn-startx-context
        `keycloak-v0.5-lab-findings.md`) tested Keycloak, not the operator. To do before
        ticking T11: a lab run of each mode with a scratch `SuitePlatform` (lsn-assist), or a
        kind e2e. The three modes are the `v0.5` done criterion "each has an e2e or a lab proof".
        Done on 2026-12-09 by lsn-assist on the SNO, operator `v0.5.0`, RHBK 26.6.9,
        CloudNativePG 1.30.2 (lsn-startx-context
        [`keycloak-v0.5-lab-findings.md`](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/keycloak-v0.5-lab-findings.md)
        section 5, 2b613b2), all passed: `cnpgClusterRef` with `roleManagement: Operator`
        (the role appended after the existing ones, the `Database` retained, the trust
        Secret with `ca.crt` only, Keycloak Ready with `verify-full` in about 35 s) and
        `Customer` (`DatabaseRoleMissing` with the entry, then Ready); an external
        PostgreSQL (a wrong password refused before any `Keycloak` resource, `verify-full`
        with `caSecretRef`, an IP host refused by the operator's own test, a password
        rotation that restarts Keycloak in about 50 s); an external Keycloak with
        `realmManagement: Managed` (realm and client of a Suite, the external issuer without
        `internalIssuer`, the realm deleted with `deletionPolicy: Delete`).
        `realmManagement: None` was proven by `dev` before the gate. Findings fixed in
        `v0.5.1`: a removed role was not put back for 12 minutes, since nothing looked at a
        working platform again (now every 3 minutes); the conflict wording (`IdentityReady`,
        not `Degraded`); the `Keycloak` resource written as the deprecated `v2alpha1` (now
        `v2beta1`). For WP-0013 O1 (`v0.6`): two platforms on one Keycloak would take the
        `lsn-operator` client of the master realm from each other; an owner tag only on new
        clients would leave the `v0.5.0` ones ambiguous, so a client per platform is the
        likely fix.
- [x] `v0.5.0-rc.1` (2026-12-09): tag on `f266378`, Release run 48343109896 (a prerelease,
      without the S3 backup of T7). Images, signed with cosign keyless (identity
      `release.yml` at `refs/tags/v0.5.0-rc.1`):
      `lsn-operator@sha256:8f8009cfed99e1b9a1cbaa06ae7945d2e7585abeff12c4fac246e4f01feca147`,
      `lsn-operator-bundle@sha256:9fd7f93d0b434b672e2031202c488f4141b3fc1c0f98942706936b80498c80da`,
      `lsn-operator-catalog@sha256:70c3ba375686cc5ac876df20d319b94fc5f5c08be6a8d021b28a67091f2862c7`.
      The SNO CatalogSource pinned to that catalog; OLM upgraded `v0.4.1` to `v0.5.0-rc.1`
      (InstallPlan `install-7nsq5`) in about 1 min, the operator without restart or error.
      Step 1 of the gate (lsn-startx-context `environments/openshift/lasuite-dev/v0.5-gate.md`):
      `SuitePlatform` `dev` `IdentityReady=True`, reason `ConnectionOnly`, and `Available`;
      the `Suite`s `docs`, `drive` and `messages` `IdentityReady=True`, `ConnectionOnly`, and
      `Available`; Docs `Available` after its one-time restart (keyed hash); `docs-dev`
      answers 200. The next steps of the gate are the user's and lsn-assist's.
- [x] Gate observations (lsn-assist's run on the SNO, lsn-startx-context 72e155d; lsn-main
      2026-12-09): a client deleted in the console came back only at the 10-minute recheck;
      the Suites that use the managed identity now look again every 3 minutes (a pass
      without change reads the realm and lists its clients, two Admin API calls). The
      `ProviderMissing` message of the Keycloak operator now names the OLM Subscription to
      create.
- [x] `v0.5.0` (2026-12-09, lsn-main's OK after step 9 of the gate): tag on `543a934`,
      Release run 48372226688, without the S3 backup of T7 (moved to `v0.8`). The CI of the
      prepare commit `514c7ad` had found two flaky tests, fixed before the tag rather than
      run again: a resourceVersion conflict in the provider integration test (`d8cf235`)
      and a namespace shared by two e2e specs in random order (`543a934`). Images, signed
      with cosign keyless (identity `release.yml` at `refs/tags/v0.5.0`), verified with
      cosign v3:
      `lsn-operator@sha256:d6eb9a3553879a075372d15e1df020e9c0811296e298205076f5389c33f6720b`
      (its linux/amd64 manifest `sha256:87ecb9f772cb767f7a6199944438bc6e58e293be01531ab13f8e4f01526523a8`
      runs on the SNO),
      `lsn-operator-bundle@sha256:63e8219dcf69ba09946945ae534a35da7ddb0f52dd97d294e65a08dd78e3c86d`,
      `lsn-operator-catalog@sha256:fa82a9cce6d409211945877997feadfb662a8eb52854d1419942a8ecaad0c4e9`.
      The SNO CatalogSource pinned to that catalog; OLM upgraded `v0.5.0-rc.1` to `v0.5.0`
      (InstallPlan `install-gt7qd`) in about 1 min. Then `SuitePlatform` `dev`, on the
      managed RHBK `dev-keycloak`, `Available` and `IdentityReady=True`, reason
      `Reconciled`; the `Suite`s `docs`, `drive` and `messages` `Available`,
      `InfrastructureReady` and `IdentityReady=True`, `Reconciled`; Docs `Available`, its
      pods not restarted by the upgrade; `docs-dev` answers 200. Follow-up for the `v0.5.1`
      preparation (lsn-main): `make changelog` rewrites the whole file and drops the
      hand-written note of a released section; it must only prepend the new section
      (`git cliff --unreleased --tag vX.Y.Z --prepend CHANGELOG.md`), with the folding of an
      rc section into its final described in the Makefile. The `v0.5.1` notes also correct the
      `v0.5.0` section, which says that the backup comes in `v0.5.1`: it comes in `v0.8`
      (the released section stays as published).
- [x] `v0.5.1` (2026-12-09, lsn-main's OK): tag on `a3d3d7b`, Release run 48387719831,
      the fixes of the T11 lab proofs (a working managed Keycloak looked at again every 3
      minutes; the `Keycloak` resource written as `v2beta1`), the conflict wording and the
      prepending `make changelog`. Images, signed with cosign keyless (identity
      `release.yml` at `refs/tags/v0.5.1`), verified with cosign v3:
      `lsn-operator@sha256:042e75720f311a8c04c3693500ff089296cf94f67d38ff7186e67d5cf711a42b`,
      `lsn-operator-bundle@sha256:6d06523f58cf6c49ddcb4693cd30b7393fa6ad877e24fd97717b64bc807ed8c2`,
      `lsn-operator-catalog@sha256:095622b0e71bedc3af5b36f0728d234e4418a04247e429c8eb8a3858a8f1ccf9`.
      The SNO CatalogSource pinned to that catalog; OLM upgraded `v0.5.0` to `v0.5.1`
      (InstallPlan `install-8qntn`) in about 1.5 min. Keycloak did not restart (the pod
      `dev-keycloak-0` kept its UID and its start of 16:50 UTC, the resource its generation
      1); the operator's field manager on `dev-keycloak` is now `v2beta1`, and the
      deprecation warning "Please migrate to v2beta1", which the API server returned to
      this operator (not a log of RHBK), is gone from its log. `SuitePlatform` `dev`
      `Available`, `IdentityReady=True/Reconciled`; the `Suite`s `docs`, `drive` and
      `messages` `Available`, `InfrastructureReady`, `IdentityReady=True/Reconciled`; Docs
      `Available`, its pods not restarted; `docs-dev` answers 200.
- [x] T12: e2e: community Keycloak operator on kind; RHBK on the SNO lab.
      SNO part done at the `v0.5` gate (2026-12-09): RHBK 26.6.9, the realms checked
      against T2 and the done criterion by lsn-assist (steps 3 to 8), and the browser
      sign-in of `docs1` by the user on Docs, Drive and Messages, through the realms of the
      operator (step 9).
      Kind part done (0818fc5): the community Keycloak operator 26.6.4, a managed Keycloak
      on its managed database, a Suite whose realm and Docs client are created, Docs on
      the Secrets of the Suite, a test user signed in by password grant on a test client,
      the Docs client authenticated with its Secret, and the done criterion (a deleted
      client comes back with a new secret, which rolls the Docs backend). It found that the
      community Keycloak has no `kc-admin-api` scope in master, which the bootstrap now
      skips where it is absent (2161dfc).
      Needs T6 to T10; the `v0.5` gate on the SNO compares the realms with T2.
      Since 5dfb71c the kind e2e platforms use a connection-only external Keycloak, so the
      CI does not go through the managed path: T12 must bring it back on kind, with the
      community Keycloak operator, a managed `SuitePlatform` and a `Suite` whose realm,
      clients and sign-in are checked (review of 5dfb71c, lsn-main 2026-12-09).

`v0.6` (2027-01-15): single sign-on and global logout across the apps of a `Suite`,
lsn-startx-context [ADR-0022](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0022-single-sign-on-and-global-logout.md)
and [WP-0013](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0013-single-sign-on-and-global-logout.md)
(operator tasks O1 to O5; charts, forks and lab are lsn-assist's). Order of the series,
each reviewed by lsn-main: O1, then the suite release of
[WP-0003](WP-0003-infrastructure-components.md), then O2 and O4, then O3, then the shared
OpenSearch and the prerequisite checks of WP-0003 with the Ingress TLS of T6, then O5.

- [x] O1, owner tags (a correctness fix, first):
  - Realms and clients: `lasuite.startx.fr/managed` holds `<namespace>/<name>` of the
    owning `Suite`. A realm or client owned by another `Suite` gives `RealmConflict` and is
    never changed; the finalizer deletes only what its own `Suite` owns. Migration of the
    `v0.5` value `"true"`: the `Suite` whose realm name matches rewrites it to its own
    identity; if two `Suite`s claim it, neither does and both report `RealmConflict`.
    Test: two `Suite`s with the same `spec.identity.realm`.
  - The operator's client of the master realm: one client ID per `SuitePlatform`
    (`lsn-operator-<platform>`), tagged with the platform, so that two platforms on one
    Keycloak never take it from each other (T11 lab proofs; an owner tag alone was tried
    and reverted in `v0.5.1`, since a `v0.5.0` client is untagged and ambiguous).
    Migration of the `v0.5` client `lsn-operator`: creating the new client needs an admin
    of the master realm (the initial admin of a managed Keycloak, `adminSecretRef` of an
    external one); while none works, the platform keeps the `v0.5` client and says so.
    The old client is deleted only once the new one works.
  - Done: the owner in `lasuite.startx.fr/managed`, `RealmConflict` naming the owner, the
    owner-only deletion, and the `v0.5` realm and clients taken by the one Suite whose
    realm name matches (none when several Suites on the same Keycloak use it). The master
    client per platform, moved with the admin. Keycloak gives the admin roles of a realm
    only to the client that created it, so the move copies the role mappings of the old
    service account in master to the new one, before the Secret is switched and the old
    client is deleted (kept when another platform of the cluster uses the same Keycloak).
    The Admin API client gains `DeleteClient` and `RoleMappings`; envtest and unit tests.
    The move is proven on the SNO at the `v0.6` gate (the platform `dev` is on the `v0.5`
    client).
- [x] O2, back-channel logout on every managed client:
  `backchannel.logout.url` = `https://<host>/api/v1.0/backchannel-logout/`,
  `backchannel.logout.session.required: true`, `frontchannelLogout: false`, compared for
  drift like the other fields and set on the `v0.5` clients at the first deep pass.
  Done: on the clients of the apps; `frontchannelLogout` is sent on every client the
  operator writes (off), and `serviceaccount-messages`, which signs nobody in, gets no
  back-channel URL. The `v0.5` clients get them at the first pass, when O1 tags them with
  their Suite.
  - Keycloak must trust the certificates of the apps for its back-channel calls (found
    while preparing O5; on the SNO the router certificate is signed by the cluster's own
    CA). Done: the managed Keycloak gets a second truststore, `ingress`, from the Secret
    `<platform>-keycloak-ingress-trust`: the CA of the OpenShift router
    (`openshift-config-managed/default-ingress-cert`) and the `ca.crt` of the new field
    `network.tls.trustedCASecretRef`, certificates only (a key or anything else is
    refused), with a hash in the Keycloak environment that restarts it when the bundle
    changes. Keycloak restarts once at the upgrade to `v0.6`. The global logout across
    the apps of the all-in-one Suite on the SNO, through the router CA, is a gate check
    (L4).
- [x] O3, `spec.identity.extraClients`: confidential clients for apps the `Suite` does not
  deploy (`clientId`, `displayName`, `rootUrl`, `redirectUris`, optional
  `postLogoutRedirectUris` and `backchannelLogoutUrl`), with the owner tag, repaired like
  the app clients, each with a Secret `<suite>-<clientId>-oidc`. Removing an entry, or
  disabling an app, deletes its client and Secret (the T10 line above). CEL and envtest
  tests; a section of the identity guide.
  Done: the API (`clientId` a DNS label, unique by `listMapKey`, not `docs`, `drive`,
  `messages`, `filescanner` or `serviceaccount-*`; `rootUrl` and the URIs in `https`; only
  without `clients` and `external`). The client takes its root URL as base URL and the
  origin of the root URL as web origin; a removed `backchannelLogoutUrl` is cleared. Every
  pass deletes the clients that the Suite owns and no longer wants, with their Secret,
  and never touches the others. A Suite with only extra clients gets a realm too.
- [x] O4, Docs values rendered by the operator: `FRONTEND_SILENT_LOGIN_ENABLED=True` and
  `SESSION_ENGINE=django.contrib.sessions.backends.cached_db`, through the Docs chart
  values (lsn-assist's C1), which the user may override; check that the chart has the
  `clearsessions` CronJob (C4). Coordinated through lsn-main.
  Code ready (not ticked until the pin): a layer of operator defaults below the suite
  release and the user values (`render.Input.OperatorDefaults`), and `docs.Defaults()` with
  `oidc.silentLogin: true` and `oidc.sessionEngine: …cached_db`, the C1 value names. They
  take effect with the suite release `2027.1.0-alpha.3` (WP-0003), which pins the Docs chart
  with C1 and C4; its release notes say that the first upgrade signs Docs users out once.
  Done: suite release `2027.1.0-alpha.3` pins the Docs chart `6.1.1-startx.10`, which has
  both values (defaults true and `cached_db`) and the `clearsessions` CronJob (daily); the
  e2e, the samples and the guides use it.
- [x] Flow order and realm drift (found by the O5 e2e, 2026-12-09): the steps of the
  first broker login flow were created without priorities, so Keycloak listed siblings
  in no stable order after a restart, and the next deep pass of a Suite reported
  `RealmDrift`, made it Degraded and stopped its clients. Now each step gets its own
  priority in the declared order (read and written through the executions API; every
  update of a step sends its priority, since Keycloak resets a missing one to 0, as the e2e
  dump of the steps after a restart showed), a swap is
  repaired silently with a log line, `RealmDrift` is kept for a step missing, added or
  different, and it is reported as `IdentityReady=True` while the clients stay in sync,
  since that flow only serves identity brokering and no realm content is needed to sign
  in.
- [x] O5, e2e on kind with the community Keycloak: a sign-in to Docs, then a silent login
  on a second client of the realm; a back-channel logout that removes the Docs session
  row; an `extraClients` entry created, deleted in Keycloak, then created again.
  Done in the identity e2e: a test CA and a certificate for docs.e2e.test, an nginx TLS
  proxy in front of the Docs backend, a CoreDNS rewrite of docs.e2e.test to it (put back in
  AfterAll), the CA given through `network.tls.trustedCASecretRef` (Keycloak restarts with
  the `ingress` truststore); then, like a browser: sign-in to Docs, prompt=none on the
  extra client `second` (a code, no login page), RP-initiated logout from `second`, Docs
  signed out by the back-channel logout and no row of that session left; then `second`
  deleted in Keycloak and created again with a new secret, and removed with its Secret.
  Docs part recorded, not required (2026-12-10, lsn-main's decision): the Docs backend
  image of the suite release `2027.1.0-alpha.3`, upstream `lasuite/impress-backend:v6.1.1`,
  hard-codes `SESSION_ENGINE` to the cache, so the operator value has no effect and Docs
  answers the back-channel logout with 400 "requires database-backed sessions". The e2e
  asserts the Keycloak side (the call at the public host of Docs through the trusted TLS
  proxy, a `sid` in the logout token) and records the answer of Docs.
- [x] Global logout effective in the apps, with the suite release `2027.1.0-alpha.4`: a
  Docs backend with a configurable `SESSION_ENGINE` (lsn-docs `55686336`, in no image
  yet), and `OIDC_OP_URL` (the realm issuer) in the `keycloak` preset of the three charts,
  since django-lasuite checks the issuer of the logout token against it (found by
  lsn-assist, 2026-12-10). Then the O5 e2e requires the Docs sign-out and the removed
  session row again, and WP-0013 C5 (`oidc_sid` in the session) can be read. Known
  limitation of `v0.6.0-rc.1`: the global logout is not yet effective in any app.
  Done (2026-12-10): suite release `2027.1.0-alpha.4` published
  (`sha256:54fb9a3520d399932f893f8c1470aabbae8d20925366449d7724a976dcdbec1b`, signed by
  the suite-releases workflow): Docs backend `6.1.1-startx.1` and the charts with
  `OIDC_OP_URL`. The O5 e2e requires the Docs sign-out again (E2E run 48491357348):
  Keycloak's call answered 204, users/me 401, the session row gone. C5 recorded: the
  session has the key `oidc_sid` (the test does not read its value) and the logout token
  a sid; a back-channel logout ends every session of the user in the app (WP-0013 C5,
  accepted for `v0.6`).
- [x] `v0.6.0-rc.1` (2026-12-10, lsn-main's OK): tag on `4d950ce` (CI 6/6, E2E run
      48454675021), Release run 48462808274, a pre-release with `install.yaml`,
      `catalog.yaml` and three SBOMs. Suite release `2027.1.0-alpha.3`, with the known
      limitation above in its notes. Images, signed with cosign keyless (identity
      `release.yml` at `refs/tags/v0.6.0-rc.1`), verified with cosign v3:
      `lsn-operator@sha256:e110ea8f5f83b8d936e3a555307ec22eb4f0ff82c9369b3d82727b8cc1542406`,
      `lsn-operator-bundle@sha256:6a39b1ca958bb4cf1df0530f1f1246edd928d385f3963ede6e493570f753eb6a`,
      `lsn-operator-catalog@sha256:35e95f4ef7224c6188f6d1e0843a8585b17cea2a49550da94e48d2e490e28e4e`.
      On the SNO (2026-12-10, after the user's go; checked by lsn-main): the CatalogSource
      `lsn-operator` pinned to that catalog, OLM upgraded `v0.5.1` to `v0.6.0-rc.1`
      (InstallPlan `install-5sd88`, automatic approval, CSV `Succeeded`). O1 proven: the
      log line "moved to the operator's own client of the master realm" for both
      platforms, `dev` (managed RHBK `dev-keycloak`) and `demo` (a second managed RHBK in
      `lasuite-demo`, created minutes before the upgrade), `IdentityReady=True` on both;
      `dev-keycloak` restarted once (the `ingress` truststore). The `opensearch` component
      added to the `SuitePlatform` `dev` (500m CPU, 2Gi requested, 2Gi limit), which
      `dev-opensearch` has. The `Suite`s `docs`, `drive` and `messages` and the `Docs`
      resource on `2027.1.0-alpha.3`, every condition `True`; `messages` `SearchReady=True`
      with the Secret `messages-messages-search` (`url`, `ca.crt`, `indexPrefix`). The
      `Suite` `demo` stays on `2027.1.0-alpha.2`: `SearchReady=False/ComponentCheckFailed`
      as expected (its Messages does not declare `opensearch-index-prefix`), `Available`
      stays `True`. `ProviderAvailable=False/ProviderMissing` for `objectStorage` (OBC) on
      both platforms, known and without effect. `main` not promoted.
- [x] `v0.6.0-rc.2` (2026-12-10, lsn-main's OK): tag on `c52e539` (CI 6/6), Release run
      48508041726, a pre-release with `install.yaml`, `catalog.yaml` and three SBOMs. Suite
      release `2027.1.0-alpha.4`: the global logout effective in Docs, Drive and Messages;
      the changelog folds the `rc.1` section (`make changelog` now renders from the last
      tag that is not a release candidate). Images, signed with cosign keyless (identity
      `release.yml` at `refs/tags/v0.6.0-rc.2`), verified with cosign v3:
      `lsn-operator@sha256:6e667157c3114740fe8037958136e1e408698fa91ea5f0ac781542df8cd0d735`,
      `lsn-operator-bundle@sha256:9e540d8cde2bf5a910eb46aaac48f0a425fe51ab82196bca1756e42db725c22f`,
      `lsn-operator-catalog@sha256:e45c557a12372aee05343a9381464f1b207a54c03c54a83e3cd5689695e9c773`.
      Before the upgrade, with the lab on `v0.6.0-rc.1`: lsn-assist moved the Drive (chart
      `1.2.0-startx.5`, STARTX backend) and Messages (chart `0.1.0-startx.10`, backend
      `0.10.0-startx.4`) of `dev` to `2027.1.0-alpha.4`, each answering the back-channel
      logout with 204 on a sign-out of `docs1`; `demo` ran on `2027.1.0-alpha.4`.
      On the SNO (2026-12-10, checked by lsn-main, the `v0.6` gate with the user's go): the
      CatalogSource `lsn-operator` pinned to that catalog, OLM upgraded `v0.6.0-rc.1` to
      `v0.6.0-rc.2` (InstallPlan `install-6cgd6`, automatic approval, CSV `Succeeded`), no
      operator error in the log, `dev-keycloak` not restarted. The platforms `dev` and
      `demo` `Available`; the `Suite`s `docs`, `drive`, `messages`, `allinone` (`dev`) and
      `demo` (`demo`) `Available` on `2027.1.0-alpha.4`. Global logout on `allinone`
      (lsn-assist, after the upgrade): `docs1` signed in with two cookie jars, silent login
      (200) at the two other apps; a logout started at Docs; Keycloak's back-channel calls
      answered 204 by Docs, Drive and Messages; `users/me` then 401 on the three apps for
      both jars. C5 as documented: the second jar ended although its Keycloak session was
      alive. The realm `allinone` after the upgrade (kcadm): the clients `docs`, `drive`
      and `messages` keep `backchannel.logout.url` and `backchannel.logout.session.required`
      `true`; the clients, `serviceaccount-messages` and the realm keep
      `lasuite.startx.fr/managed` = `lasuite-dev-allinone/allinone`. `main` not promoted.
- [x] `v0.6.0` (2026-12-10, the user's go, lsn-main's OK): tag on `31facde` (CI 6/6),
      Release run 48525879766, a full release (not a pre-release) with `install.yaml`,
      `catalog.yaml` and three SBOMs; the changelog folds `rc.1` and `rc.2`. Suite release
      `2027.1.0-alpha.4`, unchanged. Images, signed with cosign keyless (identity
      `release.yml` at `refs/tags/v0.6.0`), verified with cosign v3:
      `lsn-operator@sha256:980673abf6f2866bd001176ae769e2bbf328fb11bc16f2037c9e2662462039e6`,
      `lsn-operator-bundle@sha256:75028f69a7efcf24c9b1e1b16c1f00fa2b86f92ca29f3dc20168b01297f675e6`,
      `lsn-operator-catalog@sha256:1008cdaf5ac3e62165edb874e31f5833fafc48c1fd234cc23b12ac13b5ef215b`.
      On the SNO (2026-12-10, checked by lsn-main): the CatalogSource `lsn-operator`
      pinned to that catalog, OLM upgraded `v0.6.0-rc.2` to `v0.6.0` (InstallPlan
      `install-jpgwc`, automatic approval, CSV `Succeeded`), no operator error in the log,
      `dev-keycloak` not restarted. The platforms `dev` and `demo` `Available`; the
      `Suite`s `docs`, `drive`, `messages`, `allinone` and `demo` `Available` on
      `2027.1.0-alpha.4`, no condition `False` but `Progressing` and `Degraded`;
      `docs-aio`, `drive-aio`, `messages-aio`, `docs-demo`, `drive-demo` and
      `messages-demo` answer 200. `main` promoted by lsn-main (`31facde`).
- [x] Follow-up: the C5 record of the O5 e2e prints whether `oidc_sid` is null or set in
      the Docs session, not only that the key exists. Done in `v0.7` (WP-0005 S5):
      `sessionOIDCSid` records `absent`, `null` or `set`, never the sid.
- [x] `v0.7`: the periodic recheck (every 3 minutes) also compares the settings of the
      managed clients, from the representations that the list call already returns, and
      sets them back, so that the 3-minute bound holds for clients as well; today only a
      full pass (a spec change, `IdentityReady` not `True`) does (lsn-assist's L4 proof on
      `v0.6.0-rc.2`; lsn-main's decision of 2026-12-10). A resync annotation is then not
      needed.
      Done (WP-0005 S5): every pass compares the managed clients with `ClientDrift` on the
      representations of the list and updates a drifting one, with a log line naming the
      settings; the envtest spec sets the logout of a client back at the next pass,
      without a change of the Suite.

Moved to `v0.11` (2027-02-19) with ProConnect (user decisions: 2026-12-09, first to `v0.6` and then to `v0.8`; 2026-12-10, ADR-0023, to `v0.11`; `v0.5` ships in private mode):

- [ ] ProConnect IdP, from lsn-startx-context
      `environments/openshift/identity-test/proconnect/70-idp-job.yaml`: endpoints and JWKS
      from the discovery document of `integration`, `internet` or `rie`; RS256;
      `forwardParameters: claims`; first-login mappers (`usual_name`, `siret`); immutable
      client ID; the redirect and post-logout URIs to register given in the status.
- [ ] ProConnect nonce: test the 22-character Keycloak nonce on the ProConnect
      integration platform (minimum 32 documented); fall back to `disableNonce: true` only
      if ProConnect accepts it.

## Lab facts

Operators installed on the SNO lab (OpenShift 4.22.24, AWS), recorded in
lsn-startx-context WP-0003 and relayed on 2026-12-08:

| Operator | Version and channel | Install mode |
|---|---|---|
| RHBK | `rhbk-operator.v26.6.9-opr.2`, `stable-v26.6`, `redhat-operators` | OwnNamespace or SingleNamespace only: installed in `lasuite-prod` with an OwnNamespace OperatorGroup; each other platform namespace needs its own Subscription from the baseline |
| CloudNativePG | `cloudnative-pg.v1.30.2`, `stable-v1`, `certified-operators` | AllNamespaces, in `openshift-operators` |
| cert-manager | `cert-manager-operator.v1.21.0`, `stable-v1` | cluster-wide |

The RHBK CRDs are `keycloaks.k8s.keycloak.org` and `keycloakrealmimports.k8s.keycloak.org`;
no `Keycloak` exists yet. `lasuite-prod` was created by the baseline without lasuite labels;
the `v0.2` `SuitePlatform` controller adopts it and never deletes or prunes it (WP-0001).

## Done criteria

- A local Keycloak user logs in to an app deployed by WP-0002 through the generated client.
- Deleting a client in the Keycloak console makes it come back, with a new secret
  propagated to the app.

## Upstream contribution

None.
