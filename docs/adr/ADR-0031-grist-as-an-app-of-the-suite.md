# ADR-0031: Grist as an app of the Suite

- Status: accepted (2026-12-19)
- Date: 2026-12-14
- Deciders: STARTX La Suite numérique team; user decisions of 2026-12-14 (marked below), the rest proposed by
  lsn-assist for lsn-main and lsn-security to review
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md), [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md), [ADR-0008](ADR-0008-platforms-and-exposure.md),
  [ADR-0017](ADR-0017-suite-composition.md), [ADR-0018](ADR-0018-filescanner-in-a-suite.md),
  [ADR-0019](ADR-0019-networkpolicies-of-a-suite.md), [ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md), [ADR-0023](ADR-0023-policy-for-rendered-workloads.md),
  [ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md), [ADR-0029](ADR-0029-allowlist-of-user-values-in-the-suite-release.md),
  [WP-0014](../wp/WP-0014-grist-app-in-the-suite.md), lsn-startx-context
  [ADR-0028 (lsn-startx-context)](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0028-grist-third-party-upstream-and-the-lsn-grist-fork.md)

## Context and problem

Grist (`gristlabs/grist-core`, Apache-2.0) is the spreadsheet and database of La Suite numérique. The operator
manages Docs, Drive, Messages and the file scanner: the `Suite` creates one resource per app
([ADR-0017](ADR-0017-suite-composition.md)), the chart of the suite release is rendered and applied
([ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md)), and the infrastructure (PostgreSQL, S3, Valkey,
Keycloak) comes from the platform and the `Suite` ([ADR-0005](ADR-0005-infrastructure-components.md)).

What we know of Grist, from its documentation and source (what is marked *to verify* is checked by task T1 of the WP):

- **Processes.** One Node program with roles chosen by `GRIST_SERVERS` (`home`, `docs`, `static`, `app`). Home servers
  list and share documents and serve the API; doc workers open documents, run a sandboxed Python engine for the formulas,
  and are reached by the browsers over websockets. Each worker has an identity (`GRIST_DOC_WORKER_ID`) and a URL
  (`APP_DOC_URL`). Custom widgets are served from a second origin (`APP_UNTRUSTED_URL`).
- **Data.** The home database is PostgreSQL (`TYPEORM_*`). A document is a SQLite file: a worker fetches it from S3 (a
  MinIO-style client, so any S3 API), writes locally and syncs back. Valkey (`REDIS_URL`) records which worker serves
  which document. Snapshots and big attachments can go to S3 as well.
- **Login.** The community image (`gristlabs/grist-oss`) and the full image (`gristlabs/grist`, with extensions under a
  non-free licence) exist. The support site says that OIDC needs the full edition and an activation key; the source of
  `grist-core` holds `OIDCConfig.ts` (`GRIST_OIDC_IDP_*`, redirect `/oauth2/callback`, logout by the end-session
  endpoint only, no back-channel logout) and a forward-auth login (`GRIST_FORWARD_AUTH_*`) available in every edition.
  The spike of 2026-12-14 (below) shows that the community image accepts OIDC.
- **Formulas** are arbitrary Python of the document's users. `GRIST_SANDBOX_FLAVOR` is `gvisor`, `pynbox`, `docker`,
  `macSandboxExec`, `unsandboxed`, or `pyodide` (WebAssembly in the Node process, needs no privilege).
- **Egress.** Webhooks and the `REQUEST` function call out: `ALLOWED_WEBHOOK_DOMAINS`, `GRIST_ENABLE_REQUEST_FUNCTION`.

We must decide the shape of the app in the API, its topology, its login, its sandbox, what the first version covers,
and what we do not do.

## Considered options

Topology: (1) one pod with all roles; (2) home servers, doc workers and Valkey, separate; (3) one pod with SQLite only.
Login: (1) community image with the login of the identity provider (OIDC, or forward-auth if OIDC needs the full
edition); (2) full edition and activation key only; (3) no single sign-on.
Sandbox: (1) `pyodide`; (2) `gvisor`; (3) the choice of the user.

## Decision

**Topology: separate** (user, 2026-12-14): home servers (roles `home,static`), doc workers (role `docs`, a StatefulSet
with a stable identity and URL each), Valkey and S3 for the documents. A one-process mode is possible later
and is not in this ADR.

**Edition and login: community by default, full edition selectable** (user, 2026-12-14), at deployment, on the `Suite`
or on the app resource:

| Field | Values | Effect |
|---|---|---|
| `edition` | `community` (default), `full` | image `grist-oss`, or the image of the full edition that the user names by digest |
| `auth.mode` | `oidc` | a Keycloak client of the app and `GRIST_OIDC_IDP_*`. `forwardAuth` is not in the enum (see the amendment of 2026-12-19): the CRD refuses it |
| `auth.activationKeySecretRef` | a Secret of the `Suite` namespace | required with `edition: full`; never a value in the spec |
| `fullEditionImage` | an image reference by digest only (`@sha256:` and 64 hex characters), no tag | required with `edition: full`, refused with `community`. STARTX mirrors and signs only the community image: this image comes from the registry of the customer, and the licence is the customer's. Only an image of the list of the platform is allowed (decision of 2026-12-19, below) |

Default of `auth.mode`: `oidc`, in both editions: the spike T1 shows that the community image accepts it, with no activation
key. `forwardAuth` is not implemented in the first version (no proxy to run) and is not in the enum either (it trusts a header: see the amendment of 2026-12-19). The global
logout of [ADR-0022](ADR-0022-threat-model-and-delegation.md) is a known limit: Grist has no back-channel logout, so
the session of Grist ends at the next request after the logout only if the proxy or the session lifetime says so
(documented in the user guide, not hidden).

**Sandbox: `pyodide`** (user, 2026-12-14), fixed by the chart. It is not a value that a user may set
([ADR-0029](ADR-0029-allowlist-of-user-values-in-the-suite-release.md)): `gvisor` needs privileges that
[ADR-0023](ADR-0023-policy-for-rendered-workloads.md) refuses, and `unsandboxed` is never offered.

**Scope of the first version** (user, 2026-12-14): PostgreSQL, S3, Valkey and Keycloak from the infrastructure
components; NetworkPolicies, the workload policy and OpenShift's `restricted-v2`; the backup before an upgrade.
Not in it: the antivirus on attachments (Grist has no hook for it, a second WP), the one-process mode, the `gvisor` sandbox.

**The resource.** A kind `Grist` and `Suite.spec.apps.grist`, as for the other apps
([ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md), [ADR-0017](ADR-0017-suite-composition.md)): the `Suite`
creates `grist`, owns the fields it sets, values on both levels. Final names and defaults are fixed by task T3, not here.

**The platform pieces** (each follows its ADR; the names are the ones of the other apps):
- PostgreSQL: a database and a role of the app in the cluster of the `Suite`, as Docs and Drive, isolated per `Suite`
  ([ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md)).
- S3: ONE bucket for the documents, with versioning (the snapshots are its versions: see the findings of T1), with the credentials of the app only.
  The operator CHECKS the versioning with the keys of the app and sets the condition `BucketNotVersioned` without a workload; it never enables it (no
  managed object storage exists in the operator, and the keys of the app carry no right on the configuration of the bucket). User decision, 2026-12-19.
- Valkey: an instance of its own per `Suite`, in the namespace of the `Suite`, for Grist only (ruling of lsn-security, 2026-12-19, below). A database index on
  the cache or the durable instance is NOT enough: it is what the scanner queue of [ADR-0018](ADR-0018-filescanner-in-a-suite.md) does, and the same question is open there.
- Secrets generated by the operator: the session secret and the boot key; none in a value or a log.
- Exposure ([ADR-0008](ADR-0008-platforms-and-exposure.md)): the main host, the host of the untrusted content, and
  the route to each doc worker. T1 settles the shape (a path per worker, or one host per worker).
- NetworkPolicies ([ADR-0019](ADR-0019-networkpolicies-of-a-suite.md)): ingress from the router; home servers and
  workers to PostgreSQL, Valkey and S3 only; the egress policy of the Suite (metadata addresses refused). Webhooks:
  `ALLOWED_WEBHOOK_DOMAINS` empty and `GRIST_ENABLE_REQUEST_FUNCTION` off by default, opened by the user per `Suite`.
- Upgrade gate ([ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md)): the backup of the home database
  as for Docs, plus the state of the documents: versioning of the document bucket as a prerequisite, and an orderly
  stop of the workers (they sync to S3) before the new version starts. T9 fixes the details.

**Findings of the spike T1** (2026-12-14, rootless podman on a workstation, no cluster, throwaway credentials, containers and
volumes removed afterwards; the script and the client are in `hack/grist-spike/`). Images by digest:
`docker.io/gristlabs/grist-oss@sha256:5f68405877149914b44e92520feb6730d820fae75619c21432939dcc213b0efa` (created 2026-12-14), `quay.io/keycloak/keycloak@sha256:09a381c715ab0b111835b70f2905955274843a219c6f27efb348e4d9f4086858` (tag 26.0, dev mode).
The script does not name the Grist image (the checker of the e2e fixtures refuses a Docker Hub reference in `hack/`): run it with `GRIST_IMG=<the grist-oss image above> hack/grist-spike/grist-spike.sh up`.

- **OIDC works in the community image, with no activation key.** With only `GRIST_OIDC_IDP_ISSUER`, `GRIST_OIDC_IDP_CLIENT_ID`
  and `GRIST_OIDC_IDP_CLIENT_SECRET` the log says `OIDCConfig: initialized with issuer ...` and `grist.login.active: oidc`.
  `/login` redirects to Keycloak with PKCE and a state; the callback is `/oauth2/callback`; after the login of the test user the
  profile is `Spike User`, `spike@example.org`. The statement of the support site (OIDC needs the full edition) is not what the
  community image does. What the full edition adds on top is not tested.
- **Variables read** (`app/server/lib/OIDCConfig.ts` of `grist-core`, `main` of 2026-12-14): `GRIST_OIDC_IDP_ISSUER` (l.158),
  `GRIST_OIDC_SP_HOST` (165), `GRIST_OIDC_IDP_CLIENT_ID` (170), `GRIST_OIDC_IDP_CLIENT_SECRET` (174), `GRIST_OIDC_SP_HTTP_TIMEOUT` (179),
  `GRIST_OIDC_SP_PROFILE_NAME_ATTR` (184), `GRIST_OIDC_SP_PROFILE_EMAIL_ATTR` (188), `GRIST_OIDC_IDP_END_SESSION_ENDPOINT` (193),
  `GRIST_OIDC_IDP_SKIP_END_SESSION_ENDPOINT` (198), `GRIST_OIDC_IDP_ACR_VALUES` (203), `GRIST_OIDC_SP_IGNORE_EMAIL_VERIFIED` (207),
  `GRIST_OIDC_IDP_EXTRA_CLIENT_METADATA` (212), `GRIST_OIDC_IDP_ENABLED_PROTECTIONS` (239); the callback path is l.91, registered l.310.
- **Logout is RP-initiated only.** `/logout` redirects to the end-session endpoint of Keycloak with `client_id`, `id_token_hint`
  and `post_logout_redirect_uri`. The source has no back-channel logout (no match in `OIDCConfig.ts`): a global logout from another
  app does not end the session of Grist ([ADR-0022](ADR-0022-threat-model-and-delegation.md)): a documented limit.
- **`GRIST_IN_SERVICE=true` is required.** If the identity provider cannot be reached at start, an instance that is in service
  fails and becomes unhealthy; one that is not falls back to a boot-key login (`FlexServer.ts` l.1449 to 1464). The operator sets it.
- **The boot key is printed in the log.** At start the container writes `BOOT KEY: ...` (`FlexServer.ts` l.718 to 720) and again in the
  configuration echo (`grist.boot.key`), also when it is not set: whoever can read the pod logs reads it. `/boot` and `/admin` answer
  `200` to an anonymous caller (the page); the admin API answers `403`. In the source, `addSetupGate()` prints the key whenever one
  exists and no variable turns that off (`FlexServer.ts` l.716 to 722); it also registers the `/boot` endpoints (the boot-key login,
  `POST /boot/verify-boot-key`) "even if it isn't the active login system", and a boot-key login makes an administrator (`Boot.ts`
  l.84 to 154). Whether the key still gives access when the instance is in service and OIDC is active was not tested.
  **BLOCKING requirement of the operator code** (lsn-main, 2026-12-14): (1) the route refuses `/boot` and everything under it from
  outside, and the decision for `/admin` is taken with a test (it needs an administrator identity); (2) the pod log is a secret: the
  delegation roles that read pod logs are named in the user guide, and the key is never copied into an event, a condition or a
  status; (3) a test proves both (a request to `/boot` on the public route is refused; no rendered resource, event or condition holds
  the key). `GRIST_BOOT_KEY` set from a Secret does not change the log: the configuration echo prints it. The key is also accepted as the header `x-boot-key` on every API route (T9, 2026-12-19, see requirement 9).
- **Random UID.** The image starts as root and drops to the user `grist`; with `--user 12345:0 --cap-drop ALL --security-opt
  no-new-privileges` and a `/persist` that group 0 can write, it starts and serves (`restricted-v2` compatible in principle; not tried
  on OpenShift). The chart must not set `runAsUser`. Port 8484; no health check in the image (`/status` answers `200`).
- **`pyodide` works**: with `GRIST_SANDBOX_FLAVOR=pyodide` a document, a formula column and a record gave `A=21`, `B=43` for `$A*2 + len("x")`;
  no child process other than node runs the formulas.
- **Outbound.** The image sets `GRIST_ALLOW_AUTOMATIC_VERSION_CHECKING=false`; telemetry is off with `GRIST_TELEMETRY_LEVEL=off`.
  `GRIST_WIDGET_LIST_URL` is read from the environment only (`WidgetRepository.ts` l.18, 111, 191): unset means no list, the image sets none.
  `ALLOWED_WEBHOOK_DOMAINS` takes `*` or domains; internal addresses are refused unless `GRIST_EGRESS_ALLOWED_INTERNAL_IPS` allows
  them, and a wildcard without `GRIST_PROXY_FOR_UNTRUSTED_URLS` logs a warning (`FlexServer.ts` l.2129 to 2142). The image sets
  `GRIST_EXT_FULL_EDITION_BASE_URL` to an external site (to read in T10: whether a pod calls it).
- **Cookies** over plain http: `grist_core` is `HttpOnly`, `SameSite=Lax`, path `/`, not `Secure`. Keycloak's cookies are `Secure`,
  `SameSite=None`. The behaviour over https and on the untrusted origin was not measured.
- **Storage variable seen**: `GRIST_DOCS_S3_BUCKET` (the configuration echo, `grist.externalStorage.minio.bucket`); the others
  were not tried.
- **Not verified**: the separate topology (home servers, doc workers, Valkey, S3) and how a browser reaches one worker; the untrusted
  origin; the signature of the images; the full edition; anything on OpenShift; the idle network traffic of a pod.

**Security requirements** (lsn-security, 2026-12-14; the spike T1 measures each one, the tests of T10 assert them):

1. The sandbox: `GRIST_SANDBOX_FLAVOR` is set to `pyodide` by the operator and **asserted at reconcile**: a value that
   differs (for instance `unsandboxed`, from a user value or a chart override) is a refusal with a condition, not a
   default that a user value can override. The assertion reads the EFFECT: the environment of the container spec of the
   Deployment and StatefulSet as applied to the cluster (and so of their pods), not only the value that the operator
   renders, so that an override at another layer (a chart value, a kustomize patch, a later edit) does not get past. The assertion covers every way of putting an environment variable or a command into a pod: `env`, `envFrom`
   (ConfigMap or Secret), `command`, `args`, init containers, sidecars and extra containers, and it does not depend on the allowlist
   of [ADR-0029](ADR-0029-allowlist-of-user-values-in-the-suite-release.md) (no published release carries it yet). The same assertion
   holds for the boot key, the admin e-mail and the widget list.
2. The untrusted origin: `APP_UNTRUSTED_URL` is on a separate site, not a subdomain that shares cookies with the main
   app. Custom widgets and attachments are served there. T1 checks the cookie domain and `SameSite` of both origins.
3. Custom widgets: `GRIST_WIDGET_LIST_URL` defaults to an external list (supply chain and egress). It is emptied, or
   points to a pinned internal list; never the default.
4. Outbound requests of the pods (webhooks, `REQUEST()`, import from a URL, plugins): the egress NetworkPolicy is the real
   control, not only the empty domain list. T1 checks what `ALLOWED_WEBHOOK_DOMAINS` accepts (wildcards).
5. Telemetry is off (`GRIST_TELEMETRY_LEVEL=off`) and nothing calls out to check for updates.
6. Secrets: the session secret and the client secret of the identity provider come from Secrets, never as a literal in
   the Deployment spec or in the Helm release; the activation key is a Secret reference.
7. Storage: the S3 store of the documents follows [ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md): a bucket
   per `Suite`, the allowlist, and the new checks with their budget (D5 of [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)).
8. Supply chain: the community image is mirrored and pinned by digest; the image of the full edition is pinned by
   digest by its user. T1 records whether upstream signs the images; if it does not, the ADR says what replaces the
   verification.
9. Admin: the default e-mail, the support user and the boot key (`GRIST_BOOT_KEY`) are not set from user values. Decision of the user, 2026-12-19 (it
   replaces "the admin page is not reachable through the public route"): the public routes refuse `/boot` and everything under it, on every host, the doc workers' hosts included, and
   `/admin` stays reachable through the public route, with the administrator of the Suite as its user (`adminEmail`). Three things protect the admin API: Grist itself (it answers `403` to
   a user who is not an administrator), the OIDC force login (an anonymous caller gets the sign-in, and `/admin` gives an anonymous caller nothing useful), and `adminEmail` (the one address
   that is an administrator; with none, the reserved address, and nobody can enter it). **The boot key is the one path that bypasses all three**: a boot-key login makes an administrator, and the
   route rule of the chart is case-sensitive while Grist (Express) is not (`/BOOT`, `/Boot` and `/boot/Verify-Boot-Key` answered `200` in a test of lsn-security, 2026-12-19). That is why the
   patch of the fork that makes the routing case-sensitive and/or stops printing the key or disables the boot login while OIDC is active (fork WP-0014, T9) blocks the switch-on of
   `--enable-grist`: until it is reviewed and the image that STARTX mirrors or builds carries it, the flag stays off in every shipped manifest, bundle and sample, and the lab gate (T12) tests `/BOOT` and `/Boot`.
   T10 has two tests: the admin API refuses (`403`) a signed-in user who is not the administrator, and `/admin` gives an anonymous caller nothing useful.
   **The route rule never protected the admin API from the boot key**: read in the source of the fork (T9, 2026-12-19), the header `x-boot-key` gives the install administrator on ANY API route
   (`Authorizer.ts` l.328 to 335), not only under `/boot`. Until the patch of the fork is in the image, whoever can read the pod log, or the environment of the pod, is the install administrator through that header, whatever the
   routes say. The patch (fork WP-0014, T9) makes the boot key unusable once the installation is in service with an external login system: no value is read, so the key is not printed, `/boot/verify-boot-key`,
   `/boot/login` and the header all refuse it (the case of the path no longer matters). This is why `--enable-grist` stays off until the patch is in the image that STARTX runs.

## Findings of T1, second part (2026-12-19): read in the source of the fork, not run

Read in `lsn-grist-core` at `7d92ab029` (the clone of `grist-core`), without starting anything. They fix the values contract of the chart and correct two statements above.

- **One bucket for the documents, with versioning: not two buckets.** The official example `docker-compose-examples/grist-with-keycloak-postgres-redis-rustfs`
  sets one bucket (`GRIST_DOCS_MINIO_BUCKET`, with `GRIST_DOCS_MINIO_ENDPOINT`, `_PORT`, `_USE_SSL`, `_ACCESS_KEY`, `_SECRET_KEY`) and enables the versioning of that bucket
  (`rc bucket version enable`); the snapshots of a document are versions of its object, and `GRIST_EXTERNAL_ATTACHMENTS_MODE=snapshots` keeps the attachments in the
  same place. The "bucket for the snapshots" of the amendment above does not exist: one bucket, one set of credentials, versioning on as a prerequisite (T9). The checks
  of D5 apply to that bucket. Variables of the AWS credential chain and a prefix (`GRIST_DOCS_S3_*`) exist too; the chart uses the `MINIO` family of the example.
- **The database** is `TYPEORM_TYPE=postgres`, `TYPEORM_HOST`, `_PORT`, `_DATABASE`, `_USERNAME`, `_PASSWORD`; **the cache** `REDIS_URL`; **the session** `GRIST_SESSION_SECRET`.
- **Roles.** `GRIST_SERVERS` takes `home`, `docs`, `static`, `app` (default `home,docs,static`), as the ADR says. Each doc worker needs a distinct identity:
  `GRIST_DOC_WORKER_ID`, or an address that reaches it and no other (`APP_DOC_INTERNAL_URL`, then `APP_DOC_URL`; `DocWorkerIdentity.ts`). A StatefulSet gives each pod a stable name and address.
- **Routing of a browser to a doc worker.** Without `GRIST_FLEET`, every doc worker must be reachable by the browser at a public URL of its own (`APP_DOC_URL`, `README.md`):
  a route per worker, as this ADR planned. `GRIST_FLEET` lets one URL serve all the workers (the servers proxy to each other), but it needs a build that has the proxy
  and an activation key that includes it (`FlexServer.ts` l.1510, `BootProbe.ts` l.195): it is a feature of the full edition, not of the community image.
- **The admin.** The official example sets `GRIST_ADMIN_EMAIL`, the e-mail of the administrator. That variable is not in the list of ADR requirement 9 and the effect assertion
  now refuses it; the first version has no administrator set by the operator. Decided on 2026-12-19: a field `adminEmail` (see "Decision, the first administrator" below).
- **Org layout.** `GRIST_SINGLE_ORG=<name>` pins the instance to one team site, `GRIST_ORG_IN_PATH=true` serves the teams under a path; `APP_HOME_URL` and `APP_UNTRUSTED_URL`
  are the two origins. Which layout a `Suite` gets is a choice for T4; one team site per `Suite` fits the isolation of ADR-0024.
- **Still to verify**, by running the images (T1 on a workstation or T10): the cookie domain and `SameSite` on the second origin, the real routing of a document to a worker through
  Valkey, the health endpoint of a worker, and what a worker needs from Keycloak (the login is a job of the home servers if the roles are split; to confirm).

## Amendment (2026-12-19): the design review of lsn-security

lsn-security reviewed this ADR and WP-0014 on 2026-12-19: the direction and the nine requirements are right, and the documents may be
pushed as `proposed`. The ADR is now `accepted` (the user, 2026-12-19), but the points of this amendment that are marked as conditions of T1 and T3 (the one issuer URL and the CA
semantics of Node, the label rule, the boot key fix of the fork) are OPEN conditions, not met: the status does not say that they are. Nothing here is verified in a cluster.

**With D1 ([ADR-0030](ADR-0030-keycloak-over-https-inside-the-cluster-on-openshift.md)).**
- Grist is in the effect gate of the Suite (the list of apps in `suite_trust.go`, `appsHoldHTTPS`): the closure of the plain HTTP of Keycloak
  must not happen while a Grist pod still uses the old URL.
- Grist reads ONE issuer URL (`GRIST_OIDC_IDP_ISSUER`). ADR-0030 has a public issuer for browsers and an internal one for pods. T1 decides:
  the pods go through the router (a hairpin, and they need the CA of the router), or the fork `lsn-grist-core` carries an option for a second URL.
  The decision is written here before T3 ends its review.
- The CA mechanism of ADR-0030 is the `ca.crt` of the OIDC Secret, mounted and named by `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, as the ONLY
  CA. Node reads `NODE_EXTRA_CA_CERTS`, which ADDS to the system roots. Which semantics Grist gets is written here, and a test shows that
  Grist verifies the certificate of Keycloak with it.
- The rule of `oidcCATrusted` applies to the new app: the Secret that the Suite controls for it, whose `ca.crt` is the bundle of the platform
  (`trustsItsOwnCA` and the byte comparison of `v0.11.1`; the label rule of d1-crd was not enough). When Grist gets `OIDC.CA`, it joins
  the wiring test of `app_reader_wiring_test.go`.

**With D5 ([ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md)).**
- A database index of its own in Valkey is not isolation: any client that has the password can `SELECT` another index, and Grist keeps in
  Valkey which worker serves which document, so write access to it redirects every document of the `Suite`. See requirement 10. The scanner
  queue of [ADR-0018](ADR-0018-filescanner-in-a-suite.md), cited above as the precedent, has the same question.
- The documents bucket is ONE bucket with versioning (the snapshots are its versions: see the findings above, which correct the earlier text of two buckets); the checks of
  D5 (the bucket check, its budget, `allowedS3Endpoints`) apply to it.

**With ADR-0029.** No published suite release has the allowlist yet, so a user value can still reach the chart: requirement 1 holds without it.

**More requirements** (lsn-security, 2026-12-19):

10. Valkey isolation per `Suite`. A write on the Valkey of the app forges sessions and redirects every document to a worker that the writer chooses; a read steals the
    sessions. So the instance is of its own: see the ruling below (an ACL user and a database index are refused). The same question is open for the scanner queue.
11. No anonymous access: `GRIST_FORCE_LOGIN=true` is set by the operator (the spike sets it), T1 checks that `GRIST_ANON_PLAYGROUND` is
    off and that no anonymous document can be created, and T10 tests that an unauthenticated request creates and reads nothing.
12. Identity by e-mail: Grist identifies the user by the e-mail claim. `GRIST_OIDC_SP_IGNORE_EMAIL_VERIFIED` is never set, and the Keycloak
    client requires a verified e-mail, so that a user who edits their own e-mail cannot take the account of another person.
13. Deprovisioning: a user disabled in Keycloak keeps the Grist session until its cookie expires, and the API keys of a user survive. T1 and
    T10 check the session lifetime and the switch of the API keys; the residual is written in the user guide next to the missing back-channel logout.
14. Least privilege of the doc workers. With `pyodide`, formulas run in the Node process that holds the credentials (S3, PostgreSQL, Valkey): an
    escape reaches every document of the `Suite`. So: no Keycloak client secret on the workers (the login is a job of the home servers, if Grist
    allows the split); `automountServiceAccountToken: false` on every pod; the egress of the workers limited to S3, Valkey and PostgreSQL. This is
    the residual of the sandbox choice, which is weaker than `gvisor`, and the user guide says so.
15. The full edition and `forwardAuth`: the image of the full edition comes from the user, by digest only (a tag is refused by the schema), and
    the platform may restrict the registries or require a signature ([ADR-0023](ADR-0023-policy-for-rendered-workloads.md)); `forwardAuth` is an
    authentication that trusts a header, so the CRD does not offer it until it is implemented.
16. The environment wins over the database, so the operator pins every setting. Grist reads a setting from the environment first and then from the database
    (`activation.prefs.envVars`, `AppSettings.read`). An install administrator writes the database with `PATCH /api/install/prefs` (the key names are not checked in the request, but only the names of `SettingEnvVar` are stored: see the correction of 2026-12-21 below) and with
    `POST /api/config/auth-providers/set-active`. A setting of `SettingEnvVar` that is ABSENT from the container env is open to the install administrator and to whoever holds the boot key. The operator
    renders every setting of the pin table below in the env of every Grist container, and the effect assertion (requirement 1) reads the applied Deployments and StatefulSets: a
    setting that is missing, or has another value, is a refusal with a condition. "Present" includes an explicit empty value; an unset variable is not a pin. The empty-env pitfall:
    `corev1.EnvVar.Value` has `omitempty`, so an applied empty value is read back as a name with no `value` and no `valueFrom`; the assertion treats that as an empty value (present), and a
    missing name as a refusal (`TestGristEmptyEnvIsAPin`).

**The boot key.** The blocking requirement stays. The proper fix is in the fork: `lsn-grist-core` stops printing the key in the log, or
disables the boot login when OIDC is active (a task of the fork WP, lsn-startx-context WP-0014, not only an operator test). Whatever T10 answers
to "does the key give admin in service with OIDC", the pod logs also go to the log aggregator of the cluster: that is a leak path, written here.
The key is random per `Suite` and can be rotated. Until the fork is fixed, every user who can read the pod logs of the Grist namespace is treated as a
possible administrator.

**The untrusted origin** on a separate SITE is a requirement on the platform: a second domain or a wildcard host with its certificate and its DNS
([ADR-0008](ADR-0008-platforms-and-exposure.md)). The platform provides it. When the platform has one domain only, the `Suite` refuses Grist with a
condition; it never falls back to a subdomain.

**Decision, the trust of the image of the full edition** (lsn-main raised it, lsn-security ruled on 2026-12-19). `fullEditionImage` receives the
connection Secrets of the `Suite` (S3, OIDC) and the session secret, and runs under the workload policy and the egress of the platform, so a tenant that can
write a `Suite` must not introduce an image that the platform has not chosen. Option (2) is taken: only an image from a list on the `SuitePlatform`,
`spec.allowedGristFullEditionImages`, written by the cluster admin (the platform is cluster-scoped, so the access model already covers it): images by digest, or
a registry path that ends with a slash in which an image by digest is allowed. A tag is refused everywhere (the schema).
- With an empty or unset list, `edition: full` stops with a condition that names the missing list. It never falls back to the community image and never
  accepts any digest. A `Suite` that names a digest that is not on the list gets the condition and no workload (T6, `TestGristFullEditionNeedsAnImageOfThePlatformList`).
- Whether upstream signs its images is not verified (T1). What replaces a signature for an image of this list is the digest that the platform admin
  records in it. Where the workload policy of [ADR-0023](ADR-0023-policy-for-rendered-workloads.md) can check a signature, it applies.
- The activation key Secret is in the namespace of the `Suite`; the operator refuses that the same Secret serves anything else, and the key is never in a log, a
  status, a condition, an event or a rendered env (`secretKeyRef` only: `TestGristActivationKeySecretIsUsedOnlyHere`, T6).
The options (1) any digest and (3) the field on the platform only were not taken: (3) would remove the choice that the user gave the customer on 2026-12-14.
The licence of the full edition stays the question of the user.

**Decision of the user on the full edition, 2026-12-19** ("field present, controller disabled"). `edition: full` stays in the API, and it is already in the schema. The controller REFUSES it
with a condition that names the reason only (no image, no registry), until the user tells lsn-main that the licence of that use is confirmed with Grist Labs. The user did not rule on the licence
itself, and this ADR does not say that it is confirmed. So the path of the full edition is a refusal with a test, not a workload; the gate of the image list above stays and is tested too, and the
refusal holds even when the image is on the list (`TestGristFullEditionIsRefusedEvenWithAListedImage`, T6).

**Decision, the first administrator** (the user, 2026-12-19, with lsn-main; the rules of lsn-security). The field is `adminEmail`, in `Suite.spec.apps.grist` and in the `Grist` resource (one Go
type, `GristSettings`): one address, in lower case, at most 254 characters. The operator puts it in `GRIST_ADMIN_EMAIL`. The schema refuses the reserved top-level domain `.invalid`, `support@getgrist.com`, a list, a
name and an upper-case address. Unset, the operator sets the sentinel `no-admin@grist.invalid`, so that nobody is administrator and the default address of the upstream project never is. The spec is the record: the status carries
only the condition `GristAdmin` with the reason `Configured` or `NoAdmin`, never the address and never the boot key (`TestGristAdminEmailIsInNoStatusConditionOrEvent`). Requirement 12 holds: the administrator signs in with
an e-mail that Keycloak has verified. The effect assertion allows only that value or the sentinel (`TestGristAdminEmailSentinel`). The person who writes `adminEmail` is the customer of the `Suite`, see the residual below.

**Decision, Valkey** (ruling of lsn-security, 2026-12-19; it is a ruling, not a proposal). Grist always has a Valkey instance of its own per `Suite`, in the namespace of the `Suite`: not an ACL user, not a database index on the
cache or the durable instance, and the external Valkey of a platform is never used for Grist (a `Suite` that has an external Valkey component gets Grist on its built-in instance anyway; the other apps keep the external one). The password comes from a Secret that only the Grist pods and that Valkey mount, and
`--requirepass` is on. A NetworkPolicy lets the Grist pods only reach port 6379 of it. The row "an ACL user per `Suite`, limited to its key prefix, or to its database number" of the table of
[ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md) is struck for Grist, and the five test cases of lsn-security go into `TestGristValkeyIsolatedPerSuite` (T5).

**The pin table** (requirement 16; the 12 settings that the database can persist, of `gristSettings.ts` l.46 to 71, six more of lsn-security, and three that the image can set: 21 variables in all). Every value is in the env of every Grist container:

| Variable | Value |
|---|---|
| `APP_HOME_URL` | the `https` URL of the main host, equal to the host of the route |
| `GRIST_FORCE_LOGIN` | `true` |
| `GRIST_LOGIN_SYSTEM_TYPE` | `oidc` |
| `GRIST_SANDBOX_FLAVOR` | `pyodide` |
| `GRIST_SERVER_EDITION` | `community` (the full edition is refused by the controller; an install administrator who switches the edition makes Grist download the extensions at runtime) |
| `GRIST_ANON_PLAYGROUND` | `false` |
| `GRIST_IN_SERVICE` | `true` |
| `GRIST_BOOT_KEY` | `secretKeyRef` to the generated Secret, random per `Suite`, never a literal |
| `GRIST_ADMIN_EMAIL` | `adminEmail`, or `no-admin@grist.invalid` |
| `GRIST_ORG_CREATION_ANYONE` | `false` (one team site per `Suite`) |
| `GRIST_PERSONAL_ORGS` | `false` (T1 and T10 check that a user can still create a document in the single site; if not, this may be `true`, and the previous stays `false`) |
| `GRIST_GETGRISTCOM_SECRET` | present and EMPTY; any value from the user is refused (it is the base64 JSON of an upstream provider, not a random value: an empty value makes the provider unavailable) |
| `GRIST_EXT_FULL_EDITION_BASE_URL` | present and EMPTY (the image sets an `https` URL: empty disables the download at runtime) |
| `GRIST_OIDC_SP_IGNORE_EMAIL_VERIFIED` | `false` |
| `GRIST_SUPPORT_EMAIL` | `no-support@grist.invalid` (read at load, from the env only; the support user may add or remove everyone and anonymous on a resource, so it is never the admin) |
| `GRIST_DEFAULT_EMAIL` | `no-default@grist.invalid` (the second fallback administrator: the effective admin is `ADMIN || DEFAULT`) |
| `GRIST_TELEMETRY_LEVEL` | `off` |
| `GRIST_MCP_ENABLED` | `false` |
| `GRIST_FORCE_ENABLE_ENTERPRISE` | `false` (it wins over `GRIST_SERVER_EDITION`; the full-edition image sets it: an image that sets it would run the full edition) |
| `GRIST_ALLOW_AUTOMATIC_VERSION_CHECKING` | `false` (the image sets it from a build argument) |
| `NODE_ENV` | `production` (the image sets it) |

Tests (T4): `TestGristEffectAssertionPinsEveryDatabaseSetting` (each setting removed or changed one by one on the applied objects gives a refusal, `envFrom` and init containers too),
`TestGristEmptyEnvIsAPin`. Not verified at runtime: that the environment wins over the database for each of them, and that the provider of getgrist.com is really skipped (T1, T10).

**Documented residual, the settings that the operator does not pin** (the user, 2026-12-19; lsn-security recommended it on the condition that the pins and the check below are done). The list above is
what the types of Grist name. The database accepts ANY key, and about 80 variables are read through `appSettings` (for example `ASSISTANT_CHAT_COMPLETION_ENDPOINT`, which sends the content of documents to an
endpoint of the administrator's choice, `ALLOWED_WEBHOOK_DOMAINS`, `GRIST_TEMPLATE_ORG`, `GRIST_IGNORE_SESSION`). So the person who holds `adminEmail`, the administrator of the `Suite` (the customer), can
set, in the instance of their own `Suite`, every variable that the operator does not pin. The user guide says so. This residual is NOT closed: it is accepted as written, and it is reduced by two things, neither done yet:
(a) a check in CI that fails when a variable of the settings list of the fork is not classified as pinned, refused or free (`TestGristSettingsAreClassified`, an open task of the WP; it lives where the list can be read, the fork or `hack/` of the
operator, against the pinned fork commit); (b) a patch in the fork that makes Grist ignore the settings of its database, or refuse unknown keys on `/api/install/prefs` (a later task of the fork WP, next to the fix of the boot key). The patch removes
the risk that a customer administrator widens their own instance; until it lands, `adminEmail` is trusted with the settings that are not pinned.

**Correction of the residual (2026-12-21, read of the fork at commit `d850348ea`, lsn-security; source read, not run).** The decision above stands: the user accepted the residual on 2026-12-19. Two of its statements were wrong about
what Grist does, and are corrected here, not rewritten. (1) The database does not accept ANY key through Grist's API. The row `activations.prefs.envVars` is written by `Activation.updateFromProperties`, which keeps only
the names of `SettingEnvVar` (`Object.assign(..., pick(props.prefs.envVars, SettingEnvVar.values))`, `app/gen-server/entity/Activation.ts:108`); its callers are `ActivationsManager` (`updatePrefs`, `updateEnvVars`), `Boot`,
`ConfigBackendAPI`, `PATCH /api/install/prefs`, `migrateConfigFileEdition.ts` and the entry point `stubs/app/server/server.ts`. The one other write is the creation of the row (`ActivationsManager.current`), which stores
`GRIST_BOOT_KEY` and `GRIST_IN_SERVICE`, both in the list. `SettingEnvVar` has 12 names (`app/server/lib/gristSettings.ts`), and all 12 are in the pin table, so the environment wins for each of them. (2) The read side is NOT
filtered: `AppSettings.read` tries the environment, then the database, and loads the whole row, so a name that the row holds is honoured, absent or free names included, whatever wrote it. So the administrator of a
`Suite` cannot, through the API, set a variable that the operator does not pin; what is left is the trust in whoever can write the row directly (the database credentials, a restore), and a later fork commit that widens
`SettingEnvVar`. The check (`hack/grist-settings.py`, run by Lint on the fork at the commit of `hack/grist-settings.tsv`) fails on a name that the table lacks, on a read of the environment that nobody reviewed, on a name that the
database can store and that is not pinned, on a change of the unions, of the reading-side filter (`AppSettings.ts`, `pickEnvVars.ts`, `pickSettingEnvVars`) and on a call of `setEnvVars` that does not pass it (dated correction 2026-12-21, round 3 of lsn-security: the fork keeps only the 12 names of `SettingEnvVar` when it reads the row, so a direct write of the row cannot widen what the database sets either, whatever writes it; the list of writers of the first version is gone); it does not run Grist and does not read the base image of the Dockerfile.
Two install settings that are not environment variables stay open and are not in the table: `onRestartReplaceEmailWithAdmin` and the install configuration `audit_log_streaming_destinations` (not verified at run time).
The image is a setter too: the Dockerfile sets, among others, `GRIST_ALLOW_AUTOMATIC_VERSION_CHECKING` (from a build argument, true for the full-edition image) and `NODE_ENV`, and the full-edition image sets
`GRIST_FORCE_ENABLE_ENTERPRISE`, which wins over `GRIST_SERVER_EDITION`; the pod environment wins over the image ENV, so the three are pinned (below). Later layers, not done: the patch of task T11 of the fork WP, which should
filter every `setEnvVars` site with `pick(SettingEnvVar)`, and an empty-value pin of the names that `appSettings` reads and that open a way in or out (the auth names, the egress names, the OIDC identity names).

## Amendment (2026-12-19, second): the review of the code of T4 by lsn-security

The code of T4 was reviewed by three independent reviewers and replayed by lsn-security (NOT OK on the first head, five must-fix and six should-fix). What the code now does, and what the ADR therefore says:

- **The assertion on the pods is a set, not a deny-list.** `ExpectedFor(Params)` writes the pods from the Params (the home Deployment and the doc StatefulSet, one container each, every variable with its literal, its
  key of a Secret or its field, the volumes, the mounts, the pod user), and the check refuses any difference, on the rendered objects before the apply, on the Deployments and StatefulSets as the cluster holds them
  right after it (before the wait for the rollout), and on the Pods read by their labels. A container that an injector added, a second service account, a token, a host namespace, a hook, an exec probe, a volume
  of a host path, an optional reference to a Secret or the key of another entry is refused with a message that names the variable or the field and never a value. A check that saw no container of Grist, or only
  one of the two workloads, is a refusal. The 18 variables of the pin table stay, as the part of this set that the environment variables of the database make necessary.
- **Free scalars of the chart.** The chart quotes and types every value that reaches a template (names, hosts, sizes, numbers, the pull policy), so that no value with a newline becomes structure of a pod, a claim or a route.
  The operator owns the whole `oidc.ca` map and the three fields of the pod user (on OpenShift all zero, the SCC gives the user).
- **The hosts.** The guardrails of the platform (`allowedDomains`) read the hostname, the untrusted host, the domain of the doc workers and the host of each worker.
- **The release.** A Grist entry in a suite release must list `allowedValues` (`[]` for none); a release without it is refused. This is for Grist only: Messages cannot carry a list until v0.12 (ADR-0029), and the other
  apps keep "absent means no limit".
- **The kind is off.** The manager flag `--enable-grist` is false by default until the NetworkPolicies of T7 and the release gate are met: a `Grist` resource is refused (`UnsupportedKind`, before the release is read) and
  a `Suite` that enables Grist creates nothing for it and says so in `AppsReady`. A `Suite` that enables Grist while the operator runs it, and has no `oidc` Secret, holds the closure of the plain HTTP of Keycloak
  (ADR-0030): the gate of D1 waits for the Grist that the `Suite` owns. The user guide says so (T7).
- **A Grist with no Suite** refuses a connection Secret that the operator made for a `Suite` (labels of the managed Secrets). The same fix for the other kinds is a task of WP-0013 for v0.12.
- **Namespaces of teams.** A namespace with a `Grist` is one, for the rule that the operator writes the role Secret of the platform database only where no team admin reads Secrets.

## Amendment (2026-12-20): the live check of the pods during a rollout (design note v2, reviews of lsn-security on 528c897 and 4e42d4c)

What the code of grist-t4 does after the design note on P1 and the reviews of its first heads:

- **Every Pod is compared with the render in full.** A Pod's role (home or doc) is the one of the workload that controls it, never its label. A Pod or a ReplicaSet that a workload of the app controls, and
  that differs from the render, passes only inside a rollout window, and only when it equals **in full** the render of the last pass at which every pod was the render (the former check). Anything else
  is refused at once: a foreign Pod, a Pod of a render that was never live, a Pod that no workload controls.
- **The window is the operator's own.** Before an apply that changes the pod template of a workload, the operator writes the hash of the template of its render in the app status
  (`status.renderRecords`). A change made while the app was Equal (`status.liveState`) opens a window for that workload alone, from the moment the apply succeeds, for 15 minutes. A change made while the app
  was not Equal opens none. The first record of an app (new, upgraded, restored, re-created) opens none. A window start in the future is no window. A change during a window does not move it.
- **What the cluster holds is read back as it is and compared with the render of the pass**: the Deployments, StatefulSets, older ReplicaSets, Pods, Ingresses and Routes of the app, read as unstructured
  (a field that the Go types do not know reaches the check). Every pod, container and nested object is an allow-list of keys. Every key whose value the render decides is compared with it: replicas,
  selector, labels, claims, resources, pull policy, probes, routing. The few keys that are read and not compared are listed in the code (`freeKeys`), each with its reason.
- **Residuals**, for the user through lsn-main:
  1. The former check is kept **in operator memory**, at most 256 apps (lsn-main, 2026-12-19). After an operator restart during a rollout, or an eviction, the Pods of the render before are refused until
     the rollout ends: the app shows `PolicyRefused`, with a message that says so, and the state clears by itself. This happens at an upgrade of the operator that changes the Grist chart or its render.
  2. Each change that the operator makes while the app is Equal opens a new window. On a standalone Grist a `grist-admin` can cause one through the spec and the allowed values, and anyone who can write a
     connection Secret of the app can cause one, on a Suite-managed Grist too, because the hash of those Secrets is an annotation of the pods. Inside a window only Pods equal to the render before pass.
  3. The Pods are listed, not watched: a change is seen at the next pass (30 seconds during a rollout, otherwise the resync period, 10 minutes, or an event of the app).
  4. The window counts from the apply. A legitimate rollout slower than 15 minutes ends in `PolicyRefused` until it is complete, then heals.
  5. Two replicas of the operator need leader election. The shipped manifest runs one replica with `--leader-elect`; the flag is off by default in the binary. Without it two replicas would interleave
     the records and, since the status is written without an optimistic lock (third amendment), overwrite each other's records and verdicts.
  6. On OpenShift the user, the group, the supplemental groups and the SELinux level of a live Pod are the SCC's: another range than the project's passes the check. The SCC admission is the guard.
  7. The object storage endpoint is checked as an address (the dial guard's list, no zone) and as a name. A name that resolves to a metadata service cannot be stopped by a check of the name. The egress
     NetworkPolicy of the namespace is the bound. Adding 192.0.0.192 (Oracle Cloud Classic; OCI uses 169.254.169.254, already listed) changes the policy of every namespace, so it left the Grist
     branch and is reviewed apart in lsn-operator. A namespace with an egress policy of its own gets no policy from the operator (`EgressPolicyByAdmin`), and then relies on the administrator's policies.
- **v0.12 follow-up: keep the former check across restarts.** Two options, the choice left to v0.12: the former Params in the app status (the administrator's address only as a hash, so that requirement 9
  and `TestGristAdminEmailIsInNoStatusConditionOrEvent` keep holding), or a ConfigMap that the operator alone writes.

## Amendment (2026-12-20, second): no placement for Grist in v0.11, and what the record of a Suite-managed app relies on

- **No placement for Grist in v0.11** (decision of the user, 2026-12-20, review C-4 of lsn-security). The live check does not compare a placement with the render, so the operator gives none:
  - the chart has no node selector, toleration or priority class (fork commit 6706d4d87; the chart of the tests pins 359feca1f, which only rewords the README), and a placement key under `home` or `docWorkers` fails the render;
  - a `Grist` with `spec.placement`, or a placement under `spec.components`, is refused (`PolicyRefused`) and nothing is applied; a suite release that gives Grist components is refused
    (`ReleaseUnavailable`);
  - **a Suite does not apply its placement, or the platform's, to its Grist**: the Grist pods go where the scheduler puts them. A placement asked on the Grist entry of a Suite is passed on, and the
    Grist refuses it and says why.
  Placement for Grist comes in v0.12, compared with the render like the rest of the pod.
- **The record of a Suite-managed app** (design note P4, decision D1: record on equal). An app counts as the Suite's when the fields that the Suite owns equal the spec that the Suite computes, and only
  once the status of the Suite that records it has been written. That proof holds because no tenant can write that status: the delegated roles (`config/rbac/delegation_roles.yaml`) grant no verb on a
  status, and none of them aggregates into another role. **A cluster that grants a status verb on the Suite or app kinds to a tenant role, directly or through an aggregated ClusterRole (for example one
  labelled to aggregate into the built-in `admin` or `edit`), breaks this proof**: a tenant could then write the record and make the Suite trust an app that it did not write. The administrator must not
  grant it; `docs/user-guide/upgrading.md` points here.

## Amendment (2026-12-20, third): the review of 399d8b1 by lsn-security (round 7)

What changed in the live check, and the residuals that it leaves:

- **The former check judges only what differs.** During a rollout the Deployment and the StatefulSet already carry the new render: the Pods and the older ReplicaSets that differ from it are checked, each
  in full, against the render of the last Equal pass, and nothing else is (review B0).
- **The verdict and the window are stored whatever another writer does** (reviews B1 and M-A1). The operator writes the status of an app with merge patches that carry no optimistic lock: a team that
  writes its Grist many times a second no longer makes the operator's write fail, so a refusal is stored and a window start is stored. This is sound only because the operator alone writes that
  status (see the second amendment: a status verb granted to a tenant role breaks it), and because one replica works at a time (leader election, residual 5). The start of a window is stored by a write of its own right after the apply; if it fails, no window is open in
  that pass. A pending window keeps the time of its record, and starts at the apply but never later than two minutes after the record: the bound is at most 17 minutes after the record.
- **The live state is the verdict of the current pass** (review B5): a pass that stops before the live check, or whose read of the pods fails, leaves it unknown, and a change made then opens no window.
- **The cache of the former checks** keeps the most recently used apps, at most 8 per namespace among the 256, and forgets a deleted app (review B3). A terminating Pod keeps its workload rolling, so
  that the end of a Deployment rollout is no refusal (review B4). The note "the operator restarted or forgot this app" is given only when a window is open or pending (review B2).
- **Allow-lists** (review C): a resource with limits only is compared as the API server stores it on a Pod (each limit is also the request); false is accepted only for the keys that a rule lists; the
  value of the connections hash, the metadata of a pod template and the index label of a doc worker are compared.

Residuals, for the user through lsn-main (in addition to those of the first amendment):

8. **A Pod that a person makes, with a forged controller reference** (review S-A1). Its content must equal the render in full, but the check cannot tell its node from one that the scheduler chose:
   the kubelet marks every Pod as scheduled, including one whose `nodeName` was written at its creation. What is at stake is the placement (a node that the scheduler would not have chosen, the taints
   skipped), never the content of the container. On OpenShift, the value of the annotation `k8s.ovn.org/pod-networks` and the name of a `grist-dockercfg-*` pull Secret are the same case: they may set the network
   identity of that Pod, never what runs in it (the image is pulled by digest). Making a Pod needs the right to create Pods: no delegated role of the operator has it, but the built-in `admin` and `edit` roles (an OpenShift
   project admin) do. Whether OVN-Kubernetes takes a value of the annotation written at the creation of a Pod is not verified ("may"); a read-only check is in T12.
9. **The check is a sample** (review S-A2). The Pods are listed at each pass, not watched: a Pod that runs only between two passes (up to the resync period, 10 minutes, after an Equal pass) is not seen,
   and a team that can start a pass knows when the next one comes. Each Pod that is seen is checked in full.
10. **Transient refusals** (review B6), all of which clear by themselves: an apply that fails half way (the workloads that changed and the ones that did not); a workload renamed by a new chart (its old
    Pods are controlled by no workload of the render until they are gone); a StatefulSet scaled down between the update of its replicas and the deletion of its Pod.
11. **A LimitRange of the namespace** that adds requests or limits to the Pods makes them differ from the render: they are refused (it fails closed). Set the resources of Grist in the values instead.
12. **An apply that the team makes fail** (for example its own controller reference on a rendered Service) keeps the app on `ApplyFailed` while the cluster holds the last Equal render, never
    `PolicyRefused`; an operator fix (a new image) is then not applied until the team removes the cause.
13. **An OpenShift project node selector** adds `spec.nodeSelector` to every Pod of the project: the Pods are refused. To be checked read-only on the lab before the gate T12.
14. **Load**: a team that writes its Grist many times a second starts as many passes. The writes of the operator no longer fail, but each pass applies and lists. A filter on the events of the app (a
    predicate on the generation) is a v0.12 item for every kind (lsn-operator WP-0013).

## Amendment (2026-12-20, fourth): the review of af81613 by lsn-security (round 8)

- **A status write is a difference with what is stored** (reviews R8-1 to R8-3). Each write reads the status as stored, without a cache, and sends the difference with the status of the pass, so a
  field that the pass cleared after an earlier write of the same pass is sent as a null. The write is sent from a copy: the answer of the server never replaces what the pass holds (the inventory of
  the apply, the URL, the conditions, the generation that it rendered). The pass of a kind whose pods are checked starts from the object as stored, never from the cache (review R8-4).
- **A stale verdict is withdrawn when the status cannot be written** (reviews SZ, A1 to A3 and C-F1 of round 9, which replace the compact refusal of round 8). A team can make a growing
  status write fail by padding its object up to the size limit of the API server. When the final write of a pass fails and the stored status still says that the pods are the render (the live
  state Equal or RollingOut, or Available), while the pass found otherwise or could not look (a refusal, an early stop, a record that could not be written), the operator withdraws that verdict
  with a write that only removes (round 10, review F1: a change of a value would add an entry to the managedFields of the object, which the team can rewrite, and grow it): the live state and the
  three state conditions (Available, Progressing, Degraded) are removed; nothing is changed or added, the records and the inventory stay as stored. Such a write shrinks the status, and, measured
  offline with the field manager of apimachinery and the schema of the CRD, the whole object too, managedFields included, even when the team removed the operator's entry from them (review F1). Every reader of Available takes an absent condition as not available. When the app is being deleted (a finalizer of another writer can keep it so), no pass runs: the
  verdict is withdrawn once the same way, with a `VerdictWithdrawn` event (review F2): Normal for a foreground or orphan deletion, which ends by itself, a Warning when another finalizer holds
  the app, and `StaleVerdictKept` when the withdrawal cannot be written. A pass that panics withdraws the stored verdict too, before the panic goes on. Each case has a Warning event, and the operator log records the failed write:
  `VerdictNotStored` when the stored verdict was withdrawn, or when the stored status already did not say that the pods are the render while the pass refuses; `StaleVerdictKept`, a reason
  of its own so that it does not fold into the series of the others, when the withdrawal failed or the stored status could not be read again (nothing was withdrawn: it may still say Available;
  sent then only if the status said Available, Equal or RollingOut when the pass began, so that an outage of the API server does not warn for every app).
  They are also sent when the write failed for another reason than the size; none is sent for an app deleted during the pass. Every kind starts its pass from the
  object as stored, read without a cache (review B9-1), and the body of each status write names the UID of the app (review A5). A real API server ignores that UID on a status write (reviews I1 and F3): the only protection
  against an app deleted and made again during a pass is the check of the UID on the read just before the write, a window of milliseconds; the former checks are kept by UID, so the new app
  fails closed.
- Residuals:
  15. The refusal itself (the names of the refused Pods, the reason) is not in the status while the padding stays, which the team controls: the status has no live state and no Available
      condition, and the details are only in the `PodsDrifted` and `VerdictNotStored` events. The inventory of a pass whose final write fails is not stored either: an object that that pass
      applied is not pruned when a later render drops it (it is owned by the app and goes with it; leakage and quota, not a bypass of the check). If even the withdrawal cannot be written (the stored object no longer fits, or the API server
      refuses the write for another reason), the status keeps showing the last stored verdict, possibly Equal and Available, which misleads the Suite and its readers until the next write that
      succeeds; the `StaleVerdictKept` event (an object of its own, which the padding does not affect) is then the only signal. The troubleshooting guide tells the platform administrator to
      watch it. The passes go on meanwhile: each applies the render before its live check, so only a change of a pod template whose record cannot be written is held back. A size bound on `spec.values` and `suiteValues` and an admission policy on annotations are a v0.12 item (lsn-operator WP-0013).
  16. An operator replica that has lost its leader lease but has not stopped yet can still run a whole pass of an app: its record, its window, its final write and an apply (leader election,
      residual 5). The next pass of the new leader writes its own verdict again.
  17. An app that another writer holds in deletion by a finalizer (a team that has delete on its app and adds its own finalizer): no pass runs, its owned Pods keep running and are no
      longer checked. Its verdict is withdrawn once (no Available, a `VerdictWithdrawn` Warning event); the platform administrator finds who holds the finalizer.

## Amendment (2026-12-20, fifth): grist-t4 on P4, and no record-on-equal for Grist

grist-t4 is rebased onto the operator devel that holds P4 (the Suite owns the reach fields of its apps, creates them with Create and
records their UIDs in `status.createdApps`, which only the operator writes; record-on-equal takes over the apps of an earlier operator).

- **The Suite of a Grist is the one that recorded it.** The check of the connection Secrets and the address of the administrator take a
  Grist as a Suite's when the Suite enables it, controls it by name and UID, and recorded its UID. The rule of review Q1 (an owner
  reference written only by an apply of the Suites' field manager) is gone: P4 creates the apps with Create.
- **No record-on-equal for Grist** (decision of lsn-main on the review of lsn-security). A Suite records a Grist only when it creates it
  itself, in that pass; when the record fails, the created Grist is deleted and the next pass creates it again. Any other Grist that the
  Suite controls and has not recorded is an `AppConflict`, whose message gives the exit: delete it, and the Suite creates its own. Why: no
  Grist of an earlier operator exists to take over (no release before v0.11 has the kind), and a Grist that a team ran before, then
  pointed at the Suite with a forged controller reference, would otherwise become the Suite's with what it left (its generated Secret,
  the claims of its doc workers, the last check of its pods).
- Residual 18: a restore of a Grist resource from a backup, or a crash of the operator between the create and the record, gives that
  `AppConflict`; the exit is the same (delete the Grist resource and the claims of its doc workers; its documents are in the bucket and
  the database of the Suite, which stay). The troubleshooting guide gives the commands.
- **The claims of the doc workers** (decision of the user, 2026-12-20, on what was residual 19). A claim that outlived an earlier Grist
  of the same name, possibly a team's, would be mounted by the next one, and Grist uses a local copy when the cache of the routing has
  no checksum for it and the object storage holds no newer version (HostedStorageManager of the fork, `_claimDocument`). Two answers:
  - the claims go with their Grist: the chart renders `whenDeleted: Delete` (`whenScaled: Retain`; fork commit 879b59c3c) and the live
    check requires it. A deletion loses only the edits that a worker had not pushed to the object storage when its pod stopped: it
    pushes after `GRIST_BACKUP_DELAY_SECS` (15 s) and when it closes, within the grace period of 30 s;
  - a defence for the claims made before that, or by hand: a Grist, the Suite's or a team's, is an `AppConflict` while a claim
    `persist-<name>-doc-<i>` (every ordinal from 0 to 19, the maximum of the API) is older than the Grist resource, and the Suite creates no Grist while
    such a claim exists. The operator deletes nothing: the exit is to delete the claims. The operator reads the claims by name (RBAC:
    `get` on `persistentvolumeclaims`, nothing else).
- Between the create of a Grist by its Suite and the record, the check of the connection Secrets waits instead of refusing the Secrets
  of the Suite (review A-2).
- Residual 19 (narrowed): the age check compares creation times; a claim made after its Grist exists is not proven to be the one of its
  StatefulSet (an owner reference or labels would be stronger: v0.12). A team with the right to create claims and pods (the built-in
  `edit` or `admin`, not a delegated role of the operator, and who can already exec into the pods) can make such a claim and have it
  mounted by the pod of that ordinal whenever the StatefulSet creates it: the first rollout of the ordinals below the replicas (the wait
  for the record of the Suite widens that window), a StatefulSet deleted while the Grist stays, or after deleting a claim and its pod;
  and ordinals from 20 on, which are never looked up, by scaling the StatefulSet past 20 before the live check refuses the replicas. Low:
  the actor already reaches the pods. A clock skew between API servers, or a restore that makes claims before their Grist, makes claims
  look older than it: the Grist is refused (it fails closed), and the message says that such claims may hold edits not pushed yet.
- Residual 20, the boot key: the boot key is always set: a Secret of the operator, given to the home servers and to the doc workers as an
  environment variable (`secretKeyRef` in the common environment of the chart). The control is the patch of the fork on
  fix/boot-key-in-service: 46c11b721 (Grist ignores the boot key once the installation is in service with an external login system,
  whatever the routing) and 95214c9aa (a comment that says why). Neither is on the chart branch: the gate T12 checks, with an HTTP request
  that carries the boot key of the pod, that the image that ships carries them. What stays is a boot key in a Secret, readable by whoever
  reads the Secrets of the namespace.

## Amendment (2026-12-22): what stands between the work done and `--enable-grist`

The review of lsn-security on the merge of T5 and T13a (R11 on `832f6e5`, `0b14ee8`, then the rebase) and the decisions of the user of 2026-12-22 add the following. The flag stays off.

- **The mode and the server go together.** The TLS of the connection to PostgreSQL is the sslMode of the effective PostgreSQL component (the Suite's own, else the SuitePlatform's), never the sslmode of the connection Secret. The Secret
  must be the server of that component: for a managed cluster its host is the read-write Service of the cluster of the Suite, for an external server its host and port are those of the endpoint. Otherwise Grist waits, with a message that
  echoes no host. The reason: the Suite keeps the old Secret when its pass fails or stops before the infrastructure, so a mode decided for one server could meet the host of another (an external `disable` against a cluster that still runs).
  The host and the port are literals of the pods, decided with the mode (chart `database.host` and `database.port`), so that a pod that restarts while the operator waits cannot pair them again.
- **D1 (the user): credentials of the S3 service per app, in v0.12, before real tenants.** The Suite has one `credentialsSecretRef` for the object storage, so every app gets the same key. ADR-0024 says that the key of an app opens its bucket
  only; that is not true of the code. For Grist it is worse: the pyodide sandbox runs documents' formulas in the process that holds the key (requirement 14). Until the API addition exists, this is a residual, accepted for the lab only.
- **D2 (the user): Grist refuses a platform-default external PostgreSQL or S3** (coded: `PlatformDefaultServiceRefused`), with a clear condition, until D5 slice 2 (per-Suite isolation) is done. It fails closed. Grist alone refuses it: Docs, Drive and Messages keep the sharing between Suites on a platform-default external service until D5 slice 2 (a known open
  residual, WP-0013, D5). Until option 1 of ADR-0024 is implemented, such a service gives every Suite the same database `grist`, the same `bucket.grist` and the same credentials.
- **D3 (the user): the operator owns the memory limit and `maxmemory` of the Valkey of Grist** (coded: 256Mi, request 128Mi, `maxmemory` 80% of the limit). `noeviction` plus AOF must not fill the 1Gi volume or the node, with a Valkey component that is external or shared as well.
- **D4 (the user): the flag is a kill switch for what the Suite made.** With `--enable-grist` off, the Suite deletes the Grist resources that it created, exactly as when Grist is disabled in the Suite; the database and the bucket
  stay. This replaces the ruling of the first amendments that the flag is not a kill switch (a Grist that runs was left as it was). It is coded: the deletion runs before every check that can stop the pass, in the foreground (the workloads go first, even with a finalizer of someone else on the Grist), with the events `GristDeleted`, `GristDeleteHeld` and
  `GristKillSwitchForbidden`; a test names exactly the objects that go. What is still unverified is the real cascade on a cluster (T12).
- **The Valkey of Grist is always the built-in one.** An earlier ruling said that an external Valkey is refused; the code does not read the external component for Grist at all and builds its own instance, which is safer. The ruling is
  amended: there is no external Valkey for Grist, by construction.
- **L6, the Suite half, is coded**: Grist is in `SignsIn`, `UsesManagedIdentity` and `desiredClients` (a client of its own: `/oauth2/callback`, no back-channel logout, no mapper, only while the flag is on), so a Suite writes the oidc Secret
  `<suite>-grist-oidc` that the Grist controller reads and trusts through `oidcCATrusted`. The pairing with L2 (`ClientsNotAllowed` for a Grist-only Suite with clients on a platform that manages the realms) is tested (`externalkc_test.go`, after the rebase onto v0.11.3).
- **D2 stops the default, not a deliberate copy of credentials.** A team that copies the shared credentials that it already holds (they are in the connection Secrets of its Docs, Drive and Messages on that platform default) into a
  Suite-level component, or into a standalone Grist, reaches the shared server on purpose: the existing D5 residual, not something D2 can close.
- **The Valkey of Grist is bounded and keeps `noeviction`**, so a flood turns into a refusal of writes for everyone. T10 and T12 check whether anonymous requests write a session and which keys carry a TTL; if the sessions have one and
  the routing keys do not, `volatile-lru` for this instance is the answer (lsn-security, 2026-12-22). Not verified.
- WP-0014 T17 lists these items, the order of the merge and the nits of the review.

## Consequences

- Good: Grist reaches the Suite with the same resource, access model, policies and gate as the other apps.
- Good: the user chooses the edition and the login mode without changing the operator.
- Bad: the separate topology is the heaviest: three kinds of pods, two hosts, a route per worker. The one-process
  mode would be simpler to run; it stays possible later.
- Bad: no back-channel logout and no antivirus on attachments in the first version, both written in the user guide.
- Bad: the full edition depends on a licence (an open question for the user, who raises it with lsn-main; until it is confirmed the controller refuses the full edition) and on an image that STARTX does not mirror
  ([ADR-0028 (lsn-startx-context)](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0028-grist-third-party-upstream-and-the-lsn-grist-fork.md) of lsn-startx-context).
- Follow-up: [WP-0014](../wp/WP-0014-grist-app-in-the-suite.md) (T1 first: the points marked *to verify* can change this ADR);
  lsn-startx-context WP-0014 (the fork, the chart, the image).
