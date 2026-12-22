# WP-0014: Grist as an app of the Suite

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-14 · Updated: 2026-12-14
- Target: `v0.11`, the whole WP (user decision of 2026-12-14, confirmed to lsn-main the same day, who warned of the
  delay). The release carries the access model too ([WP-0013](WP-0013-security-audit-hardening-plan.md)); see the notes.
- Order inside `v0.11` (lsn-main): D5, then D1, then this WP from T3. T1 and T2 come first and do not wait.
- Implementation: lsn-assist, on a branch of its own, reviewed as every operator branch (lsn-security, then the independent review).
- Related: [ADR-0031](../adr/ADR-0031-grist-as-an-app-of-the-suite.md), lsn-startx-context
  [ADR-0028 (lsn-startx-context)](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0028-grist-third-party-upstream-and-the-lsn-grist-fork.md)
  and [WP-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0014-lsn-grist-fork-chart-and-image.md)
  (the fork, the chart and the image), [ADR-0017](../adr/ADR-0017-suite-composition.md),
  [ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md), [ADR-0029](../adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)

## Objective

A `Suite` can enable Grist: the operator creates the `Grist` resource, renders the chart of the suite release, wires
PostgreSQL, S3, Valkey and Keycloak, applies the NetworkPolicies and the workload policy,
and the app runs on kind and on the OpenShift lab with the edition and the login mode that the user chose.

## Scope

- In: the kind `Grist` and `Suite.spec.apps.grist`; the controller and the mapping of values; the infrastructure
  of the app; the two editions and the two login modes; the separate topology (home servers, doc workers, Valkey, S3);
  the `pyodide` sandbox; NetworkPolicies and the egress policy; the backup before an upgrade; tests, samples, user guide.
- Out: the antivirus on attachments; the one-process mode; the `gvisor` sandbox; a back-channel logout (the user guide
  says so); mirroring the image of the full edition; contributions to the code of Grist.

## Tasks

- [ ] T1 (partly done on 2026-12-14, rootless podman instead of kind, results in ADR-0031: OIDC works in the community image, logout is
  RP-initiated, `GRIST_IN_SERVICE=true`, the boot key is in the logs, random UID and `pyodide` work). Left for the cluster: the separate
  topology and the route to a doc worker, the untrusted origin and the cookies over https, the signature of the images, an idle pod's
  traffic, OpenShift. The original text of the task follows. Spike on the upstream community image: does `gristlabs/grist-oss` accept `GRIST_OIDC_IDP_*`
  against Keycloak without an activation key (the support site says no, the source says yes)? Which user ID and
  group does the image run as, and does it start under `restricted-v2`? Does `pyodide` work without privilege and
  how slow is it? The exact variables of the S3 storage and of the doc worker identity; the health endpoint; the ports.
  How a browser reaches one doc worker (path or host), and the host of the untrusted content. Also the nine security
  requirements of ADR-0031: the cookie domain and `SameSite` of the two origins, the default widget list URL, what
  `ALLOWED_WEBHOOK_DOMAINS` accepts, every outbound call of an idle pod (telemetry, updates), where the boot key and
  the default e-mail are read, whether the images are signed. **Write the findings in the ADR (amend it) before T3.**
  Added by the review of 2026-12-19: which issuer URL the pods use with D1 (public through the router, or a second URL in the fork), and which CA
  semantics Grist gets (`NODE_EXTRA_CA_CERTS` adds to the roots); `GRIST_ANON_PLAYGROUND` is off and no anonymous document can be created; the session
  lifetime and the switch of the API keys of a disabled user; whether the login can stay on the home servers so that the workers hold no client secret.
- [ ] T2 The chart in the fork `lsn-grist-core` (lsn-startx-context WP-0014): home servers, doc workers (StatefulSet), the
  untrusted-content origin, values that the allowlist can name. No forward-auth proxy in the first version (OIDC works in the
  community image).
- [ ] T3 API: the kind `Grist`, `Suite.spec.apps.grist` (`enabled`, `edition`, `auth.mode`,
  `auth.activationKeySecretRef`, `fullEditionImage` by digest, `docWorkers.replicas`, `values`; then, on 2026-12-19, `untrustedHostname`, `workersDomain` and `adminEmail`), CRD and RBAC rules, samples, a conversion test.
  `forwardAuth` is not in the enum (the CRD refuses it). `SuitePlatform.spec.allowedGristFullEditionImages` is added in the same commit (decision of lsn-security,
  2026-12-19: only an image of this list, empty means the full edition is refused). Active tests from the first commit: `TestGristCRDCannotCarryABootKey` and
  `TestGristActivationKeyIsNeverAValue` (the schema walk of the boot key requirement); named tests skipped until their task, each with the task in the
  skip message: see "Named tests" below.
- [ ] T4 Controller and `internal/apps/grist`: creation by the `Suite` ([ADR-0017](../adr/ADR-0017-suite-composition.md)),
  mapping to chart values, the allowlist of user values ([ADR-0029](../adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)),
  conditions (`Available`, `AppsReady`, `GristAdmin` with the reason `Configured` or `NoAdmin`), the suite release entry (chart by digest). The operator pins the 18 variables of the pin table
  of ADR-0031 in the env of every container (requirement 16), with the sentinels for the admin, support and default e-mails when `adminEmail` is unset; the effect assertion refuses a missing or a
  different value, and treats an empty `value` as present. The untrusted host must be on another site than the host of the app, or Grist is refused with a condition.
- [ ] T5 Infrastructure: database and role in PostgreSQL, the documents bucket (one bucket, one set of credentials, the checks of D5; the operator CHECKS the versioning and sets `BucketNotVersioned`, it never enables it; see the findings of T1, second part),
  Valkey of its own per `Suite` for Grist (ruling of lsn-security, 2026-12-19: an instance in the namespace of the `Suite`, no ACL user, no database index on the cache or durable instance, the password in a Secret mounted by the Grist pods and that Valkey only, `--requirepass`, a NetworkPolicy for the Grist pods only on 6379; the same question stays open for the scanner queue). The external Valkey of a platform is never used for Grist, which always gets its own
  instance per `Suite` (ruling confirmed by lsn-security on 2026-12-20). T5 also covers the
  generated Secrets (session secret, boot key: random per `Suite`, rotatable), per-`Suite` isolation ([ADR-0024](../adr/ADR-0024-per-suite-isolation-of-external-data.md)).
- [ ] T6 Login: the Keycloak client of the app (OIDC mode, `GRIST_IN_SERVICE=true`, `GRIST_FORCE_LOGIN=true`, a verified e-mail required, the public routes refuse
  `/boot` on every host (the user, 2026-12-19: `/admin` stays reachable for the administrator of `adminEmail`); a Grist with no Suite has no platform and so no list of images:
  the full edition is refused for that reason); `forwardAuth` is refused by the CRD; the activation key
  from a Secret in the namespace of the `Suite`, refused when it is missing with `edition: full` or when something else uses it; the images by digest in both editions;
  the full edition is REFUSED by the controller with a condition that names the reason only, until the user tells lsn-main that the licence is confirmed with Grist Labs (decision of
  2026-12-19): a refusal with a test, not a workload, and it holds even when the image is on `allowedGristFullEditionImages`; before that gate, the list is empty or lacks the image, with no workload and no fallback; the match is by whole path
  segments, and the condition names the reason only (no image, no registry: other tenants read it); the gate applies to a standalone `Grist` too (the
  `suite-admin` role creates one without a Suite), and the effect assertion of T4 checks the image of EVERY container, init container and sidecar (a free-form value can
  reach the image of the chart, lsn-main's review of T3); Grist is in the effect gate of D1 (`appsHoldHTTPS`) and
  follows the rule of `oidcCATrusted` (the Secret that the Suite controls, with the bundle and the issuers of the platform; v0.11.1).
- [ ] T7 Exposure and policies: the hosts and routes ([ADR-0008](../adr/ADR-0008-platforms-and-exposure.md)); NetworkPolicies
  and the egress policy ([ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md)); webhooks and `REQUEST` off by default; the doc workers hold no client secret,
  `automountServiceAccountToken: false` everywhere, workers' egress to S3, Valkey and PostgreSQL only; the untrusted origin on a second site, and a condition
  (no fallback to a subdomain) when the platform has one domain only;
  the workload policy on OpenShift ([ADR-0023](../adr/ADR-0023-policy-for-rendered-workloads.md)).
  The user guide page for Grist is part of T7, with the residual of the settings written there (what is left, after the correction of 2026-12-21: the API of Grist stores only the 12 pinned
  names, so what stays is a write straight into the database row and a later fork commit that widens the list; the residual stays in ADR-0031 and in the notes below until the page exists).
- [ ] T8 Access model: the delegation role for Grist next to the others ([ADR-0028, the access model](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md)),
  and the namespace enrolment path unchanged.
- [ ] T9 Upgrade gate: the backup of the home database, the versioning of the document bucket as a prerequisite, the
  orderly stop of the doc workers before a new version ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)).
- [ ] T10 Tests: unit and envtest for the controller, a render test of the chart, an e2e on kind (create a `Suite`
  with Grist, open a document, edit it through two workers), and a negative test per login mode. Two tests for `/admin` (requirement 9 of ADR-0031): the admin API refuses (`403`) a signed-in user
  who is not the administrator of `adminEmail`, and `/admin` gives an anonymous caller nothing useful; the route test of `/boot` tries `/boot`, `/BOOT` and `/Boot`.
  Open question to answer there first (lsn-main, 2026-12-14): **does the boot key still work when the instance is in service with OIDC
  active?** (a `POST` to `/boot/verify-boot-key` with the key printed in the pod log, from inside the cluster, then from the route.)
  The answer decides how strict the `/boot` rule must be and whether the key has to be made unusable; it is recorded in ADR-0031.
- [ ] T11 Documentation: a section in the user guide (`deploying-apps`, `identity`, `network-policies`, `upgrading`),
  the known limits (no back-channel logout, no antivirus), the troubleshooting entries.
- [ ] T12 Lab gate on the SNO (it repeats the boot key question above on the real route): a `Suite` with Grist in a test namespace, the two modes if the licence allows the second,
  with the patched image: the boot key printed or set in the pod refuses, from outside and from inside the cluster, the header `x-boot-key` on an API route (`/api/orgs`, say), `GET /BOOT`, `GET /Boot`,
  `POST /boot/Verify-Boot-Key` and `POST /boot/login`, and the paths that Grist rewrites to `/boot` before it matches its routes, which no route can refuse: `POST /o/x/boot/login`,
  `POST /dw/x/boot/verify-boot-key` and `POST /dw/x/o/y/boot/login` (all 401); and the log of a fresh pod holds no `BOOT KEY` line. Read-only on the lab first: which annotations OpenShift sets on an
  admitted Pod (`security.openshift.io/validated-scc-subject-type` is accepted from the documentation), whether the API server gives a container `procMount: Default`, and what a Route reads back with
  (weight, wildcard policy, `openshift.io/host.generated`); any of them missing shows as a refusal of the live check. Also read-only: whether OVN-Kubernetes takes a
  `k8s.ovn.org/pod-networks` value written at the creation of a Pod (ADR-0031 residual 8). And the image that ships carries the patch of the fork for the boot key
  (46c11b721, with 95214c9aa, on fix/boot-key-in-service): an HTTP request with the header `x-boot-key` and the boot key of the pod, on an
  API route, is refused (ADR-0031 residual 20). Recorded in the gate page of lsn-startx-context; then the release notes.

- [ ] T13 Database TLS (found by lsn-main on 2026-12-21; source read, not run: the fork, `pg` 8.6.0 and TypeORM 0.3.31). A precondition of `--enable-grist` (lsn-security, 2026-12-21: no switch-on before it and its connection test).
  Facts. TypeORM passes `ssl: undefined` (`dbUtils.ts` sets no ssl option), so `pg` reads only `PGSSLMODE`; the pods set none, so the connection is in cleartext whatever the database Secret says. The Suite's managed
  PostgreSQL writes `sslmode: verify-full` and the cluster CA into every database Secret it makes (`internal/controller/suite_infra.go`, `internal/infra/postgresql.go`), and Grist drops both: today the traffic from Grist to PostgreSQL is
  in cleartext, limited by the NetworkPolicy. With `PGSSLMODE` set: `require`, `verify-ca`, `verify-full` and `prefer` all give `ssl: true` (the certificate and the host name are checked against the trust store of Node: `pg` sets
  `servername` to the host when it is not an IP); `no-verify` skips the check; `disable` turns TLS off; any other value (`allow`, a typo) gives cleartext, silently. `PGSSLROOTCERT` is not read by `pg` (only the native binding), so a CA reaches
  `pg` through `NODE_EXTRA_CA_CERTS` (process-wide, adds to the public roots) or an `ssl: { ca }` option, which the fork does not set. The managed host is `<cluster>-rw.<namespace>.svc`; that the server certificate covers it is
  not verified here (Docs checks it with `verify-full`).
  Done in two steps, local branches, not reviewed together yet. (1) The guard, operator branch `grist-tls-r2`: `grist.CheckDatabaseTLS` refuses, with `Degraded` `InvalidSpec` and no workload, every database Secret except one with an explicit
  `sslmode: disable` and no `ca.crt`; a missing `sslmode` is not `disable`; the message holds no value of the Secret. (2) (a), operator branch `grist-t13a` and fork branch `t13a-db-tls`, which replace the guard: `grist.DatabaseTLS` decides
  (rules 1 to 3 below), the pods get `PGSSLMODE` and `PGSSLROOTCERT` pinned and the CA volume, the fork gives that CA to the connection to PostgreSQL only, and the status has the condition `DatabaseTLS` (`Verified`, or `Cleartext` for an explicit disable).
  What is not done: rule 4 (the RBAC study), rule 5 (the connection test, on kind or the SNO), and the review.
  1. `PGSSLMODE` is a pin (in `pinTable` and in the chart), with a value that the operator derives and never reads freely from the Secret: for the Suite's managed PostgreSQL always `verify-full` (an edit of that Secret to `disable`
     must not downgrade the connection); for an external database the `sslmode` of the Suite spec, accepted only as `verify-full` with a `ca.crt` (else refused) or `disable` (explicit, with a visible condition that says that the
     connection to PostgreSQL is in cleartext). `prefer`, `require`, `verify-ca`, `allow` and `no-verify` are refused for Grist: `pg` maps them differently from libpq. `no-verify` is never a fix.
  2. The CA is scoped to the database connection. Do not merge the database CA and the OIDC CA into one `NODE_EXTRA_CA_CERTS` bundle: it is process-wide, the database CA (whose key sits in the Suite namespace) would be
     trusted for OIDC, S3, Redis, webhooks and import-from-URL, and the OIDC CA for the database; the trust of the OIDC `ca.crt` is still label-gated (`app_reconciler.go`, a 0.11.1 item). Preferred: a small patch of the fork in
     `dbUtils.ts` that, when `PGSSLROOTCERT` is set, passes `ssl: { ca: <that file>, rejectUnauthorized: true }` to `pg` (it already sets `servername`); `PGSSLMODE` and `PGSSLROOTCERT` are pinned and join the settings table as
     rendered or pinned, outside the fork's own reads. It joins the fork consolidation and its review. If the bundle is chosen instead, it is a residual for the user: every CA in it is trusted for every outgoing TLS connection of Grist.
  3. The CA comes from the `ca.crt` of the database connection Secret that the Suite writes for the app (`postgresql.go`), read by the name that the operator recorded, after a check that the Suite owns it (owner reference and recorded
     name, not a label); not from the CNPG CA Secret `<cluster>-ca`, which holds `ca.key`. It is mounted read-only from that Secret. A change of the Secret restarts the pods (the connections hash that the pods already carry);
     a rotated CA must reach them.
  4. Answers of the study (read of the manifests and of the code on 2026-12-21; the lab was NOT read, so the bindings that a cluster admin made by hand are not known):
     (a) Who can write the database Secret of an app, in the app namespace and in the Suite namespace. The ClusterRole `tenant` (`config/rbac/tenant_role.yaml`) holds `create`, `delete`, `patch` and `update` on Secrets, but it is the
     role of the operator's own ServiceAccount, bound by the cluster admin in each enrolled namespace, not a role of a team. The delegation roles of ADR-0028 (`suite-admin`, `docs-admin`, `drive-admin`, `messages-admin`,
     `filescanner-admin`, `grist-admin`, `viewer`) have no verb on Secrets, pods or logs (their rules name the `lasuite.startx.fr` kinds only). So the writers are the operator, CloudNativePG for its own Secrets, and whoever the
     cluster admin binds to the built-in `edit` or `admin` role, or to a role of their own: the same people who can already replace the host and the password of the database in that Secret, so the `ca.crt` of the same Secret adds no
     trust. (b) Who can read `<cluster>-ca`, which holds `ca.key`. Anyone with `get`, `list` or a `patch` or `update` on that Secret in the Suite namespace (a `patch` returns the whole object): the built-in `edit` and `admin` roles,
     not the delegation roles, not `view`. Grist does not read it: the CA comes from the connection Secret, which holds `ca.crt` only (`internal/infra/postgresql.go`, "Only its ca.crt is copied"). (c) The Suite reconciler applies the
     database Secrets of the apps on every pass (`applyOwned` in `suite_infra.go`) and the Suite controller `Owns` Secrets, so a change of an owned Secret enqueues a pass and the keys that the operator writes (`host`, `port`,
     `dbname`, `username`, `password`, `sslmode`, `ca.crt`) are written back; a Secret of that name that the Suite does not control is refused (`secretNotControlledError`), and one that carries its labels with no controller is taken back.
     Extra keys are left alone. For Grist, `databaseOfTheSuite` needs the controller reference by UID and the recorded name, never a label. (d) There is no CA object to compare: the CA is mounted from the connection Secret by name,
     and the connections hash of the pods (`connectionsHash`) covers every key and value of every connection Secret, `ca.crt` and `sslmode` included, so a change of either changes the pod annotation and rolls the pods. The fork reads
     the file in `getDatabaseSslSettings`, which `getTypeORMSettings` calls whenever a DataSource is built (at start, and for the scripts that build another one); a connection pool keeps the CA that it was built with. The kubelet updates
     a mounted Secret file within about a minute, but the process does not re-read it. (e) Rotation: a rotated CA changes `ca.crt`, so the hash changes and the pods are replaced; the new pods read the new file at start. Between the
     Secret change and the rollout the old pods keep the old CA, and a server certificate signed by the new CA only is refused by them until they are replaced (fail closed). Not verified on a cluster.
  5. A connection test on kind, or on the SNO after an announcement, with verification on (a wrong CA must fail), before anyone writes that it works. Done at the level of the driver only (2026-12-21, two podman containers on a
     private network, a PostgreSQL 16 with a test CA, `pg` 8.6.0 and the helper `dbSsl.ts` of the fork head `fbb7467`; no TypeORM, no Grist, no chart, no cluster): the good CA connects, and `pg_stat_ssl` says TLS; a wrong CA is refused
     ("unable to verify the first certificate"); no CA with `PGSSLMODE=verify-full` is refused the same way; a good CA with a host name that the certificate does not cover is refused; `PGSSLROOTCERT` with `require`, `disable`, `prefer`,
     `verify-ca`, `no-verify`, `allow` or an empty `PGSSLMODE` stops the helper; a file with no certificate stops it; and with nothing set, as the pods are today, the connection works in cleartext (`ssl` false). The same test on kind
     was done on 2026-12-21 with the chart and a LOCAL build of the Grist image of fork commit `d8c02d7` (not the published image; the chart applied by hand with `helm template`, not by the operator; kind v0.29 rootless,
     a PostgreSQL 16.16 with `ssl=on` and a test CA made at run time, a static OIDC discovery document). Lab deviations, none of them in the fork, the operator or the chart: (1) the optional glob of Dockerfile line 122
     (`COPY --from=builder /grist/ext/asset[s]`) was commented in the local build context, because podman and buildah refuse a glob that matches nothing (T16); (2) one layer `chmod -R go+rX /grist`, because the
     extraction of the build context ran with umask 077 and the file modes were 700; (3) the OIDC discovery document needed `end_session_endpoint`, which Grist asks for unless
     `GRIST_OIDC_IDP_SKIP_END_SESSION_ENDPOINT=true`; (4) the database was seeded ONCE under `GRIST_PERSONAL_ORGS=true` (a patch of the live Deployment only), then the Deployment was deleted and applied again from the
     rendered chart, and every case below ran with the chart's pins (T15 says why the seeding was needed). Results: with the good CA, Grist's own connections were sampled 26 times during requests, all `ssl` true, TLSv1.3
     (`pg_stat_ssl`); a wrong CA in the Secret stops the server at "Setting up database" with "unable to verify the first certificate"; `verify-full` with `PGSSLROOTCERT` removed stops it the same way;
     `PGSSLMODE=require` with the CA file stops it ("PGSSLROOTCERT is set and PGSSLMODE is not verify-full: the CA would not be used"); with no `PGSSLMODE` and no `PGSSLROOTCERT` it starts and the connections are in
     cleartext (`ssl` false, 18 samples), so the guard of the operator (`DatabaseTLS`) was the barrier, as designed. The fork head after round 3 (B6, `3d5a62c1`) closes it in the driver too: with PostgreSQL the server stops unless `PGSSLMODE=verify-full` comes with `PGSSLROOTCERT`, or `PGSSLMODE=disable` comes with none; run again in kind on 2026-12-21, no `PGSSL*`, verify-full without a CA, `require` with the CA file and `disable` with the CA file each stop at "Setting up database" with the one message, and the good CA gives 11 of 11 samples in TLSv1.3. Not run: the operator path (`DatabaseTLS`, the pins and the mounts in both roles), the doc workers
     (T12 lab gate), a login through a real identity provider, an object storage bucket. Record: `~/.local/state/lsn-assist/grist-kind-results-2026-12-21.md` of lsn-assist.
  The manual driver test `hack/grist-db-tls-test.sh` (`make grist-db-tls-test`) has no default image since WP-0012 forbids a `docker.io` reference in `hack/`: set `POSTGRES_IMAGE` and `NODE_IMAGE` to references by digest. The images of the evidence above were `docker.io/library/postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a` (PostgreSQL 16) and `docker.io/library/node@sha256:2eff7bfe375e165896a9398f15ec98647a1882909c9fb31fca16dd3e1dfe3624`. Mirroring them on `quay.io/startx_lsn/e2e` (`hack/e2e-fixtures.tsv`, `hack/mirror-e2e-fixtures.sh`) is an action of the Quay owner and would restore a default.
- [ ] T14 The site name (a note of lsn-security, 2026-12-21, read of the fork at `fbb7467`, not run). The operator sets `GRIST_SINGLE_ORG` to the namespace of the app, and Grist treats some names in its own way:
  (1) `docs` is the pseudo-organisation that merges the personal sites (`HomeDBManager.mergedOrgDomain`); `setUpSingleOrg` (`stubs/app/server/server.ts`) creates no site for it, `extractOrgParts` gives every request that org, and
  the instance is meant to be a personal-site instance (each user has their own site, no team site). The Suite pins `GRIST_PERSONAL_ORGS=false`, and then `getOrg` on the merged org answers 404 "Personal orgs are disabled"
  (`HomeDBManager.ts:737-741`) and no personal org is created: a broken instance, not a working personal-site one (read, not run: in kind the server started with `docs`, requests were not tried). (2) Every other name goes through `checkSubdomainValidity`
  (`app/common/orgNameUtils.ts`) when `setUpSingleOrg` creates the site: the 54 names of `BLACKLISTED_SUBDOMAINS` (`api`, `www`, `static`, `admin`, `test`, `dev`, `mail`, `login`, ...), the prefixes `docs-`, `o-`, `doc-worker-`, `_`
  and `v1-`, fewer than 3 or more than 63 characters, or characters other than lower-case letters, digits and dashes, stop the server at start (a crash loop), after its database was set up: with "Domain is not permitted" for the reserved names and the characters, and with "Domain must contain more than 2 characters" for a name of 2 characters or fewer. The prefixes `docs-` and `o-` are different:
  `HomeDBManager._wherePlainOrg` (`HomeDBManager.ts:4785-4791`) reads `docs-<n>` as the personal org of user n and `o-<n>` as the org with id n, so a namespace such as `o-1`, or `docs-` followed by the id of the support user, may tie the
  instance to an existing org (with the option of T15 the support user owns a personal org, which on an empty database may be org 1); an existing org answers "access denied" or nothing, and a non-numeric rest gives a database error (seen in kind with
  `docs-x`). `CheckSiteName` refusing the prefixes `docs-` and `o-` is therefore a must-keep.
  Decision, fail closed, at the source: (a), not (b). The operator refuses such a namespace in `grist.Values`, before any workload exists, with a message that says why (`Degraded`, `InvalidSpec`): operator branch
  `grist-t13a`, `grist.CheckSiteName`. (b), not deriving the site name from the namespace, would change the model of one site per `Suite` that ADR-0031 and the user guide state, and the namespace stays the one name that the team
  already controls; it stays possible later. The copy of the list is checked: the reviewed file holds the names and the prefixes, `hack/grist-settings.py` fails when the file of the fork differs, and a Go test fails when the operator list
  differs from the reviewed one. Run in kind on 2026-12-21 (local build of `d8c02d7`, see T13, same database, one start per name): `grist-lab`, `abc` (3 characters), 63 times `a` and `docs` start (`docs` with no error in the log; what it serves was not looked at, see (1)); `www` stops with "ApiError: Domain is not permitted: Invalid domain value." and `ab` with "Domain must contain more than 2 characters.", both in a crash loop, after "Setting up database" was logged; `docs-x`
  crash-loops with a database error (`invalid input syntax for type integer: "x"`, `HomeDBManager._verifyAclPermissions`), which `CheckSiteName` also refuses (the prefix `docs-`). A name that `CheckSiteName` accepts and Grist still
  refuses: none found among the names tried (`grist-lab`, `abc`, 63 characters); unverified for any other name, the list was read, not run. Not done: the user guide sentence (T7, T11).
- [ ] T15 MUST-FIX before `--enable-grist` can be switched on: the chart as pinned (`GRIST_PERSONAL_ORGS=false`, `GRIST_ORG_CREATION_ANYONE=false`, `src/helm/grist/templates/_helpers.tpl` lines 134-136 of fork commit `d8c02d7`)
  cannot start on an EMPTY database: the home server stops with "Error: No example workspace available" at `app/gen-server/lib/homedb/HomeDBManager.ts:414`, called from `FlexServer.initHomeDBManager` (`FlexServer.ts:1010`); `stubs/app/server/server.ts:228`
  skips the workspaces, `FlexServer` does not. Found in kind on 2026-12-21 (the migrations ran, "Setting up database" completed, then the stop, at every start). Cause, by reading the source: the example workspace is the first one of the support
  user, and the support user only gets a personal org and default workspace in `UsersManager.getUserByLogin` when personal orgs are enabled; upstream main has the same code and gets them from its default (on) at the first start,
  the admin turning the settings off afterwards in the admin panel (grist-help `install/first-run-setup.md`, grist-core README). No upstream issue mentions it; no supported setting avoids it (read, not run). Not run: a start of the operator on a
  database that was seeded some other way. Constraints (lsn-security, 2026-12-21): no shipped manifest may leave `GRIST_PERSONAL_ORGS` or `GRIST_ORG_CREATION_ANYONE` true after the start and the effect assertion still refuses them; the seeding creates no org
  or workspace that a later user inherits; it is idempotent and runs under the control of the operator, not as a manual step. Decision (2026-12-21): option A, which lsn-main set as the default when upstream has no supported setting and which lsn-security agreed to and found OK as a design on `d09b0f9d`, with the final R11 waiting for the final fork head and the kind dumps: a one-condition change of the fork in
  `UsersManager.getUserByLogin` so that the support user (`GRIST_SUPPORT_EMAIL`, compared after normalisation) gets its personal org even with personal orgs off: fork commit `d09b0f9d74caaf69b577c669e9a471fce2fab0ac`
  (`personalOrgPolicy.ts`, a standalone test, 7 passing). The first seven cases let two mutants of lsn-security's replay survive, the support e-mail matched as a prefix and as a suffix; fork commit
  `180532a69eab006a4535c93307713a8a557fef2b` adds three cases (`xno-support@grist.invalid`, `no-support@grist.inv`, `no-support@grist.invalid.x`), and the replay of 11 mutants now catches 10; the 11th (normalising `login.email` a second time) is equivalent. Refused: B (tolerate the missing workspace: the id is used by the "new document" path, `HomeDBManager.ts:1152`, and the alias check of team sites, `:4202`), C (the operator starts
  Grist once with the setting true: a shipped manifest with true) and D (the operator writes rows in the Grist database). Done in kind on 2026-12-21 (a local build of fork `089940c8`, which holds `d09b0f9d`, `180532a6`, `b2278325` and `3d5a62c1`; the chart applied by hand; one local layer `chmod -R go+rX /grist`; no other deviation, the pins `GRIST_PERSONAL_ORGS=false` and `GRIST_ORG_CREATION_ANYONE=false` untouched): the server starts on an EMPTY database, answers HTTP 200 on `/api/orgs`, and after the first start the database holds 2 orgs (id 1 "Personal" owned by the support user, id 2 the site `grist-lab`) and 2 workspaces (a "Home" in each). `group_users` has two rows: the support user in the owners group of org 1 and the admin sentinel in the owners group of org 2; no row for the anonymous, previewer or everyone users in any group, and the editors, viewers, guests and members groups of org 1 and of its workspace have no member (the workspace groups inherit from the org groups, `group_groups` 6-1, 7-2, 8-3). A second start changes none of the 8 tables read (`users`, `logins`, `orgs`, `workspaces`, `groups`, `group_groups`, `group_users`, `acl_rules`; the diff is empty). Not run: the operator path, the A3 filter (`d90631db`) in an image, a login. `GRIST_TEMPLATE_ORG` stays unset: it is not in the chart nor in a render of it (grep, 2026-12-21), but it is a `free` row of the table, not pinned, so the administrator of a `Suite` could set it. Decision of lsn-security (2026-12-21): accept it as free, no pin. `/api/templates` reads the template org under the caller's scope (`ApiServer.ts:319-340`), so naming an org grants no access; the support org only has its owner; the name is not one of the 12 `SettingEnvVar` names, so the database row cannot set it; `getTemplateOrg` is memoised until restart (`gristSettings.ts:234`). Pinning it to the empty string (the template endpoints then answer 501) stays possible for symmetry;
  the table of T12 and the test chart are regenerated on the final fork head. Residual to add to ADR-0031 (lsn-security, not new): an identity provider account whose verified e-mail equals the support sentinel would act as the support user; the sentinel is
  `.invalid`, `GRIST_OIDC_SP_IGNORE_EMAIL_VERIFIED` is pinned false, so it takes a realm administrator; the change only adds an empty personal org to that user.
- [ ] T16 The Dockerfile of the fork builds with docker and fails with podman and buildah (found 2026-12-21): line 122 `COPY --from=builder /grist/ext/asset[s] /grist/ext/assets` is an optional glob (the fork has no `ext/` directory), which buildkit accepts
  and buildah refuses ("copier: stat: /grist/ext/asset[s]: no such file or directory"). If the official image is built with podman or buildah it breaks the same way. A fork commit that works with both engines, for example an empty
  `ext/assets` created in the builder stage; it joins the fork consolidation and goes to lsn-security (lsn-main, 2026-12-21). Done in the fork as `b2278325` (the builder stage creates `/grist/ext/assets`, the final stage copies it by its plain path; lsn-security found the design OK); in kind with podman the image builds and `/grist/ext` holds one empty `assets` directory, and the server log has no download line. Not run: a build with docker or BuildKit, and a build with extension assets.
- [ ] T17 What stands between the work done and `--enable-grist` (state of 2026-12-22; the flag stays off and every item below has its own review by lsn-security, R11 on the exact hash). **Done:**
  the TLS of the connection to PostgreSQL follows the effective PostgreSQL component (the Suite's own, else the platform's), never the Secret's sslmode (T5 and T13); the host (and, for an external server,
  the port) of the connection Secret must be the server of that component, or Grist waits (M1 of lsn-security, 2026-12-22: the Suite keeps the old Secret when its pass fails, so a mode decided for one server
  could meet the host of another); a SuitePlatform that cannot be read decides nothing (own message, retried after a minute); the host and the port are literals of the pods (S2, fork chart `89cf4a63`), so a pod
  that restarts never pairs an old mode with a new host; the backup before an upgrade ignores Grist while the kind is off (S1); the Grist controller trusts the CA of its oidc Secret through `oidcCATrusted`, as the other
  apps do since v0.11.1 (the controller half of L6); the envtest rows through the real API server for the eleven outcomes of the mapping (five refused at admission by the CRD, six that reach the controller), each with a mutant.
  **Done after the merge head, each with its own R11 (2026-12-22):**
  - D2: Grist REFUSES a platform-default external PostgreSQL or object storage (the Suite lists no component of that kind and the platform's is external), until D5 slice 2: the Suite makes nothing for Grist and says
    `PlatformDefaultServiceRefused` in `GristInfrastructureReady`; the Grist reconciler refuses a Suite-owned Grist with the same reason; a platform that cannot be read, or is not known, refuses too (fail closed). Grist alone refuses it:
    Docs, Drive and Messages keep the sharing between Suites on a platform-default external service until D5 slice 2 (a known open residual, WP-0013, D5). It stops the default, not a deliberate copy of credentials that a team already
    holds (a Suite-level component or a standalone Grist): the existing D5 residual.
  - D3: the memory limit (256Mi), the request (128Mi) and `maxmemory` (80% of the limit) of the Valkey of Grist are the operator's, whatever the Valkey component says, shared or external; the volume stays at 1Gi.
  - D4: with `--enable-grist` off, the Suite deletes the Grist resource that it controls, whatever the state of the rest of its pass (the kill switch runs before the checks that can stop it), in the foreground (the workloads go first, even
    with a finalizer of someone else on the Grist), and says it (`GristDeleted`, `GristDeleteHeld`, and `GristKillSwitchForbidden` when the namespace is no longer enrolled and the delete is refused). The database, the bucket, the Valkey, the claims and
    the Secrets stay. A test lists the objects of eight kinds before and after and names the deleted set. It replaces the note "the flag is not a kill switch" (Notes).
  - L6, the Suite half: Grist in `identity.SignsIn` (so in `UsesManagedIdentity`, the realm, `IdentityReady` and the effect gate), a client of its own (`/oauth2/callback`, no back-channel logout, no mapper) in `desiredClients` while the flag
    is on, its oidc Secret `<suite>-grist-oidc`, and Grist in the wiring test of the apps that trust the `ca.crt`.
  **Open, in this order of need:**
  - D1 (the user, 2026-12-22): credentials of the S3 service per app (an API addition) in v0.12, BEFORE Grist is turned on for real tenants. Until then the shared key is a residual (ADR-0031, ADR-0024), accepted for the lab only,
    with the flag on: one `credentialsSecretRef` for every app of the Suite, and the pyodide sandbox of Grist makes a leak of that key worse.
  - L2 and Grist: done after the rebase onto v0.11.3. lsn-operator's L2 (`ClientsRefused`: a Suite that gives clients on a platform that manages the realms is refused with `ClientsNotAllowed` when it signs in) is in the chain, and an envtest
    covers the pairing (`externalkc_test.go`): Grist alone, clients, realms managed: the `Suite` says `ClientsNotAllowed` and Grist waits, through `appReconciler.values`, before any connection Secret is read. Two more v0.11.3 rules meet Grist: the prune of
    the oidc Secrets (`pruneClientSecrets`) takes `<suite>-grist-oidc` only while the operator manages the clients and Grist is no longer wanted, and never a Secret that the Suite does not control (the Secret that a team writes in connection-only mode stays,
    flag on or off); and the hostname guard, which checks the hostname, the untrusted hostname and the workers domain of Grist (`suiteHostnames`, `gristHostsRefusal`). Specs: `suite_identity_test.go`, `externalkc_test.go`, `suite_hosts_test.go`, `grist_hosts_test.go`.
  - Before `--enable-grist` is on for tenants (the lab may run it once T12 and D1 allow it; lsn-security's R11 on fb02f7b and on ebd49f24, 2026-12-22; not blockers of the merge, lsn-main 2026-12-22):
    - F20/F24 (`v0.12`, WP-0013) revokes the client `grist` and deletes the leftover Secret `<suite>-grist-oidc`, or the user accepts the manual steps of [identity](../user-guide/identity.md#grist) for the lab. Tenants wait for `v0.12`.
    - One helper for the names and hosts of a Grist that copies the chart (fullname = the name cut at 40 characters, then a trailing `-` removed), used by `suiteHostnames`, by `guardApp` (`PublicHosts`) and by
      `gristHostsRefusal`, and a limit on the name of a Grist. Today, for a Grist that no Suite owns and whose name is longer than 40 characters: the worker host that is checked is not the one that is rendered; `staleGristClaims`
      looks for `persist-<name>-doc-<i>` while the chart makes `persist-<name cut at 40>-doc-<i>`; two Grists that share their first 40 characters render the same object names. The derived worker hosts are not checked either:
      a workers domain of 247 characters passes and gives a Route host of 259.
    - A Suite that has only Grist, with the flag off, still gets a realm (`SignsIn` ignores the flag, on purpose, so that its client can be revoked), against the help text of `--enable-grist` ("creates nothing"). Fix the wording, or
      skip `CreateRealm` when no client is wanted and no realm exists.
  - F23, v0.12 (lsn-security): a Secret with the label of the Suite and no controller is taken back by the Suite, with its content replaced, because it looks like one released with `Retain`. `releaseInfra` should write a release
    marker (an annotation with the UID of the old Suite) and the take-back should require it, so that a Secret labelled by hand gets `SecretNotControlled`. Severity LOW: whoever can create a Secret in the namespace can already edit its Secrets.
  - Done on the way (R11 on fb02f7b and on 8d9967c): when a Suite stops managing the realm of Grist (its own clients, its own provider, a platform that stops managing the realms, a Suite made again after Retain), the oidc Secret that the operator made
    is a leftover, and it is no longer taken for the team's own. Two parts, one predicate (`leftoverOIDC`: the labels of the operator or of any Suite, an owner reference to a Suite of any name or UID, a deletion timestamp; a foreign controller is the team's):
    connection-only mode refuses it (`IdentityReady` False, `ClientsRequired`, the team writes its own Secret with the issuer), and the Grist that the Suite owns waits (`gristApp.noLeftoverOIDC` in the gate, nothing applied). It is a status and a wait, not a stop:
    the running pods keep their values until the Secret is replaced and they roll, and the client `grist` of the old realm stays live (F20) until it is deleted by hand. The call of `gristHostsRefusal`, the take-back, the foreign controller and every
    shape of the leftover are tested, with mutants (`externalkc_test.go`, `suite_identity_test.go`, `grist_hosts_test.go`).
  - T12, the lab gate, with the image that carries the patches of the fork, and with a check that after the flag off the pods are gone, even with a foreign finalizer on the Grist (the real cascade is not verified: envtest has no garbage collector).
    T12 also shows one real login through the client of Grist: the client requires PKCE with S256 (`pkce.code.challenge.method`), and Keycloak refuses a login that sends none; ADR-0031 and `grist-settings.tsv` say that Grist sends it by default, which
    is read, not run. If the login fails with a PKCE error, `GRIST_OIDC_IDP_ENABLED_PROTECTIONS` of the fork is the place to look (lsn-security, 2026-12-22).
  - T10, T12: the Valkey of Grist is bounded and keeps `noeviction`, so a flood turns into a refusal of writes for everyone. Check whether anonymous requests write a session, and which keys of Grist carry a TTL: if the sessions have a
    TTL and the routing keys do not, `maxmemory-policy volatile-lru` for this instance would evict sessions under pressure and keep the routing keys (lsn-security, 2026-12-22). Not verified.
  - The order of the merge (the user decides each step): the user disables the Actions of the fork, the fork is pushed at `89cf4a63` (exact hash, fast-forward), the operator merge follows, CI green. The step "Check the settings table
    against the Grist fork" of `lint.yml` fetches that commit, so it is red until the fork is pushed.
  - Nits of lsn-security (not blocking): the SuitePlatform is not watched, so a refusal that comes from it is read again after one minute (S4: a watch was declined); `GristInfrastructureReady` can be True when nothing was
    checked (a missing provider, an early object-storage failure; creation stays gated by `InfrastructureReady`); the `grist-valkey` NetworkPolicy selector has no instance label, so in a namespace with several Suites each policy
    opens the Grist Valkeys of the others (the password remains); ADR-0031 said that an external Valkey is refused, and the code always builds the built-in one, which is safer (amended); a timeout of the versioning check (`s3.go`) is reported as a
    missing permission.
- [ ] v0.12: prove that a claim of the doc workers made after its Grist is the one of its StatefulSet (an owner reference or labels), not
  only younger than the Grist (ADR-0031 residual 19).

## Named tests of the boot key and the other blocking requirements

Each test below exists from the first commit of its task; until then it is skipped with the task in the skip message, so that none is forgotten.

| Test | Task | What it proves |
|---|---|---|
| `TestGristCRDCannotCarryABootKey` | T3 (active) | no property of the Grist CRD or of `Suite.spec.apps.grist`, in spec or status, can carry a boot key |
| `TestGristImagesAreByDigest` | T3 (active) | the image fields of the app, of the Suite and of the platform list refuse a tag |
| `TestGristFullEditionNeedsAnImageOfThePlatformList` | T6 (active on grist-t6, not reviewed; skipped on grist-t4) | an empty list, or an image that is not on it, gives a condition and no workload; a tenant cannot edit the list |
| `TestGristImageListMatchesWholePathSegments` | T6 (active on grist-t6, not reviewed; skipped on grist-t4) | an image matches a registry path of the list by whole path segments: `registry/a/b` is allowed by `registry/a/`, `registry/a/bc` is not allowed by `registry/a/b/` |
| `TestGristFullEditionConditionNamesNoImageNorRegistry` | T6 (active on grist-t6, not reviewed; skipped on grist-t4) | the condition of a refused full edition names the reason only, never the image or the registry, which other tenants can read |
| `TestGristValidationRulesAreTheSameInBothPlaces` | T3 (active) | the two CEL rules of the settings, on Grist and on Suite.spec.apps.grist, are the same text |
| `TestGristFullEditionIsRefusedEvenWithAListedImage` | T6 (active on grist-t6, not reviewed; skipped on grist-t4) | until the user confirms the licence, edition full is refused with a condition that names the reason only, with an image on the list too |
| `TestGristActivationKeySecretIsUsedOnlyHere` | T6 (active on grist-t6, not reviewed; skipped on grist-t4) | the key Secret is in the namespace of the Suite, used by nothing else, and in no status, condition, event, log or rendered env |
| `TestGristActivationKeyIsNeverAValue` | T3 (active) | the activation key is a reference; its value appears in no status, condition, event, log or rendered env (`secretKeyRef` only) |
| `TestGristEffectAssertionCoversEveryEnvPath` | T4 | env, `envFrom`, `command`, `args`, init containers, sidecars are asserted on the applied objects, for the sandbox, the boot key, the admin e-mail and the widget list |
| `TestGristNoResourceEventOrConditionHoldsTheBootKey` | T5 | no rendered resource, event, condition or status holds the key |
| `TestGristRouteRefusesBoot` | T6 (active) | the public route refuses `/boot` and what is under it |
| `TestGristValkeyIsolatedPerSuite` | T5 | the five cases of lsn-security: a client of one `Suite` cannot reach the Valkey data of another, nor can a pod of another app of the same `Suite`; a mutation of the isolation fails it |
| `TestGristForceLoginAndNoAnonymous` | T6 (active on grist-t6, not reviewed; skipped on grist-t4), T10 | `GRIST_FORCE_LOGIN=true`, and an anonymous request creates and reads nothing |
| `TestGristEffectAssertionPinsEveryDatabaseSetting` | T4 | each of the 21 variables of the pin table (the 12 that the database can store, the boot key among them, the 6 more of lsn-security and the 3 that the image can set), removed or changed one by one on the applied objects (and in `envFrom`, init containers), gives a refusal |
| `TestGristEmptyEnvIsAPin` | T4 | a name with no `value` and no `valueFrom` is an empty value (present); a missing name is a refusal, both ways |
| `TestGristAdminEmailSentinel` | T4, T6 | `adminEmail` empty gives the three sentinels, set gives the address in `GRIST_ADMIN_EMAIL`, and the schema refuses `.invalid`, `support@getgrist.com`, two addresses, a name and upper case |
| `TestGristAdminEmailIsInNoStatusConditionOrEvent` | T4 | the address is in the pod env only; the status has the condition `GristAdmin` with `Configured` or `NoAdmin` |
| `TestGristSettingsAreClassified` | T12 (written, table to review) | every variable of the settings list of the fork, at the commit named in `hack/grist-settings.tsv`, has a class (pinned, refused, rendered, absent or free); the pinned ones are exactly `PinnedNames()`; refused is the six names of the effect assertion; `hack/grist-settings-check.sh` (Lint) fetches the fork at that commit and fails on a variable that the table lacks, that the fork no longer reads, or that the database can store and is not pinned (`make check-grist-settings` tests the script, `make check-grist-settings-fork` runs the check) |
| `TestRenderedGristEnvIsClassified` | T12 | every variable that the chart render sets (five variants, every allowed value at once) is pinned, refused or rendered in the table, none is absent, and a rendered row that no render sets is stale |
| `TestGristSettingsTableIsTheCommitOfTheTestChart` | T12 | the fork commit of the settings table is the commit of the test chart: one hash |
| `TestGristPinsOfTheImageSettersAreInTheTableAndTheRender` | T12 | `GRIST_FORCE_ENABLE_ENTERPRISE=false`, `GRIST_ALLOW_AUTOMATIC_VERSION_CHECKING=false` and `NODE_ENV=production` are in the pin table, the settings table and the render |
| `TestExpectedGristHoldsTheSecurityValues` | T12 | the expected pods carry, as literals, the webhook domains, the TypeORM logging, the servers, the untrusted URL, the single org, the CA path and the issuer |
| `TestGristEffectEqualsTheExpectedPods` | T4 (active) | 76 changes to the rendered pods (38 on each workload, Kubernetes and OpenShift) are refused with the right name and no value; 8 weakened versions of the checker fail it |
| `TestGristChartFreeScalarsCannotBecomeStructure` | T4 (active) | a newline-bearing string in each of 32 free values, at the indentation of a pod, a container and a claim, is refused by the chart or leaves the pods as the operator wants them |
| `TestGristPodsAsTheClusterHoldThemAreChecked` | T4 (active) | the Pods read by their labels: an injected, init or ephemeral container, a host path volume, a token, host network, another service account or a variable is refused |
| `TestGristHostsFollowTheDomainsOfTheirPlatform` | T4 (active) | the hostname, the untrusted host and the domain of the workers are checked against `allowedDomains` |
| `TestGristEntryNeedsAListOfValues` | T4 (active) | a Grist entry of a suite release without `allowedValues` is refused; `[]` is accepted |
| `TestGristWorkersHoldNoClientSecretNorToken` | T4 (active; the part of T7 that the chart gives) | no client secret and no service account token on the doc workers |
| `TestGristBootKeyInServiceWithOIDC` | T10, T12 | the answer to the open question, in the cluster |

## Done criteria

- A `Suite` with `apps.grist.enabled: true` reaches `Available` on kind and on the SNO; a document is created, edited
  and still there after a doc worker restarts.
- The login is tested (OIDC; `forwardAuth` is refused by the schema); with `edition: full` the `Suite` says why it does not start: the licence, until the user confirms it (decision of 2026-12-19), then a missing key or image.
- The NetworkPolicy tests pass; a webhook to a domain that is not allowed fails; no pod runs privileged.
- BLOCKING (the boot key, finding of T1): the public route refuses `/boot` and what is under it; no rendered resource, event, condition
  or status holds the boot key; the log is documented as holding it; a test proves each.
- The reconcile refuses a sandbox other than `pyodide`, a widget list that is not empty or pinned, and any user value
  for the boot key, the default e-mail or the support user; no secret appears as a literal in a rendered spec (tests);
  telemetry is off and an idle pod makes no outbound call.
- An upgrade takes the backup first and leaves the documents intact.
- The ADR is amended with the results of T1 and its status is `accepted`.

## Upstream contribution

None planned. The fork `lsn-grist-core` may carry fixes for OpenShift; any pull request to `gristlabs/grist-core` needs a
team decision (lsn-startx-context rule R6).

## Notes

- Ships off (lsn-security, 2026-12-19): Grist is in the API and in the controller behind `--enable-grist`, off by default. It stays off in every shipped manifest, bundle and sample (`TestGristIsOffInEveryShippedManifest`: `main.go`, read with go/ast, spells the flag once, declares it and the variable once with the default false, and gives the variable to both
reconcilers; it refuses an assignment to the variable or to `os.Args` (or one of its items), a call of `Set` or `VisitAll` on the flags, and a flag built from two string literals. The check
reads source for these patterns only; any other way to compute the value is for the review to catch; `config/`, `catalog/`, `.github/`, `releases/`, `hack/`, the `Dockerfile`, the `Makefile` and `bundle/` when it exists hold no `--enable-grist`, YAML decoded),
  with the flag off a Grist and a Suite that enables Grist create nothing and say why, and a Suite that disables Grist deletes the Grist it made, so that nothing stays deployed. The user guide (T7, T11) says that the kind
  exists in the API and is not supported until the flag is on. The flag is switched on only after the patch of the fork for the boot key (fork WP-0014, T9: case-sensitive routing, and the boot login off or the key
  never printed while OIDC is active, with a test that lsn-security can run) is reviewed and in the image.
- The flag is not a kill switch (lsn-security, 2026-12-19): with `--enable-grist` off, a Grist that already runs is left as it is (the Suite that still enables it says why it creates nothing, and a Suite that disables Grist
  deletes the Grist it made). To stop a Grist that runs, delete the resource or disable it in its Suite. **Superseded by D4 (the user, 2026-12-22, T17), now coded:** the flag off deletes the Grist resources that a Suite created,
  as a disable in the Suite does, and keeps the database and the bucket.
- `adminEmail` on a Suite (ruling of lsn-main, 2026-12-19, within the decision of the user): on a Grist that a Suite made, the Suite owns the field. The pods get the address of the Suite whatever the leaf of the Grist holds (none in the
  Suite: the reserved address) and the Suite sets the leaf back; a delegated administrator of the app cannot make themselves the administrator of the install. A Grist is the Suite's only if the Suite enables it, controls it by name
  and UID and recorded its UID in `status.createdApps` (P4), which it does only for the Grist that it creates itself: Grist has no record-on-equal (ADR-0031, fifth amendment). A Grist that a user created first, with the
  reference of a Suite, is an `AppConflict` and is never recorded.
- The live check reads the Pods through the objects that control them, matched by UID (the ReplicaSets that the Deployment of the app controls, the StatefulSet, an ordinal below its replicas), never through the Pod's own
  reference. A Pod that no workload controls is a refusal. Pods of an older revision are expected only while a rollout is under way (a paused Deployment, a StatefulSet on OnDelete or held by a partition are refused), and are
  checked like the others but for the host, the address of the administrator, the digest of the image and the Secret of the CA. The role holds `list` on pods and on replicasets, nothing else. Not verified: on a cluster.
- The patch of the fork for the boot key (fork WP-0014, T9; lsn-grist-core, local branch `fix/boot-key-in-service`, commit `46c11b72`, on the upstream base, not yet reviewed): `getBootKey` returns no value when the
  installation is in service and `GRIST_LOGIN_SYSTEM_TYPE` is an external type, so the key is not printed, `/boot/verify-boot-key` and `/boot/login` refuse it (whatever the case of the path: the routing is not changed) and the
  `x-boot-key` header, which gives an administrator on any API route (`Authorizer.ts`), is refused. It uses the two pins that the operator already makes, so there is no new variable. Not compiled and not run (no
  `node_modules` in the clone, Node 16 on the host) at first; then run on 2026-12-19 in a rootless podman container (Node 22.12.0 by digest, source read-only, build and test with no network): the 8 cases pass
  on the patch and the 4 cases of the patch fail on its parent, with the same command; the tests of Grist for the boot key header (`resolveIdentity`) pass. Next: the review of lsn-security, then the image.
- The image that carries that patch (open task, needs the user): the mirror of the community image cannot carry a patch, so the image is built from the fork; the build, the signing and the publication of that image are
  a task of their own, with the user for the credentials of the registry; nothing is published before.
- Open task, v0.11 review fixes: a render test that tries the values the chart does not name (an extra volume, a service account, `capabilities` and `seccompProfile` removed, a pod spec pass-through, host aliases), a route test of
  `/boot` that is not skipped (the `boot_to_home` mutant must fail it), and a test that the suite release does not list `home.tolerations`, `home.nodeSelector`, `home.priorityClassName`, `home.podAnnotations`, `docWorkers.*`,
  `ingress.annotations` and `ingress.className`, with the chart refusing the annotation keys of a snippet (reviews S-H and S-J of lsn-security).
- Residual, accepted by the user on 2026-12-19 and NOT closed, narrowed by the read of the fork on 2026-12-21 (lsn-security; source read at the fork head `d850348ea`, not run): `appSettings` reads a variable from the
  environment, then from the database row `activations.prefs.envVars`; `hack/grist-settings.py` lists the variables that go through it. But Grist's own API stores only the 12 names of `SettingEnvVar` in that row
  (`Activation.updateFromProperties` filters with `pick(..., SettingEnvVar.values)`; the one other write is the creation of the row, with `GRIST_BOOT_KEY` and `GRIST_IN_SERVICE`), and all 12 are pinned in the
  environment, which wins. So the administrator of a `Suite` (`adminEmail`, the customer) cannot widen their own instance through the API. What stayed in the first version: the read side honoured any name that the row holds, whatever
  wrote it. Round 3 of lsn-security (2026-12-21) closed it in the fork: the read side keeps only the 12 names of `SettingEnvVar` (`d90631db`), so a direct write of the row cannot widen what the database sets either, and all 12 are pinned; what is left is a later fork commit that widens `SettingEnvVar` or the filter, which the check hashes. The check (`hack/grist-settings.py`,
  `TestGristSettingsAreClassified`, `TestRenderedGristEnvIsClassified`, the Lint step `hack/grist-settings-check.sh` on the fork at the commit of the table) fails on a new name, on an unreviewed read of the environment,
  on a name that the database can store and that is not pinned, on a change of the unions, of the reading-side filter (`AppSettings.ts`, `pickEnvVars.ts`, `pickSettingEnvVars`) or a call of `setEnvVars` that does not pass it, on an exception whose function changed, on a word of the environment that a comment or a string hides, and on a rendered name that is not classified; it does not run
  Grist and does not read the base image of the Dockerfile. The table is written; its `free` rows are a default that lsn-security reviews. The residual paragraph of ADR-0031 carries a dated correction (2026-12-21).
  The user guide page for Grist is not written yet (T7, T11): it says what is left, not that the administrator can set every unpinned variable.
  Open, later (T11 or v0.12): pin to the empty string the names that `appSettings` reads and that open a way in or out: the auth names (`GRIST_IGNORE_SESSION`, `GRIST_PROXY_AUTH_HEADER`, `GRIST_FORWARD_AUTH_*_PATH`,
  `GRIST_SAML_*`, `GRIST_TEST_ENABLE_PROXIED_TO_HEADER`, `GRIST_OIDC_IDP_ENABLED_PROTECTIONS`), the egress names (`GRIST_EGRESS_ALLOWED_INTERNAL_IPS`, the proxies, `ASSISTANT_*`) and the OIDC identity names
  (`GRIST_OIDC_SP_PROFILE_EMAIL_ATTR`, `GRIST_OIDC_SP_HOST`, `GRIST_OIDC_IDP_EXTRA_CLIENT_METADATA`); it closes the direct-database path and changes `pinTable`. The patch of the fork of T11 that filters every `setEnvVars`
  site with the names of `SettingEnvVar` is written (round 3, A3 of lsn-security): fork commit `d90631db1b22cb32028433ca1b75156fb3bba1ed` (`pickEnvVars`, `pickSettingEnvVars`, the six sites, a standalone test with a case-variant name and an object value); the settings check is to hash it and to require exactly that call at each site. Two install settings that are not environment variables are not in the table: `onRestartReplaceEmailWithAdmin` and `audit_log_streaming_destinations` (not verified at run time).
  `GRIST_UNTRUSTED_PORT` (the entry point sets it to 0, which opens a second listener in every home pod) is not pinned: an empty value suppresses it, and its effect on widgets is untested. Seen in kind on 2026-12-21: with the
  chart as it is, a home pod listens on 8484 and on a random second port (40515 in that run); with the empty value only on 8484. Only 8484 is a container or Service port, the second one is reachable from any pod of the
  namespace (the Suite NetworkPolicies allow ingress inside the namespace). lsn-security recommends pinning it to the empty string unless the widget test of the T12 lab gate (a browser, custom widgets and a doc worker) shows
  that widgets need it; that test is part of the T12 gate list, and the decision follows its result.
  Residuals of the settings check that lsn-security accepted in round 4 (2026-12-22, replay of its kit on operator `2aee8102` and fork `d90631db`: 119 cases caught, 17 left open, the base exits 0; the three holes that it found in
  the reading-side barrier, aliases of `setEnvVars` (`bind`, `call`, `apply`, a destructuring), an import of `pickSettingEnvVars` from another module and an import of `pickEnvVars` from another module, are closed in
  operator `d2c18d0c` with eleven script cases): (1) j06 to j20, k7 and k8 change what WRITES the row (`Activation.updateFromProperties`, a new route, a raw UPDATE): by design the barrier is the reading side,
  `pickSettingEnvVars` at every `setEnvVars` call, whose code and call sites the check hashes and counts, so a write cannot widen what the database sets; (2) j19: `StringUnion` freezes its values, so a push into
  `SettingEnvVar.values` crashes the server instead of widening it; (3) n26: a new read of a name that already has a class (`https_proxy` in a shell script): the table is per name, not per site, and the exact environment
  that the operator renders decides the value. The check does not scan `ext/`, `static/`, `plugins/` and `node_modules`, and does not read the base image of the Dockerfile.
  Open list of the settings check (lsn-main, 2026-12-21), one done, (2): (1) `GRIST_UNTRUSTED_PORT`, above; (2) done on the operator branch `grist-t13a`: the script fails when a name that the operator pins to the empty string (the `emptypin` lines of the reviewed file) is read with
  `acceptedValues` that lack the empty string (an empty value then counts as unset and the database is read); (3) at release, read the `Env` of the configuration of the image that the suite release pins, by digest, and check it against the
  table (the Dockerfile read here is the source of the image, not the image; the base image of the Dockerfile sets variables too, which the script does not see).
- Release gate (lsn-security, 2026-12-19): T3 puts the kind `Grist` and `Suite.spec.apps.grist` in the API, and until T4 nothing acts on them. `v0.11` is not
  released with the kind and no controller. If the release has to go before T4, the field is hidden, or the `Suite` says that Grist is not supported by this
  operator version.

- Risk to the date: the whole WP is in `v0.11`, which also carries D5, D1 and the access model. The user accepted the
  delay; lsn-main sets the cut-off.
- The separate topology (the user's choice) is the most demanding one: a route to each doc worker and a second host
  for the untrusted content. T1 decides whether it is a path or a host.
- The licence of the full edition for the customers of STARTX is an open question, owned by the user, who raises it
  with lsn-main separately. Until it is answered the full edition is supported as a mode and not mirrored; the activation
  key is the customer's, not ours.
