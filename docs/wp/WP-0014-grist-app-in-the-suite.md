# WP-0014: Grist as an app of the Suite

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-14 · Updated: 2026-12-14
- Target: `v0.11`, the whole WP (user decision of 2026-12-14, confirmed to lsn-main the same day, who warned of the
  delay). The release carries the access model too ([WP-0013](WP-0013-security-audit-hardening-plan.md)); see the notes.
- Order inside `v0.11` (lsn-main): D5, then D1, then this WP from T3. T1 and T2 come first and do not wait.
- Implementation: lsn-assist, on a branch of its own, reviewed as every operator branch (lsn-security, then the independent review).
- Related: [ADR-0031](../adr/ADR-0031-grist-as-an-app-of-the-suite.md), lsn-startx-context
  [ADR-0028](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0028-grist-third-party-upstream-and-the-lsn-grist-fork.md)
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
- [ ] T2 The chart in the fork `lsn-grist-core` (lsn-startx-context WP-0014): home servers, doc workers (StatefulSet), the
  untrusted-content origin, values that the allowlist can name. No forward-auth proxy in the first version (OIDC works in the
  community image).
- [ ] T3 API: the kind `Grist`, `Suite.spec.apps.grist` (`enabled`, `edition`, `auth.mode`,
  `auth.activationKeySecretRef`, `docWorkers.replicas`, `values`), CRD and RBAC rules, samples, a conversion test.
- [ ] T4 Controller and `internal/apps/grist`: creation by the `Suite` ([ADR-0017](../adr/ADR-0017-suite-composition.md)),
  mapping to chart values, the allowlist of user values ([ADR-0029](../adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)),
  conditions (`Available`, `AppsReady`), the suite release entry (chart by digest).
- [ ] T5 Infrastructure: database and role in PostgreSQL, the buckets and their credentials, the Valkey index, the
  generated Secrets (session secret, boot key), per-`Suite` isolation ([ADR-0024](../adr/ADR-0024-per-suite-isolation-of-external-data.md)).
- [ ] T6 Login: the Keycloak client of the app (OIDC mode, `GRIST_IN_SERVICE=true`, the route refuses `/boot` and `/admin` from outside);
  `forwardAuth` is a reserved value, refused with a clear condition; the activation key
  from a Secret, refused when it is missing with `edition: full`; the images by digest in both editions.
- [ ] T7 Exposure and policies: the hosts and routes ([ADR-0008](../adr/ADR-0008-platforms-and-exposure.md)); NetworkPolicies
  and the egress policy ([ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md)); webhooks and `REQUEST` off by default;
  the workload policy on OpenShift ([ADR-0023](../adr/ADR-0023-policy-for-rendered-workloads.md)).
- [ ] T8 Access model: the delegation role for Grist next to the others ([ADR-0028](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md)),
  and the namespace enrolment path unchanged.
- [ ] T9 Upgrade gate: the backup of the home database, the versioning of the document bucket as a prerequisite, the
  orderly stop of the doc workers before a new version ([ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md)).
- [ ] T10 Tests: unit and envtest for the controller, a render test of the chart, an e2e on kind (create a `Suite`
  with Grist, open a document, edit it through two workers), and a negative test per login mode.
  Open question to answer there first (lsn-main, 2026-12-14): **does the boot key still work when the instance is in service with OIDC
  active?** (a `POST` to `/boot/verify-boot-key` with the key printed in the pod log, from inside the cluster, then from the route.)
  The answer decides how strict the `/boot` rule must be and whether the key has to be made unusable; it is recorded in ADR-0031.
- [ ] T11 Documentation: a section in the user guide (`deploying-apps`, `identity`, `network-policies`, `upgrading`),
  the known limits (no back-channel logout, no antivirus), the troubleshooting entries.
- [ ] T12 Lab gate on the SNO (it repeats the boot key question above on the real route): a `Suite` with Grist in a test namespace, the two modes if the licence allows the second,
  recorded in the gate page of lsn-startx-context; then the release notes.

## Done criteria

- A `Suite` with `apps.grist.enabled: true` reaches `Available` on kind and on the SNO; a document is created, edited
  and still there after a doc worker restarts.
- Both login modes are tested; with `edition: full` and no activation key the `Suite` says why it does not start.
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

- Risk to the date: the whole WP is in `v0.11`, which also carries D5, D1 and the access model. The user accepted the
  delay; lsn-main sets the cut-off.
- The separate topology (the user's choice) is the most demanding one: a route to each doc worker and a second host
  for the untrusted content. T1 decides whether it is a path or a host.
- The licence of the full edition for the customers of STARTX is an open question, owned by the user, who raises it
  with lsn-main separately. Until it is answered the full edition is supported as a mode and not mirrored; the activation
  key is the customer's, not ours.
