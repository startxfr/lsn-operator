# WP-0013: Security audit of 2026-12-12, hardening plan

- Status: ready
- Owner: Christophe Larue
- Created: 2026-12-12 · Updated: 2026-12-13
- Target: `v0.10.0` for the tasks marked so, `v0.11` and `v0.12` for the others (see lsn-startx-context
  [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)
  for the dates)
- Related: [ADR-0022](../adr/ADR-0022-threat-model-and-delegation.md),
  [ADR-0023](../adr/ADR-0023-policy-for-rendered-workloads.md),
  [ADR-0024](../adr/ADR-0024-per-suite-isolation-of-external-data.md),
  [ADR-0025](../adr/ADR-0025-transport-security-and-identity-hardening.md),
  [WP-0010](WP-0010-hardening-before-v1.md), [WP-0012](WP-0012-security-review-follow-ups.md),
  lsn-startx-context ADR-0027 (CI supply-chain rules)

## Objective

The operator is a security boundary between the people who use it, as ADR-0022 defines it, on OpenShift
and on standard Kubernetes. The findings of the audit of 2026-12-12 are fixed, or have a recorded
decision.

## Scope

- In:
  - the findings of the audit by lsn-security of 2026-12-12 (a read of the whole repository:
    deployment and runtime, API surface and rendering, identity and secrets, supply chain);
  - the user's decisions of the same day: La Suite admins are namespace admins only and may delegate
    one app by RoleBinding; the `SuitePlatform` is created by the cluster admin; user values go
    through an allowlist and a policy; external data is isolated per `Suite`; SecNumCloud and the
    ANSSI are the framework.
- Out, tracked in [WP-0012](WP-0012-security-review-follow-ups.md), which keeps the work and its
  order (some are scheduled here for `v0.11`, as said in the tasks): O6, the release by digest and
  its signature check (WP-0012 C5), the cache of the manager (WP-0012 C2), `https` for the backup
  endpoint (WP-0012 C6), the relay TLS level (WP-0012 C8), WP-0012 C9, W1 (taken by task A4 here)
  and the release-chain items. The RBAC decision of WP-0012 (C1a) is taken by ADR-0022 and done by
  task A1 here.
- Out: restricting the Keycloak admin console stays in [WP-0010](WP-0010-hardening-before-v1.md).
- Out: what the cluster provides (etcd encryption, audit logs, IPsec): lsn-socle.

## Tasks

The identifiers are those of the audit report; the network tasks are N1 to N5, so that they do not
clash with the C items of WP-0012.

### `v0.10.0` (before the final release)

B1-min, B1-psa, E1 and E2 are in `v0.10.0-rc.3`: the CI on the tag is green (Tests 48976864751, E2E 48976864750,
OLM 48976864848), and the SNO runs it (lsn-main and lsn-security, 2026-12-12).

- [x] B1-min: the check after rendering of [ADR-0023](../adr/ADR-0023-policy-for-rendered-workloads.md)
      for pods and volumes. It refuses `privileged`, `host*`, `hostPath`, added capabilities,
      `allowPrivilegeEscalation: true` and `runAsUser: 0`, with `PolicyRefused`. Test: a `spec.values`
      with a privileged sidecar and a hostPath volume is refused, and nothing is applied.
  - Done: `6206d25` (`internal/render/policy.go`; test `TestRenderRefusesRootWorkloads` with user values that add a
    sidecar, a hostPath volume, `runAsUser: 0` and `NET_ADMIN`; the render fails before any apply).
- [x] B1-psa: the Pod Security labels on every `Suite` namespace that the operator manages. For
      `v0.10.0` they are `enforce=baseline`, `warn=restricted` and `audit=restricted` (lsn-main and
      lsn-security, 2026-12-12; an amendment of ADR-0023, told to the user).
  - Why: the Jobs of the Docs, Drive and Messages charts do not meet `restricted` (the e2e after the push
    of `509108b`). `baseline` still refuses what gives root on the node (privileged, host namespaces,
    `hostPath`, `hostPort`, capabilities beyond the default set, unsafe sysctls), and B1-min stays in
    front of it.
  - The operator marks the labels it sets (an annotation such as
    `lsn.startx.fr/pod-security-set-by=lsn-operator`), so that B1-psa-2 can raise them later. A level
    that a cluster admin set, without that annotation, is never changed.
  - Done: `509108b`, then `feec008` (no label before the platform is detected) and `a22e9b4` (the operator owns all
    three labels); test `TestReconcilePodSecurity`. On the SNO (OpenShift) no label is set, as decided: the SCCs
    apply.
- [x] E1: the logger in production mode (`Development: false`, JSON); `--zap-devel` for local runs.
  - Done: `14964fe` (`cmd/main.go`).
- [x] E2: `readOnlyRootFilesystem: true`, plus `runAsNonRoot` and `seccompProfile` at container level,
      in `config/manager/manager.yaml` and the CSV.
  - Done: `14964fe` (`config/manager/manager.yaml` and the CSV of the bundle); the manager runs with a read-only root
    on the SNO with `v0.10.0-rc.3`.

### `v0.11`

The cut of `v0.11` is the user's decision of 2026-12-13, on the plan of lsn-operator and lsn-main, with two
exceptions asked by lsn-security: the OpenShift half of D1 stays in `v0.11` (and no real ProConnect account is
connected while Keycloak is reached over HTTP), and N2-min blocks the cloud metadata address. B1-psa-2, B2, B3,
the Kubernetes half of D1 and the rest of N2 move to `v0.12`.

Access model ([ADR-0022](../adr/ADR-0022-threat-model-and-delegation.md)):
- [ ] A1: the RBAC of the operator.
  - Cluster-wide reads, its CRDs and its own namespace only.
  - The writes in a ClusterRole `lsn-operator-tenant`, bound by a RoleBinding per managed namespace.
  - A `Suite` in a namespace without that RoleBinding reports it.
  - The cluster-wide write rules go: Secrets, ServiceAccounts, ConfigMaps, Services, Deployments,
    StatefulSets, Jobs, CronJobs, Roles, RoleBindings and Namespaces.
  - An upgrade note for existing installations.
- [ ] A2: the delegation ClusterRoles, bound by RoleBinding: `lsn-suite-admin`, `lsn-<app>-admin`
      (docs, drive, messages, filescanner) and `lsn-viewer`.
  - No write on any status, and no Secrets, pods or logs.
  - They replace the generated roles.
  - A user guide page, "Onboard a team and delegate an app".
- [ ] A3: scheduled here for `v0.11`, tracked in WP-0012 (task C2, the Secrets cache filtered by
      label); in addition, `cache.TransformStripManagedFields` and the memory limit sized by test.
- [ ] A4: guardrails on `SuitePlatform`.
  - The fields `allowedNamespaces` (or a namespace selector), `allowedDomains` and
    `allowedReleaseRepositories`.
  - `kube-*`, `openshift-*` and `default` are refused.
  - A `Suite` outside the allowed namespaces is refused.
  - This also covers W1 of WP-0012 (with B6): the repositories allowed for standalone apps.

Rendering ([ADR-0023](../adr/ADR-0023-policy-for-rendered-workloads.md)):
- [ ] B1: the allowlist of user value paths, per app, in the suite release (`ValueNotAllowed`), and
      the rest of the check after rendering:
  - The allowlist (ADR-0029) is in force only for an app whose suite release carries `allowedValues`:
    a `Suite` that stays on `2027.1.0-alpha.12` or an earlier release limits nothing, and its apps
    show `ValuesRestricted=False` (`NoValueAllowlist`). The first release with lists is the next one
    after `alpha.12`, once lsn-security has reviewed its paths.
  - ServiceAccounts that the chart creates;
  - images named by the release;
  - Role rules from the allowlist of the release;
  - RoleBinding subjects in the namespace;
  - the value paths that a lab or a user already sets stay on the allowlist of the file-scanner release,
    as long as they cannot weaken a security control. First the `AlertEncrypted*` keys of
    `clamav.extraConf` (user decision G7 of 2026-12-12: set per `Suite` in
    `spec.apps.fileScanner.values.clamav.extraConf`, rendered as `CLAMD_CONF_AlertEncrypted` by the chart).
    Name each allowed key: never `clamav.extraConf.*` as a whole. Other clamd keys could turn scanning down
    for every user of the `Suite` (`ScanArchive`, `MaxFileSize`, `MaxScanSize`, the `Scan*` and `Alert*`
    switches) or change where clamd listens and logs. A key that only makes scanning stricter may be
    added by name.
  - the rest of the Pod Security baseline, beyond the minimal check of `v0.10.0` (R2 of the review of
    `6206d25`): `hostPort`, `procMount: Unmasked`, a seccomp profile `Unconfined`, `seLinuxOptions`
    with a type, `windowsOptions.hostProcess`, unsafe `sysctls` and an AppArmor profile `unconfined`.
    The render check is the only line for a standalone app (no `Suite`, so no Pod Security label)
    and for a namespace that a cluster admin labelled more loosely.
- [ ] B6: the release repositories of standalone apps limited to `allowedReleaseRepositories` (A4).

Network ([ADR-0025](../adr/ADR-0025-transport-security-and-identity-hardening.md)):
- [x] N1: the NetworkPolicy peers of CloudNativePG and of the OpenSearch operator select their
      namespace by `kubernetes.io/metadata.name` (configurable), not by a pod label in any namespace.
  - Done in the branch `feat/netpol-n1-n2` (not merged yet), **in force only where the field is named**: `cloudNativePGNamespace` and `openSearchOperatorNamespace` of `spec.network.policies`. An empty field keeps the peer that matches the pod label in any namespace, as in `v0.10`, because the operator cannot know where CloudNativePG runs: OLM puts it in `openshift-operators`, the Argo CD path of `lsn-socle` in `default-cloudnativedb`, OKD and the upstream manifest in `cnpg-system`, and a wrong guess cuts the operator off from every PostgreSQL pod without a visible error (found by the independent review of `d6fae99`: the first version defaulted to `openshift-operators` on OpenShift). An empty `cloudNativePGNamespace` shows as the condition `CloudNativePGNamespaceNotSet` on the `SuitePlatform`. To do in the lab: name the field on every platform (`helm-hachley`, `cluster-lasuite`: `default-cloudnativedb`).
  - Follow-ups of the reviews of the egress policy, for `v0.12` (none blocks `v0.11`): keep the cause of a refusal beyond the one hour of its event: **the design is decided** (lsn-main, 2026-12-13), put the name of the admission webhook that refuses in the message of `EgressPolicyApplied`, parsed with a fixed pattern from the denial text of the API server (`admission webhook "<name>" denied the request`), because a webhook name does not vary from one call to the next, so the status stays stable; it is not built in `v0.11`, whose scope is closed; a List error of the NetworkPolicies stops the rest of the `Suite` reconcile and the error back-off replaces the retry of one minute (documented in the user guide); a cause that flips between two HTTP codes (500 and 403) gives one event per flip, because the status holds the code; optional nits of the fourth review (the API reader before the apply, or one field manager per controller; announce after a successful status write; clear the egress conditions when `reconcilePolicies` is not reached).
  - Candidate for `v0.12`: a positive proof of the block in the e2e, on a CNI that enforces policy on the traffic from a pod to the node (Calico in the e2e cluster; kindnet does not). The spec puts `169.254.169.254/32` on the loopback of the kind node with a listener that answers 200, checks that a Suite pod gets 200 before the policy and nothing after, with a control listener on `169.254.169.10` that still answers 200; it cleans up in `AfterAll` and skips with a message where the CNI does not enforce. On the OpenShift lab (OVN-Kubernetes on AWS) the proof by hand found that a pod already cannot reach the metadata service before the policy (the IMDSv2 hop limit, `imds-check.sh`, 2026-12-13: 000 before and after, the API server answers 200 after), so the lab shows that the policy keeps the API server reachable, not that it blocks the address.
  - Candidate for `v0.12`: detect a `BaselineAdminNetworkPolicy` or a CNI cluster-wide egress policy, which `egress-no-metadata` cancels for the pods it selects (documented: set `egressNoMetadata: false`); it needs a new cluster read.
  - Candidate for `v0.12`: derive the namespace of CloudNativePG from its `ValidatingWebhookConfiguration`, so that the field is not needed. It adds a cluster read that overlaps the ADR-0028 split, so it is not in `v0.11`.
  - Unit tests, controller tests (the OpenShift path, with and without the field) and a kind e2e (the operator pod is let in from its namespace, refused from another with the same label).

- [x] N2-min: one egress NetworkPolicy per `Suite` namespace that allows everything except the cloud metadata
      addresses (`169.254.169.254/32` and the other metadata services, `fd00:ec2::254/128`, `fd20:ce::254/128` and `fe80::a9fe:a9fe/128`
      for IPv6). It breaks no app that does not read the credentials of the node and closes the most valuable
      target of a compromised pod on a cloud cluster, the instance credentials. The rest of N2 is in `v0.12`.
  - Done in the branch `feat/netpol-n1-n2` (not merged yet): the policy `<suite>-egress-no-metadata` (every pod of the cluster by a namespace selector, every address by an `ipBlock` except the metadata addresses). **Policies add up**, so it is created only in a namespace that has no egress policy that the operator does not own; otherwise the `Suite` shows `EgressPolicyByAdmin` and the block relies on the policies of the administrator or on an `AdminNetworkPolicy` (lsn-socle); a pod that those policies do not select is not blocked. `spec.network.policies.egressNoMetadata: false` turns it off (default `true`). The platform namespace, where Keycloak faces the internet, gets the same policy by the same rule. Other metadata endpoints: Azure `168.63.129.16`, GKE `169.254.169.252`, Alibaba `100.100.100.200` and OpenStack `fe80::a9fe:a9fe` are in the list; the link-local range is not blocked as a whole (`169.254.20.10` is the node-local DNS cache). A refused policy (admission webhook) does not stop the reconcile: the condition `EgressPolicyApplied` `False` says that the block is not in force, and the operator retries every minute. Cilium with its default `policy-cidr-match-mode` loses the API server with this policy: documented (`policy-cidr-match-mode: nodes`, or `egressNoMetadata: false`). The platform policy is named `<platform>-platform-egress-no-metadata`. The e2e on kind checks that DNS and the pods of another namespace stay reachable and that the object holds the exceptions; it cannot prove the block of the address, because kindnet does not apply a policy to the traffic from a pod to the node. The block is checked by hand on the OpenShift lab (OVN-Kubernetes), with `imds-check.sh`.

Identity and secrets ([ADR-0024](../adr/ADR-0024-per-suite-isolation-of-external-data.md),
[ADR-0025](../adr/ADR-0025-transport-security-and-identity-hardening.md)):
- [ ] D1-os: Keycloak over HTTPS inside the cluster on OpenShift: the service-serving certificate on the
      Keycloak Service, the operator and the apps use `https://…:8443` with that CA, `httpEnabled` off,
      `proxy-trusted-addresses`. This replaces the TLS task of WP-0010 for OpenShift.
  - Rule (user decision of 2026-12-13): no real ProConnect account is connected on a cluster where Keycloak is
    still reached over HTTP. The fake identity provider of the e2e tests is not concerned. The real ProConnect
    test waits for DataPass, so it is likely after `v0.11`.
- [ ] D3: disable the initial master admin after the bootstrap; a new bootstrap uses a credential
      that a person gives. This replaces the ADR task on the initial admin in WP-0010 (moved from
      `v0.12`).
  - Known, left for later (review of lsn-main, 2026-12-13): an error text that holds an ephemeral port changes between two
    attempts, so a long outage rewrites the condition at every pass.
- [ ] D5: isolation per `Suite` of the external data components, with the migration of existing
      `Suite`s and a provider table in the compatibility guide.
  - For the CloudNativePG backups, one bucket per `Suite` and never a prefix (ADR-0024, amendment of
    2026-12-13): Barman's `HeadBucket` needs `s3:ListBucket` on the whole bucket, which IAM cannot narrow
    to a prefix. The provider table says whether a provider can create buckets for the operator, and the
    migration moves the backups of a `Suite` that uses a prefix to a bucket of its own.
  - Slice 1, in `v0.11` (decided by lsn-main with lsn-security, 2026-12-13, after the independent review of a first design that
    ruled on who uses a bucket): a new database names a bucket and no path, and the operator adds nothing to it; nothing is said or
    decided about the other users of a bucket, because the key is the isolation (one key per bucket, made by the cluster admin);
    the key must open the bucket (a HEAD with it) when the database is new and when its destination, endpoint or Secret changes, never
    on a timer, with the same words for every failure (`BackupBucketUnreachable`). A database that backs up under a prefix keeps it,
    is recorded in the status (`status.backup`, `status.keycloakBackup`: the operator's, which a team cannot write) and has the
    condition `BackupBucketShared`; a database that runs is never moved or broken. The platform lists the S3 services that its
    Suites may use (`allowedS3Endpoints`; AWS is allowed only when it is listed, once there is a list), and the dial and the host check of the operator refuse the
    loopback, link-local, multicast and metadata addresses. The user guide has the migration, the policy of a key limited to a bucket and
    the provider table.
  - Known limits of slice 1: a key that opens a bucket is not proved to be limited to it (the cluster admin's duty); a Suite whose
    status is lost and whose cluster predates `v0.11` is found again from its `ObjectStore`, and one with neither is a new database.
  - Slice 2, `v0.12`, with an ADR of its own: the operator creates the bucket and a key limited to it, with admin
    credentials in the platform namespace and a driver per provider (MinIO first, since kind runs it; AWS IAM).
  - Left for `v0.12` by the second round of review (lsn-main, lsn-security, 2026-12-13): the probes asynchronous, off the reconcile
    path (in `v0.11` they are bounded in time and run by four workers); the fixed classes (timeout, TLS, refused, unreachable)
    for the checks of the external PostgreSQL, Valkey and OpenSearch, whose conditions say one text in `v0.11` (N7, below); the
    64:ff9b:1::/48 embedded address read instead of refused.
  - Done in `v0.11` (N7, lsn-main and lsn-security, 2026-12-13): the conditions of the checks of the external PostgreSQL, Valkey and
    OpenSearch, and of the Keycloak database, carry one fixed text and no host, port, user or error (the raw error is in the log, cut at
    512 characters), and the three checks dial through the guard (the dial for PostgreSQL and Valkey, the host check and the dial for
    OpenSearch, which follows no redirect). Their TLS and credentials are untouched.
  - Left for `v0.12` by the third round of review (lsn-security, 2026-12-13; decided by the user): limit the NetworkPolicy
    `allow-operator` to the ports that the operator really uses (to establish by tracing its dials into the namespaces of the Suites: the
    dials found by reading the code, the starting point of v0.12: into the namespaces of the teams, the hosts that a team names,
    PostgreSQL and Valkey on the port that the team writes (5432 and 6379 by default; two Valkey instances with `durableEndpoint`) and OpenSearch on the port of its endpoint (9200 by default), all dialled from
    the namespace of the operator; in the namespace of the platform, Keycloak 8080 and 8443 and the managed OpenSearch 9200; the managed
    PostgreSQL and Valkey of a Suite are reached through Secrets, not dialled; the calls of the operator to the pods of the apps, and the
    ports of its own webhook and metrics, which are ingress to the operator pod and not to a Suite namespace, are still to trace), tested
    with a CNI that enforces policies; and a list of the external PostgreSQL, Valkey and OpenSearch hosts, as `allowedS3Endpoints` is for
    S3. The ports alone do not close the relay, since 5432 and 9200 stay open to every team's pods: only the list does. Until then the relay between teams through those
    checks is a residual of `v0.11`, with a warning in the release notes.
  - Decided by the user for `v0.11` after the third round (2026-12-13), done: the OpenSearch check is one `GET /` over https; the names
    of another namespace and the names with no domain are refused and the others resolved as absolute names; a failure backoff per
    namespace and component (a minute doubling to fifteen); the honest residual (the address of a pod or a Service of another team) in
    ADR-0024 and the user guide.
  - Left for `v0.12`, decided by the user on 2026-12-14: **the identity of the CloudNativePG cluster of a database**, with an ADR of its own. A
    reference to the owner proves nothing (a team that can write clusters can forge one, and can read the identity of its Suite). The design
    that was built and set aside in the branches `d5-r8` and `d5-r9` records the identity of the cluster that the operator made where a team
    cannot write, takes over no other, and gives back the clusters that Retain keeps (a record of the clusters released, in the status of
    the platform, used once). It needs: an upgrade test shaped as v0.10 left the owners (conditions, a controlled cluster, no record), the
    first conditions and the record of a new owner written together, a create that fails on a cluster that appeared, the hand-over of the
    fields of a create to the apply, and a way out for a Suite made again over a running database. The residual until then is in ADR-0024
    (a team's own data, never across tenants).
  - Minor items of the third round, not done in `v0.11` (and for `v0.12`: no fairness between the namespaces, since K Suites that hang cost
    the others K x 6 / 4 seconds per reconcile, and a cut call is never cached, so a team can arrange a slow check first to skip the floor
    of a minute; a rate limit of the questions per namespace; the eviction spread over about a thousand namespaces): the keep path drops other edits silently (a retention policy); a regional AWS
    entry of the list allows every region of AWS (data residency: compare exactly or document); the timing of the shared budget is an
    oracle (unverified).
  - Left for `v0.12` by the independent review of slice 1 (lsn-main, 2026-12-13), with slice 2: a token bucket of the questions to the
    services, per namespace (a refused database is asked again every minute); and the listing of the Suites of `S3EndpointsOpen`
    (O(N) Suites per platform pass, and N platforms): an index or a cache.
  - Done in `v0.11` after that review: the bounds on what a team writes (M1), the version of the Secret in the answer (S1), a database
    that runs is never stopped by its key (S2) and the warnings of a kept store (S3), the proxy of the operator (S4), the NAT64
    forms, and the fixed answers of the external object storage with a floor (N8).

Supply chain (with WP-0012):
- [x] F1: scheduled here for `v0.11`, tracked in WP-0012: O6, then the digest pin, then the signature
      check (WP-0012 C5), in its order.
  - Done in `devel` on 2026-12-13 (CI of `0eddd10` green, all jobs), released with `v0.11`. O6 and F-REL-1 (ADR-0026), the digest pin and the
    signature check enforced by default (ADR-0027); the e2e on kind refuses `2027.1.0-alpha.11` and accepts
    `2027.1.0-alpha.12` against the real registry (CI of `0eddd10`). Left before the tag: the order with the chart
    `cluster-lasuite` (alpha.12 as the default `Suite` before the `v0.11` catalog).
  - The GitHub and Quay settings of ADR-0026/0027 were applied by the user on 2026-12-13 and read back by
    lsn-security:
    - The environment `suite-releases` allows the branch `main` only. The environment `release` allows
      tags `v*` only, with the user as required reviewer and no admin bypass. Each environment holds its
      own `QUAY_PASSWORD` and `QUAY_USERNAME`, and the repository keeps no Quay secret.
    - The rulesets are active. `v*` tags: an admin may create one, and nobody may move or delete it.
      `main` and `devel`: no deletion, no force push, signed commits, with no bypass.
    - Quay (confirmed by the user in the web UI): the robot `suite_releases` writes `releases/suite`
      only. The robot `operator_release` writes the operator, bundle and catalog repositories only. The
      old robot `startx_lsn+github` writes none of these four.
    - Proven so far: the login of `suite_releases` (dispatch of `suite-releases` on `main`, run
      49093488063). Still to prove: the write of `suite_releases` at the first new suite release, and
      the robot `operator_release` with the required review at `v0.11.0`.

### `v0.12`

Added on 2026-12-22, from the reviews of `v0.11.3` (user decisions reported by lsn-main):

- [ ] F20/F24 (first item of `v0.12`, one item, user decision of 2026-12-22): the operator cleans up an identity that it no
      longer uses. F20: when a Suite stops signing users in through its realm, moves to connection-only or is deleted, its
      clients and their Secrets go; the realm is kept on a change of mode, whatever the policy, and deleted only when a
      `Delete` Suite is deleted. F24: after a move to connection-only, an app with no `spec.identity.clients` entry does not fall back
      to the operator's `<suite>-<app>-oidc` (appConnections), a Secret named in `spec.identity.clients` is refused when the
      operator made it (label, owner), and the clients of the old realm are revoked, except those that the new setup still
      names (on a platform with `realmManagement: None` the realm stays the same one, and a team may keep its clients). Until then, the manual steps in
      [identity](../user-guide/identity.md#when-a-suite-leaves-its-realm-f20-f24).
- [ ] F23 (lsn-security, R11 of the Grist chain on `v0.11.3`): a Secret with the label `lasuite.startx.fr/suite` and no controller is taken back by the Suite, with its content replaced, because it looks like one that a Suite of
      that name released with `Retain`. `releaseInfra` writes a release marker (an annotation with the uid of the old Suite) and the take-back requires it, so that a Secret labelled by hand gets `SecretNotControlled`. LOW: whoever
      can create a Secret in the namespace can already edit its Secrets.
- [ ] Decision I (user decision of 2026-12-23, reported by lsn-main; F23 for the realms, option (ii) of lsn-security): at
      `Retain`, the operator writes a release marker on the kept realm, with the UID of the Suite that kept it. A Suite with
      another UID takes that realm back only when the platform admin names it, with the annotation mechanism of decision F
      (`lasuite.startx.fr/adopt-legacy-realms` or a sibling, designed in the plan sent to lsn-security); the same Suite (same
      UID) is not affected. "Retain, then re-create" needs the platform admin from `v0.12`: the upgrade guide and the `v0.12`
      notes say it, with B, H and F. Built right after the F20/F24 branch, on its own branch, its plan reviewed by lsn-security
      first.
  - [ ] `v0.13`: remove the migration window of decision I (lsn-main's point 2 on plan v3, 2026-12-23). From then on, a realm
        tagged with a Suite and carrying no `lasuite.startx.fr/suite-uid` always counts as kept before `v0.12`, flag or not:
        `identity.RealmOwnership` loses its `OwnedUnmarked` case and `LegacyEligible`, the marking pass of the `SuitePlatform`
        and its status `identityStamping` become informational, and identity.md drops the middle row of its table.
- [ ] A stored external Keycloak URL with `user:password@` (lsn-security, re-check of the F20/F24 branch; pre-existing): the
      CRD pattern of `v0.12` refuses only new writes, and ratcheting keeps an old value, which `Issuer()` and the
      external-Keycloak condition (`suiteplatform_externalkc.go`) still use raw, so it reaches the oidc Secrets of the apps and
      the status of the platform. `KeycloakKey` already strips it. Options: the platform goes `Degraded` on such a URL, or
      `AdminEndpoint` and `Issuer` strip the user information.
- [ ] Sanitize `realmProblem` (lsn-security, re-check of the F20/F24 branch, S9): the errors of `ListClients`, `CreateClient`
      and the other Admin calls of the managed pass still reach the message of `IdentityReady`, which the team reads, with the
      text of a transport error (the Admin URL, the address of Keycloak). A fixed message per step, the error in the log, as
      the F20/F24 branch did for a revocation that Keycloak does not answer.
- [ ] Throttle the re-check of kept clients (lsn-security, note of the re-check of the F20/F24 branch): each pass of a Suite that
      keeps clients costs 4 to about 16 Admin calls, and `For(Suite)` has no predicate, so a metadata edit triggers one. Re-check
      only every `identityRecheck`, or on a change of generation or of the resourceVersion of the team Secret.
- [ ] S1 (lsn-security, re-check of the F20/F24 branch, SHOULD): a living Suite whose namespace is refused for the right only
      (`NamespaceNotManaged`: the label is there, the team deleted the RoleBinding) returns before the left path, so the
      identity sync client of Messages (`manage-users`) and the clients of a realm that it left stay until the Suite is
      deleted, where M4 runs. The Keycloak part needs no right in the namespace: run `revokeIdentitySync` without the Secret
      delete for that refusal, or document the carve-out (identity.md already says that a refused namespace revokes nothing).
- [ ] F20/F24 and Grist (WP-0014 T17): the same item covers the client `grist` and the Secret `<suite>-grist-oidc` that the operator made. The app already waits on that Secret once the Suite no longer manages the identity
      (`gristApp.noLeftoverOIDC`), and connection-only mode refuses it; `v0.12` revokes the client and deletes the Secret.
- [ ] deleteOwnSecret with a resourceVersion precondition, next to its uid precondition (lsn-security, review of `v0.11.3`).
- [ ] Locale guards (`LC_ALL=C`) in `hack/pin-bundles.sh`, `hack/image-digest.sh` and `hack/grist-spike.sh` (lsn-security).
- [ ] The names of the event `ClientSecretPruneFailed` sorted, since the order of the cache changes from pass to pass
      (lsn-security, item 12 of its R11 on c86b4c7..987605c).
- [ ] The Keycloak images of the e2e test: the two digests of 2026-12-21 are untagged on quay.io/keycloak since the rebuild of
      2026-12-22 and may be garbage-collected. Mirror them to `quay.io/startx_lsn/e2e` (the user's go), or move to the
      rebuilds after the check of `org.opencontainers.image.revision` (dd1fb9d).

Moved from `v0.11` by the user's decision of 2026-12-13:

- [ ] B1-psa-2: `enforce=restricted`, the level of ADR-0023. Moved to `v0.12` (2026-12-13); it may come back
      into `v0.11` if the three forks are ready by its release candidate.
  - First, the chart forks of Docs, Drive and Messages meet `restricted` on every Deployment, StatefulSet,
    Job and CronJob: `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `seccompProfile:
    RuntimeDefault`, `capabilities.drop: [ALL]`. Each change is a chart change of its fork (ask lsn-main
    first), checked by the `warn` and `audit` labels of B1-psa, which list the gaps meanwhile.
  - The gaps, measured by lsn-operator on 2026-12-12 with `helm template` of the published charts of
    `2027.1.0-alpha.11` on plain Kubernetes at default values. Each workload below lacks all four settings,
    unless the line says otherwise; their `openshift` mode sets them, the Kubernetes default does not:
    - Drive (chart `1.2.0-startx.7`), all 7 workloads, container `drive`: Deployments `drive-backend`,
      `drive-backend-celery-default`, `drive-backend-celery-beat` and `drive-frontend`; Jobs
      `drive-backend-migrate`, `drive-backend-createsuperuser` and `drive-backend-configure-wopi`.
    - Messages (chart `0.1.0-startx.11`), 8 of 9: Deployments `messages-backend`, `messages-frontend`,
      `messages-worker-default`, `messages-worker-imports`, `messages-worker-reindex` and
      `messages-worker-beat` (container `beat` and init container `wait-for-migrations`); Jobs
      `messages-backend-migrate` (`migrate`) and `messages-backend-search-index` (`search-index`).
      `messages-pymta` lacks the seccomp profile only.
    - Docs (`6.1.1-startx.13`) and the file scanner (`0.6.0-startx.4`) comply.
    - The e2e fixtures of lsn-operator (`docs-checks`, `search-checks` and others) get a restricted
      context too.
  - Then the operator raises to `enforce=restricted` the namespaces whose label it set (its annotation),
    and new namespaces get `restricted` at once.
  - Test on kind: a `Suite` of Docs, Drive and Messages runs under `enforce=restricted` with no warning.
- [ ] B2: exposure (after A4).
  - `*.hosts`, `ingressAdmin`, `ingressMetrics`, `route.tls` and annotations are owned by the
    operator.
  - Hosts are under `allowedDomains`.
  - HSTS is set.
  - Annotations come from an allowlist.
- [ ] B4: placement under a platform guardrail (next to B2).
  - Today `spec.components.<c>.placement` lets the admin of a team set any toleration and any node
    selector, so its pods can land on tainted nodes (control plane, infra) or on nodes kept for
    another team. This was there before v0.11; the v0.11 release notes state it as a known residual.
  - The `SuitePlatform` gets `allowedTolerations` (key, operator, effect) and
    `allowedNodeSelectorKeys`: unset, they keep today's behaviour with a Warning condition, as
    `PlatformOpen` does; an empty list allows none. A placement outside them is refused with a
    condition, and nothing is applied for that component, as for the other guardrails of ADR-0028.
  - A toleration of the `node-role.kubernetes.io/control-plane` and `master` taints, or one with an
    empty key and `Exists` (it tolerates every taint), is refused whatever the platform allows.
  - Tests: the refusal of each case, the unset fields with their Warning, and the empty lists.
- [ ] B3 (after A1 and A2): the ValidatingAdmissionPolicies shipped in the bundle: the pod rules on objects with
      `managed-by=lsn-operator`; and `spec.suiteValues` and `spec.openshift` writable by the
      operator's ServiceAccount only.
- [ ] D1-override (first item of `v0.12`; user decision of 2026-12-18, reported by lsn-main: `v0.11` documents the residual and has no
      override): the cluster admin can exclude Suites from the gate that closes the HTTP port of Keycloak, when one team holds it for the
      whole platform (ADR-0030, point 7). The conditions of lsn-security:
  - It lives in the `SuitePlatform` spec, written by the cluster admin only: never a label, an annotation or anything in a namespace of a team.
  - It names Suites exactly, `namespace/name`, in a bounded list (16), with no pattern, checked by the CRD.
  - It is recorded in the status when HTTP is closed, one-way (a rule like the one of `identityTransport`), and visible in an event and in a
    condition `HTTPCloseForced` that names the Suites.
  - The excluded Suite gets a condition that says that its HTTP URL will stop working.
  - Tests: a team cannot set or clear it (a client that impersonates a team gets Forbidden on the spec and the status; a label or annotation
    of the same name changes nothing); the CRD refuses a pattern, a duplicate, a 17th item and a shortened record; an excluded Suite does
    not block and another does; the condition of the Suite. Cost, estimated: about 120 lines of code and 250 of tests, and a new round
    of lsn-security.
- [ ] D1-followups (`v0.12`, from the fourth review of lsn-security, none blocks `v0.11`): evidence that survives a status lost while HTTP
      is open and the platform is not detected as OpenShift (a second annotation on the Keycloak resource, put by the apply that follows a
      recorded `https`; the certificate is not evidence); IPv6 floor of `trustedProxies` raised to a /32; the identity-sync Secret of
      Messages in the effect gate (document it in `connections.md` with `ca.crt` in the row); the default realm name that collides across
      namespaces; the oidc Secret that holds a bundle of about 200 KB; the Keycloak resource that flaps when the CA ConfigMap goes missing
      before `https`; the Route proof taken in the same pass as the apply of the Route.
- [ ] D1-swarm-followups (`v0.12`, from the review swarm of 2026-12-19 on `f388db6`; none blocks `v0.11`, ids as in the findings of that review):
  - S-1 and C3 (the Route read back before the proof is recorded: re-encrypt to the Service with the applied CA, admitted for the host) are
    done in `v0.11`; what is left is the generation of the Route (the router writes none) and a Route that is admitted for another router.
  - `trustedProxies` (CRD and `wideEnough`): refuse any range that overlaps `::/96` or `::ffff:0:0/96`; `::/32` and `::/64` pass the floor of 32 bits
    for IPv6 and contain every IPv4-mapped address and the IPv4-compatible block (review of lsn-security, 2026-12-19). The inputs are the admin's
    and the kubelet's.
  - The probe of the Route and a tenant Route with the same host: with `routeAdmission.namespaceOwnership: InterNamespaceAllowed`, a Route of a
    tenant for the same host and a more specific path can still answer the probe path while the Route of the platform is admitted (availability
    only; the apps use the Service URL).
  - C4 and S-7: a "pending" marker, `status.identityTransport: http`, persisted before the first oidc Secret of a new Suite.
  - C1: the size and the fleet-wide roll of `ca.crt` (about 200 KB per Secret, up to four per Suite, every app rolls at once when the cluster CA
    bundle changes): measure the bundle at the SNO gate, stagger the rewrite with the turn of the Suites, read the ConfigMaps through the cache, and
    consider one CA ConfigMap per platform instead of a copy per Secret; a size guard with a clear condition.
  - C2: memoise `trustedProxies` (three GETs and an uncached LIST of Nodes at every pass, every 30 seconds while the port is open), and a predicate
    on the events of the Suites in the watch of the platform.
  - C5: read the oidc Secret once per pass (the values, the hash and `oidcSecretVersion` from one object). C6: one `freshTransport` per pass, none
    off OpenShift, and evict the cache entry of the Admin client of the previous URL.
  - S-3: a message of `IdentityReady` that names the redirect and says to give the final URL of an external Keycloak (documented in `upgrading.md`).
  - S-6: `HTTPCloseBlocked` names Suites of other teams (`namespace/name`) to whoever reads the `SuitePlatform`: name a count, or document it in ADR-0028.
  - F3: read the applied Keycloak resource back (`tlsSecret`, `hostname.strict`, `additionalOptions`) and refuse to record `https` when a field was
    pruned by an older CRD, with an envtest on a CRD without them; F4: keep the foreign entries of `additionalOptions`, or a bounded field of the spec.
  - F5: a reason `RouteNotAnswering` with the class of the cause, and a note that does not blame the router CA for a proxy or a DNS cause.
  - F8: the three conditions, their reasons and the event `RealmDeleteWaiting` in the tables of `troubleshooting.md` and `identity.md`, and a check
    that every `Condition*` and `Reason*` constant is named in `docs/user-guide`.
  - F9: remove `KeycloakRouteAnswers` in `removeTransportConditions`, with a test of the managed, external, managed round trip.
  - F10: test the status update of a `v0.10` binary against the CRD (stripped status).
  - F12: the status of ADR-0030 (accepted when the SNO gate has passed) and the wording of the rollouts that come after the first.
- [ ] Grist-infra-followup (`v0.12`, T5 of WP-0014): the PostgreSQL cluster of a Suite is one object, so while the role or the database of Grist is not
      ready, `InfrastructureReady` of the whole Suite is `False` and the apps that are not created yet wait (Valkey and bucket of Grist are told apart in
      `GristInfrastructureReady`, the cluster is not). Split what is Grist's in the readiness of the cluster, or give Grist a cluster of its own.
- [ ] D1-k8s: Keycloak over HTTPS inside the cluster on standard Kubernetes, with a certificate from the
      platform issuer; the same settings as D1-os.
- [ ] N2: egress NetworkPolicies per `Suite` namespace (point 6 of ADR-0025), beyond N2-min.
  - Plain Kubernetes NetworkPolicies have no audit mode: introduce it per `Suite` with a documented list of
    the outside services, and a way back.
  - The cloud metadata address is never allowed.
  - This replaces the egress task of WP-0010.

The tasks planned for `v0.12` from the start:

- [ ] B4: no takeover. Read the object before its first apply, and before deleting a Job; refuse
      (`AppConflict`) an object without the app label and its controller reference.
- [ ] B5: CRD validation.
  - Patterns and maximum lengths on `Hostname`, `Endpoint`, `SMTPRelay.Host` and `LoadBalancerIP`.
  - CEL limits on the size of `values` and `suiteValues`.
  - No `*` in the host of a redirect URI.
- [ ] N3: no SSRF through endpoints.
  - Refuse loopback, link-local and cluster ranges, and `.svc` names, unless the platform allows
    them.
  - Never copy a raw reply into a status.
  - No HTTP redirects.
- [ ] N4: on Kubernetes, a platform without `ingressNamespaceLabels` is refused, rather than open to
      every namespace.
- [ ] N5: ingress and egress NetworkPolicies for the operator namespace, in the bundle.
- [ ] D2: external endpoints `https` and `verify-full` by default.
  - `insecure: true` sets a Warning condition.
  - `rediss://` for Valkey.
  - `caSecretRef` per component.
  - No database connection Secret before its CA exists.
- [ ] D4: realms and clients.
  - Brute-force protection, password policy and refresh token rotation.
  - PKCE `S256` in the values of Docs and Drive.
  - The drift check covers `implicitFlowEnabled` and PKCE.
- [ ] D6: the `SALT_KEY` and `SECRET_KEY` Secrets carry the `Suite` label and are kept with its data
      on a `Retain` deletion; `SALT_KEY` in its list form.
- [ ] D7: a rotation procedure for every generated secret, triggered by an annotation, documented and
      tested on kind.
- [ ] D8: the smaller points.
  - `http://…:443` from Docs to yhub.
  - The Valkey hash keyed.
  - The orphaned role password of `cnpgClusterRef`.
  - The pod logs printed by the public CI.
- [ ] E3: the bundle by digest (`USE_IMAGE_DIGESTS=true`), and the `disconnected` annotation.
- [ ] E4: the metrics certificate: OpenShift service-ca, cert-manager elsewhere; no
      `insecureSkipVerify` in the ServiceMonitor. Also: the metrics scrapers are authorised without the
      operator holding the cluster-wide `subjectaccessreviews` and `tokenreviews` rights that
      `metrics_auth_role` gives it today, a residual stated in ADR-0028.
- [ ] E5: the ConfigMaps rule of the leader election role removed.
- [ ] E6: the cluster's trusted CA bundle injected (`inject-trusted-cabundle`); `proxy-aware` once
      tested.
- [ ] E7: the TLS profile of the cluster followed by the metrics server; a decision on FIPS.
- [ ] D5-pool: a pool of workers of its own for the checks of the services that a team names (decided by lsn-main, 2026-12-14; the
      probing time of a namespace and the floor on good answers are in `v0.11`). Today a pass of a Suite takes a worker of the four of
      the Suite controller for at most twelve seconds, so that enough namespaces at the limit of their time (24 at 600 seconds an hour,
      ADR-0024) still hold the four, and the others wait in the queue for the Suites ahead of them. A pool of its own for the probes
      keeps the other reconciles out of that queue, whatever the number of namespaces. It also closes the residual of the slow services
      that work (about 2 to 3 seconds a check, nine or more checks): a pass starts only the calls that fit, and the delay of the cuts grows past
      the minute of a good answer, so some checks never run. The fix is the pool and/or a delay that does not grow while a pass moves on.
- [ ] F2: the release-chain items of WP-0012, plus Dependabot for `gomod` and `docker`, and a
      vulnerability scan of the image (grype or trivy on the SBOM).
- [ ] F3: watch `gocloak`; replace it with a small client if it stays unmaintained.
- [ ] G: the SecNumCloud and ANSSI file.
  - A written threat model (ADR-0022 is its base).
  - `SECURITY.md` and private vulnerability reporting.
  - Structured events for the sensitive actions of the operator: bootstrap, upgrade, deletion.
  - The requirements on the cluster: etcd encryption, audit logs, network encryption (lsn-socle).
  - A penetration test before qualification.
- [ ] H-suite-owns-reach (`v0.11`, user decision of 2026-12-19 on P4 of the Grist T4 review, for ALL kinds): on an app that a `Suite`
      manages, the inputs that decide what the pods reach or who administers them come from the `Suite` only (connections, the replicas and
      workers, chart, release version, placement, admin fields); a standalone app keeps its own. The design note of lsn-assist and lsn-operator
      (P1 and P4) is the plan; it becomes ADR text with the code. It closes, in `v0.11`, the two items below, first written for `v0.12`:
  - A Secret of a managed Suite (label `app.kubernetes.io/managed-by` or the label of the `Suite`) is refused as a connection of an app that
    has no `Suite`, for Docs, Drive, Messages and the scanner. Grist has the rule from the start (T4, S4 of lsn-security). Without it, a
    namespace admin who can write a standalone app runs it with the database, S3 and Valkey credentials of the `Suite`.
  - A forged owner reference: the release source and the check of the connection Secrets trust `metav1.GetControllerOf` for Docs, Drive,
    Messages and the scanner, and the writer of an app resource can write a controller reference that names an existing `Suite` and its UID
    (the UID is readable on the `Suite`). Grist requires the `Suite` to enable it AND to control it by name and UID (T4, N2 of lsn-security);
    apply the same rule to the other kinds.
  - The review of lsn-security of 2026-12-20 (three reviewers) added: the delete of a disabled app holds for the object read only (UID
    and resource version); the Suite creates its apps and records the created UID over conflicts; `spec.values` of a Suite app may not
    replace a map of the Suite; the relay and `smtp.tlsSecurityLevel` of a Suite Messages come from the Suite; an app takes a
    `<name>-generated` Secret only when it controls it (or an admin names its UID); a standalone app may not take the name of a Suite
    app; the Suite takes over no Secret that it does not control. User decision of 2026-12-20 (P4 M1, asked by lsn-main): a standalone
    app runs only from a release entry with a list of allowed values (no standalone Messages in `v0.11`).
  - Release notes of `v0.11`: "Standalone apps (no `Suite`) run only from a suite release that lists their allowed values: Docs, Drive
    and the file scanner need `2027.1.0-alpha.13` or later, and a standalone Messages is no longer applied; run it in a `Suite`. List
    them before the upgrade (user guide, upgrading)."
  - Release notes of `v0.11`, the user decisions of 2026-12-20 asked directly by lsn-main: "Messages takes only the values of a list held by
    the operator (replicas, concurrency, resources, PodDisruptionBudgets, a few bounds), in the values of the Suite and in spec.values;
    anything else stops it until removed. Its technical domain is now a field, `spec.apps.messages.technicalDomain`: after the upgrade,
    move `config.technicalDomain` out of the values into that field (user guide, upgrading); until then Messages is refused and keeps
    running as it was. A Secret planted under
    a name that a Suite uses now shows as `Degraded`, reason `SecretNotControlled`. The restore of the salt key of Messages changes: a
    restored `<name>-generated` is taken only once a namespace admin sets two annotations, `lasuite.startx.fr/generated-for` on the
    Secret and `lasuite.startx.fr/adopt-generated` on the Messages; a Secret restored the `v0.10` way stops its Messages at the upgrade
    until both are set (user guide, backups of the databases). Docs, Drive and the file scanner never take a generated Secret that they
    do not control: delete it, and new keys are generated. A Docs, Drive or file scanner of a Suite on a release before alpha.13 takes the
    list of alpha.13, held by the operator, on the values of the Suite and on spec.values alike: a value off it stops the app; audit both
    before the upgrade (user guide, upgrading). Apps of v0.10 on
    these releases had no such limit: a value such as malwareDetection.fileScanner.jwtIssuer could reach the scanner and the secrets of
    the app. Known residual: the e2e test no longer proves the authentication of Messages to its relay (its sink has no STARTTLS, and the
    TLS level of the relay is not settable); the controller specs cover the credentials, and the lab gate (E9) must prove the
    authentication." (C-1 of lsn-security, accepted by lsn-main for `v0.11`.)
- [ ] H-standalone-messages (`v0.12`, user decision of 2026-12-20, asked directly by lsn-main): a standalone Messages stays refused in
      `v0.11`, even with the fixed list of the operator, which serves Suite-managed Messages only (standaloneRestricted looks at the list
      of the release). Reopen: let the operator's list serve a standalone Messages too, or carry a list for Messages in the releases.
- [ ] H-messages-mail-fields (`v0.12`, user decision of 2026-12-20, asked directly by lsn-main): `pymta.hostname` (the name in the SMTP
      greeting) and `smtp.tlsSecurityLevel` are not settable in `v0.11` (the list of Messages). Derive the greeting name from the MX name
      of the `Suite`, and decide whether the TLS level of the relay gets a field (a relay with a self-signed certificate).
- [ ] H-retain-marker (`v0.12`, L4 of reviewer B, review of p4-core fbe7acac): a Secret released with `Retain` is recognised by its label,
      which anyone who can create a Secret can forge, and the planted password is kept at the take back (Valkey proven, PostgreSQL roles and
      the admin and user Secrets of a dedicated OpenSearch by the same path). Controllers that make ownerless Secrets with user-chosen labels widen it (External Secrets `creationPolicy: Orphan`,
      Argo CD Applications, a team's Helm release). Mark the released Secrets with something no team can forge (an HMAC by `releaseInfra`
      with a key that the operator holds).
- [ ] H-ca-reads (`v0.12`, I2 of reviewer B, review of p4-core fbe7acac, older code): the CA Secret of CloudNativePG (`suite_infra.go`) and
      the CA of a dedicated OpenSearch (`opensearch.go`) are read by name without a check that the operator, or the operand, controls them,
      and become the CA that the apps trust. Check that the CloudNativePG `Cluster`, or the `OpenSearchCluster`, controls them (F5 of
      reviewer B, review of e630e6f5).
- [ ] H-values-secret (`v0.12`, F7 of reviewer B, review of e630e6f5): `writeValuesSecret` applies `<app>-values` by name with
      ForceOwnership and no check of its controller or UID: keys and annotations planted in a Secret of that name are kept. The values hold
      references, not secret values, except what the user typed. Apply it through the controller check of the Secrets of the `Suite`.
- [ ] H-planted-connection-effect (`v0.12`, I1 of reviewer B): `SecretNotControlled` stops the pass of the `Suite`, but an app that already
      runs for the current generation keeps rendering from the connection Secret that it reads by name, the planted one included. Make the
      app side check that the `Suite` controls each connection Secret that it reads.
- [ ] H-json-env-in-charts (`v0.12`, lsn-security reviewer A of e630e6f5, user decision of 2026-12-20 asked directly by lsn-main): the fork
      charts of Docs and Drive put `malwareDetection.fileScanner.jwtIssuer` raw inside the JSON of `MALWARE_DETECTION_PARAMETERS`, through
      `$(MALWARE_DETECTION_FILESCANNER_ISSUER)`, which Kubernetes expands: pass it, and every string embedded in a JSON variable, through
      `toJson`, never `$(VAR)` expansion inside JSON. Consider also refusing any user value that holds `$(` (env, command and args expand it).
- [ ] H-list-lows (`v0.12`, lows of the review of lsn-security of p4-core 5458afff): A-3, the `minAvailable` of the
      PodDisruptionBudgets of the file scanner in the list of alpha.13 has no upper bound (a value above the replicas blocks the drain of
      the nodes; a bound in the release or in the operator); a map or a string under a listed `resources` leaf is accepted (inert: the
      chart copies it with toYaml, the API server checks the quantity). B-N2, a Conflict of `dropAdoptGenerated` is reported as
      `ApplyFailed` with the raw message (a reason of its own). The Warning event of the values that a release drops names a value of
      the Suite at the key `spec.values` after `unprefixed` (cosmetic).
- [ ] H-list-lows-2 (`v0.12`, lows of the review of lsn-security of p4-followups 7629c43f): C-4, replicas inside list items
      leave `[{}]`, which the list then refuses (only outside lists are replicas dropped, not refused); C-6, stale comments of
      `NoValueAllowlist` (`common_types.go`, `app_reconciler.go`): every app now has a list; A-L2, the charts of Docs in alpha.1 to
      alpha.5 and of Drive in alpha.3 to alpha.5 that git history no longer holds were not checked against the built-in lists (they are
      served by digest); a step error other than `SecretNotControlled` sets `observedGeneration` with no condition; keys planted under
      another field manager name survive the applies of the Suite (they matter only to a reader of the whole Secret, envFrom).
- [ ] H-owned-kinds-takeover (`v0.12`, N3 of reviewer A, review of p4-core of 2026-12-20): the check that the `Suite` controls an object before
      it applies over it covers the Secrets only. The ConfigMap `<suite>-opensearch-ca`, the Valkey Service and StatefulSet, the
      NetworkPolicies and the CloudNativePG Cluster and Database are still taken with ForceOwnership when they have no controller. Writing them
      needs rights that the delegation roles do not grant. Extend the check to every kind that `applyOwned` writes (with the `Retain`
      exception for the kinds that `releaseInfra` releases).
- [ ] H-app-pass-load (`v0.12`, text of lsn-assist, asked by lsn-main, round 7 of grist-t4, M-A1 part 3): the app controllers start a pass on
      every update of an app, metadata included (`For()` has no predicate). A team member with patch on an app kind (grist-admin,
      suite-admin, the admin role of a kind) can start passes many times a second; each pass applies and lists. Since grist-t4 round 7 the
      status writes carry no optimistic lock, so correctness holds (no refusal or rollout window is lost), but the load remains, for every
      kind. Option: a predicate on `For()` that passes generation changes, plus the label and annotation changes the reconciler reads (if
      any), with a periodic resync kept. Check first that no reconcile path relies on a metadata-only event. Source: ADR-0031, third
      amendment of 2026-12-20, residual 14.
- [ ] H-app-object-padding (`v0.12`, text of lsn-assist, from lsn-security round 9 on grist-t4, reviewer A, SZ): a team can pad an app object
      (spec.values, spec.suiteValues, annotations, managedFields) up to the size limit of the API server, so that the operator's status
      writes that grow are refused. Since grist-t4 round 9 the operator withdraws a stale verdict with a write that only shrinks, and sends a
      VerdictNotStored event; but while the padding stays, the refusal itself is not in the status, and if even the withdrawal fails the status
      keeps the last verdict (ADR-0031 residual 15). Options: a size bound on spec.values and suiteValues in the CRDs (maxProperties or
      x-kubernetes-validations on the serialised size), a ValidatingAdmissionPolicy that bounds the annotations of the app kinds, or keep the
      verdict where the team cannot write (an object of the operator in another namespace). Applies to every app kind. Each pass also
      makes uncached GETs of the whole app object: 2 normally, up to 4 when a status write fails. A padded object therefore amplifies into
      API load; a size bound on the object bounds that too (lsn-security, round 10, review L4).
- [ ] H-grist-followups (`v0.12`, from the reviews of Grist T3 to T5 and of the charts, 2026-12-19; none blocks `v0.11` unless the line says so):
  - Open, for a later review: whether and how to contact the upstream project of the file scanner chart about the clamav entrypoint fixed
    on 2026-12-19 (ADR-0029, residual of the clamav entrypoint). The user decided on 2026-12-19: no contact with upstream for now. Never
    from a session.
  - The Messages generated Secret (`<name>-generated`) holds `salt-key`, the key of the encrypted fields of Messages (DKIM private keys,
    channel settings), and its controller is the Messages resource: a delete of that resource with the default cascade, or a database
    restore on a new or recreated Messages, makes the operator generate a new key and the encrypted fields cannot be read any more. The
    backups of ADR-0021 cover PostgreSQL only. User decision of 2026-12-19: documentation only in `v0.11` (back up the Secret with the
    database, restore it first without owner references, `--cascade=orphan`); in `v0.12` the keys that must outlive the app resource are not
    owned by it (a Secret held by the `Suite`, or no owner and kept on delete), with a test that deleting a Messages keeps `salt-key`.
  - Nits of the chart reviews of 2026-12-19, for a commit after the publication of the fixed charts: the `fail` messages of Docs, Drive and the
    scanner print the refused value (cut it, or print none, as Messages does); `dnsName` accepts dots, so a `fullnameOverride` with a dot passes
    the chart and fails at apply for a Service; `exav.extraEnv` refuses `|`, `&` and a backslash where they do no harm (over-strict); Messages
    `workers.*.concurrency` is not typed by the chart (from `v0.11` the operator types it, in its list of Messages); the fuzz script of the charts needs a single-quote payload and a report of a value that lands inside a
    larger string.
  - A generic check of the pod in the policy of the rendered workloads (ADR-0023), for every kind: `serviceAccountName`,
    `automountServiceAccountToken`, `shareProcessNamespace`, `hostNetwork`, `hostPID`, `hostIPC`, the volumes that the chart plans, no exec probe
    or lifecycle hook, no privileged container. It must keep the charts that set a service account on purpose, so it needs the allowlist of the
    chart: that is why it is not in `v0.11`.
  - Messages cannot carry `allowedValues` (`release.go`, until the technical domain is a field of the operator): its pass-throughs
    (`envVars`, `extraVolumes`, annotations, security contexts) stay open to a team in `v0.11`, which is documented in ADR-0029. The quoting
    and typing of its chart (the fix of 2026-12-19) closes the injection of a newline through a scalar, not the pass-throughs.
  - The shared PostgreSQL cluster holds the whole `Suite` when the role or the database of Grist is not ready (the cluster is one object):
    split the readiness of the role and the database from the cluster, as `GristInfrastructureReady` does for the bucket and the Valkey.
  - The fuzz script of the charts (`hack/`, with the overlay mode that turns every feature on and the cases of values that land in shell or
    in a configuration file) runs in the CI of the operator against the charts of the release, and a new chart digest does not enter a release
    entry unless it passes it.
  - ADR-0029 residual: the published releases `alpha.1` to `alpha.12` carry no `allowedValues` and keep the unquoted charts for ever (a published
    release never changes). A Suite is protected by an upgrade to a release for operator `0.11` or later, not by the operator alone: say it in
    `upgrading.md`.

## Done criteria

- Every task is done, or has a decision recorded here or in an ADR.
- On kind, without SCCs:
  - an app admin bound to `lsn-docs-admin` cannot get a privileged pod, a hostPath volume, another
    ServiceAccount, another image or another host;
  - two `Suite`s of one platform cannot read each other's data;
  - no credential crosses the network in clear.

## Upstream contribution

None.

## Notes

- Audit report: given to the user on 2026-12-12 (session lsn-security). Three read-only reviews,
  with the findings of the highest severity re-read in the code.
- Strong points kept as they are:
  - secrets generated with `crypto/rand`, and keyed hashes;
  - a hardened container: non-root, seccomp, capabilities dropped;
  - images signed with an SBOM;
  - `verify-full` for the managed databases;
  - `lookup` and DNS off in the Helm engine;
  - a fixed list of kinds, forced into the app namespace;
  - no `bind` or `escalate` in the RBAC of the operator.
