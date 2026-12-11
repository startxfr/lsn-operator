# WP-0005: Wave 1 apps: Docs, Drive, Messages, FileScanner

- Status: in progress (`v0.8` delivered in `v0.8.0`; the inbound mail of Messages stays `v0.9`)
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-10
- Target: `v0.7` (2026-12-18): Docs, Drive, Messages, `Suite` composition; `v0.8` (2027-01-08): FileScanner, NetworkPolicies; `v0.9` (2027-01-22): Messages inbound through a LoadBalancer, the `pymta` TLS restart, the relay and `technicalDomain`; `v0.12` (2027-03-05): the chart-engine follow-ups (lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md), [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0004](../adr/ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0008](../adr/ADR-0008-platforms-and-exposure.md),
  lsn-startx-context [ADR-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0014-deployment-waves-and-mvp.md),
  [WP-0004 to WP-0006](https://github.com/startxfr/lsn-startx-context/tree/main/docs/wp) (charts)
  and [WP-0008](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0008-mvp-integration-openshift.md) (MVP integration)

## Objective

One `Suite` deploys the wave 1 MVP on OCP 4.22 (SNO and compact) and on kind. This
reproduces the manual installation of lsn-startx-context WP-0008, which ends at capability
level I.

## Scope

- In:
  - the four app controllers and their values mapping;
  - cross-app links (Messages → Drive, file-scanner for Docs and Drive);
  - hostnames, Routes and Ingresses;
  - the Messages SMTP LoadBalancer, relay and mail domains;
  - `Suite.status.apps[]`;
  - deciding NetworkPolicies between `Suite` namespaces;
  - the dev and prod example of ADR-0010.
- Out: wave 2 apps, backups and restore (level III).

## Tasks

`v0.7` plan (approved by lsn-main on 2026-12-10; each step a reviewed series of commits
with CI green):

- [x] S0: [ADR-0017](../adr/ADR-0017-suite-composition.md) (Suite composition: owned
      fields, two values fields and their precedence, effective values, no adoption,
      disabled apps, `AppsReady`) and this breakdown.
- [x] S1: a generic app reconciler from the `Docs` controller (release, render, apply,
      inventory, prune, connection hash and roll, events), `Docs` its first user, with no
      change of behaviour: the Docs goldens stay as they are.
- [x] S2: `internal/apps/drive` and `internal/apps/messages`: `Values` and `Defaults` from
      the charts of `2027.1.0-alpha.4` (the `keycloak` preset, database sessions, silent
      login), the Celery broker on the durable Valkey (below), the Messages search Secret
      and `OPENSEARCH_INDEX_PREFIX`; golden renders for Kubernetes and OpenShift, with the
      draft entries of the next suite release in `testdata/release.yaml` (components and
      Job phases, which `2027.1.0-alpha.4` lacks for Drive and Messages). Drive's
      `AWS_S3_UPLOAD_ACL` stays the app default (below); Messages' `config.technicalDomain`
      comes with inbound mail in `v0.9`. Inbound mail (`pymta`, `mpa`) is off, an operator
      value, until `v0.9`.
- [x] S3: the `Drive` and `Messages` controllers on the generic reconciler. The `pymta`
      rollout annotation (below) moves to `v0.9` with inbound mail, since `pymta` is off.
      The Drive chart names its CronJobs `<name>-backend-<job>`: with the name `drive`
      (ADR-0017) the longest one is exactly the 52 characters a CronJob name may have, and
      a longer name fails at the apply. A chart fix (shorter or truncated names) is asked
      of lsn-assist.
- [x] S4: the composition of ADR-0017: the API (`spec.suiteValues`, `status.valuesSecret`,
      `AppsReady`, `AppConflict`), the `Suite` creating its app resources with field
      manager `suite`, the effective values Secret and the `ValuesOverridden` event,
      `Suite.status.apps[]`, and the cross-app wiring (below).
- [x] S5: identity follow-ups of [WP-0004](WP-0004-identity.md): the client settings
      compared in the 3-minute recheck, and the C5 record of `oidc_sid` (null or set).
- [x] S6: e2e on kind for a `Suite` with Docs, Drive and Messages: single sign-on and
      global logout across the three apps, a Drive upload, a Messages sign-in. First, the
      E2E CI split (approved by lsn-main on 2026-12-10): one job per `Ordered` container
      (a matrix), and the images pulled before the tests.
      Done (2026-12-10): the E2E matrix takes 16 min instead of 28; the identity
      container deploys the three apps on `2027.1.0-alpha.5`, signs in to Docs, then
      silently to Drive and Messages, uploads a file to Drive (the presigned PUT signs
      `x-amz-acl: private`, accepted by the test S3), signs out from another client, and
      the three apps answer 401 after the back-channel logout. No managed client setting
      is set back over four 3-minute rechecks. The ACL on a bucket with ACLs disabled
      (AWS) was confirmed at the gate: `private` is accepted (below).
- [x] S7: the `v0.7` gate: a suite release only if values must change; `v0.7.0-rc.1`; on
      the SNO lab, the `dev` `Suite`s `docs`, `drive` and `messages` recreated under the
      operator, not migrated, the hand-installed Drive and Messages removed (lab data loss
      accepted, user decision of 2026-12-10; a namespace deletion or `helm uninstall` that
      the guardrails refuse goes through the user), then `allinone` and `demo` under the
      operator too. The suite release is `2027.1.0-alpha.5`, with the Drive and Messages
      entries of `internal/apps/{drive,messages}/testdata/release.yaml` and
      `minOperatorVersion` `0.7.0`; the charts of `alpha.4` unless one needs a change
      (lsn-main, 2026-12-10). Gate checks include a Drive upload, which confirms the app
      default of `AWS_S3_UPLOAD_ACL` on the lab bucket. Inbound mail of the `dev` Messages
      stops until `v0.9` unless the user asks for it as an extra gate step.
  - [x] `v0.7.0-rc.1` (2026-12-10, lsn-main's OK): tag on `5f999fc` (CI 6/6, E2E run
        48560328502), Release run 48563587474, a pre-release with `install.yaml`,
        `catalog.yaml` and three SBOMs. Suite release `2027.1.0-alpha.5` (published by
        the suite-releases workflow, signature verified). Images, signed with cosign
        keyless (identity `release.yml` at `refs/tags/v0.7.0-rc.1`), verified with
        cosign v3:
        `lsn-operator@sha256:29ab348e0b872aece747ebf730229024062ca126b0016674b79b551aaef95a55`,
        `lsn-operator-bundle@sha256:dc6266245849843768d59dee4a9deca44656fec627871d14011206218a7ff8a6`,
        `lsn-operator-catalog@sha256:b6be639085172985e66ac532c5fa1486304c5f1847126efcb2acc10eed5e1e9d`.
        The SNO OLM upgrade and the gate are run by lsn-main and lsn-assist.
  - [x] The `v0.7` gate on the SNO lab passed with `v0.7.0-rc.1` on 2026-12-10
        (lsn-startx-context `environments/openshift/lasuite-dev/v0.7-gate.md`, 6bc8e22):
        - the hand Helm releases of Drive and Messages and the hand `Docs` removed in five
          namespaces on `v0.6.0`, and the dev `Suite`s trashed;
        - the OLM upgrade `v0.6.0` → `v0.7.0-rc.1` (InstallPlan `install-phrfv`);
        - five `Suite`s on `2027.1.0-alpha.5`: `docs`, `drive` and `messages` of `dev`
          recreated, `allinone` and `demo` moved in place. All are `Available` with
          `AppsReady=True`, their apps owned by the `Suite`, and their `<app>-values`
          Secrets present. The retained realms were found again, with no owner conflict;
        - a Drive upload to the AWS bucket with the ACL `private`: the PUT answered 200 and
          the item became ready, so `AWS_S3_UPLOAD_ACL=default` is not needed;
        - `DRIVE_BASE_URL` set on `allinone` and `demo`;
        - single sign-on and global logout on `allinone`, started from each of the three
          apps: each back-channel logout answered 204, then `/users/me` 401 for both
          sessions (C5 unchanged);
        - the mailboxes of `docs1` recreated.
        The user checked it in the browser and gave the go for `v0.7.0` (2026-12-10).
        After the gate, the user had the dev `Suite`s `docs`, `drive` and `messages`
        deleted: `allinone` (with the demo) is the lab reference from then on.
  - [x] `v0.7.0` (2026-12-10, the user's go confirmed by lsn-main): tag on `5512a85`
        (CI 6/6, E2E run 48569627978), Release run 48573135056, a release with
        `install.yaml`, `catalog.yaml` and three SBOMs. Images, signed with cosign keyless
        (identity `release.yml` at `refs/tags/v0.7.0`), verified with cosign v3:
        `lsn-operator@sha256:7f4dc8d7da13e36c5fdb2e6c712a84ac057d96656675948c158d23aa00ab7ecc`,
        `lsn-operator-bundle@sha256:0e9d3151b6e2ae3333747f26835e34b6118941ea415b8b9c33373e09d67ce06d`,
        `lsn-operator-catalog@sha256:f0e279bc6d1734780f4af99b4c603b0cecdff4becfba129dfbbede23f91ba630`.
        The SNO OLM upgrade from `v0.7.0-rc.1` and the promotion of `main` are lsn-main's.
  - [x] `v0.7.0` on the SNO lab (2026-12-10, lsn-assist's read-only checks): InstallPlan
        `install-mrfrh`, CSV `lsn-operator.v0.7.0` `Succeeded`, replaces `v0.7.0-rc.1`;
        the manager pod on `v0.7.0` with no restart and no error in its first 10 minutes;
        `allinone` and the demo `Available` with `AppsReady` on `2027.1.0-alpha.5`; no
        app pod rolled by the upgrade and no restart of the managed Keycloak; the global
        logout on `allinone` (back-channel 204, then 401 on the three apps for both
        sessions, C5 unchanged) and a Drive upload with the ACL `private` again. `main`
        promoted by lsn-main (`aaf9a0d`).

`v0.8` plan (2027-01-08; approved by lsn-main on 2026-12-10, scope decided by the user the
same day; [ADR-0018](../adr/ADR-0018-filescanner-in-a-suite.md) and
[ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md); from lsn-assist's study,
lsn-startx-context `docs/analysis/v0.8-filescanner-and-networkpolicies.md`). Each step a
reviewed series of commits with CI green, sent to lsn-main before the next:

- [x] v0.8 S0: ADR-0018 (FileScanner in a `Suite`), ADR-0019 (NetworkPolicies of a
      `Suite`), this breakdown, and an e2e container that checks that the kind CNI
      enforces NetworkPolicy (kind cannot run on the workstation: rootless podman without
      `Delegate=yes`, so the check runs in CI).
      Done: 2f8f51d (ADR-0018, ADR-0019, the plan), f2ddbab and 8d1266c (the CNI check); in `v0.8.0`.
- [x] v0.8 S1 (lsn-assist, in the forks; reviewed by lsn-operator and lsn-main): the
      django-lasuite webhook route in `lsn-drive`, close to upstream #818, and in
      `lsn-docs`, with tests; new STARTX images; the Drive and Docs charts build
      `MALWARE_DETECTION_PARAMETERS` from a Secret with `$(VAR)` expansion; the fork
      `lsn-file-scanner` (created by the user) with the OpenShift fixes in its chart, its
      chart on Quay; clamd under a random user checked on the SNO. In parallel with S2 to
      S4.
      Done by lsn-assist in the forks (lsn-drive `36132bf9`, lsn-docs `e8af356e2`, lsn-file-scanner chart `0.6.0-startx.4`); clamd under a random user seen at the `v0.8` gate; in `v0.8.0`.
- [x] v0.8 S2: `internal/apps/filescanner` (values the operator owns, defaults, the
      components `app`, `worker` and `clamav`, the broker on the durable Valkey, the
      bundled Redis off), golden renders for Kubernetes and OpenShift, and the
      `FileScanner` controller on the generic reconciler.
      Done: 86a4cde and 584ef50; in `v0.8.0`.
- [x] v0.8 S3: the `Suite` creates `filescanner`; the keys Secret
      `<suite>-filescanner-keys`; the scanner URL, issuer, seed and webhook URL in the
      `apps` Secrets of Docs and Drive; their switch to `FileScannerBackend` once the
      scanner is `Available`, Dummy otherwise; `status.apps`.
      Done: 1a4bcb1; in `v0.8.0`.
- [x] v0.8 S4: the NetworkPolicies of ADR-0019: the `Suite` namespace policies derived from
      the rendered Routes, Ingresses and Services, the media proxy 8081 rule, the
      CloudNativePG operator; `Keycloak.spec.networkPolicy.http`; the OpenSearch policy;
      `SuitePlatform.spec.network.policies`; envtest specs.
      Done: ffd5a32, 3749d27 and 5fb8a82, the router ports fixed in 34e97fa; in `v0.8.0`.
- [x] v0.8 S5: e2e on kind (the policy part in 7865f71 and b017d16; its probe matrix found
      that `router-<service>` opened every port of the Service, so another namespace
      reached the media proxy 8081; fixed before release in 34e97fa, for the `v0.8`
      release notes as a fix, not a known issue): a clean file uploaded to Drive (and Docs) becomes ready and the
      EICAR test file is refused; a probe matrix of the policies, its refused rows
      included (another namespace to `<suite>-postgresql-rw:5432`, `docs-backend` to the
      media proxy 8081); the single sign-on and logout spec stays green under the policies.
      Done: 7865f71, b017d16, 11531d3, f7ba34b and the dumps f00abc6 and bc091f4; green on 9ad5e50 and every later release head; in `v0.8.0`.
- [x] Suite release `2027.1.0-alpha.8` pins file-scanner chart `0.6.0-startx.4`
      (lsn-assist), before `v0.8.0-rc.1` (lsn-main decision of 2026-12-10): `MAX_URL_SIZE`
      2147483645 by default (the alpha.7 override is gone), a chart test that starts the image, and clamd `AlertExceedsMax yes` with `MaxScanTime` 270 s. A
      security behaviour change for its release notes: a scan that hits a clamd limit (time,
      size, recursion, files, ratio) is reported partial, no longer clean, so Drive marks the
      item suspicious and Docs removes the attachment, a deep or very large archive included.
      Raising `MaxScanTime` in a release means raising `CLAMAV_TIMEOUT` and
      `WORKER_SCAN_TIME_LIMIT` with it.
- [x] v0.8 S6: the suite release `2027.1.0-alpha.8` (pins from lsn-assist; alpha.6 has a scanner that does not start, alpha.7 reports a file over a clamd limit as clean), `v0.8.0-rc.1`;
      the gate on the SNO lab, on `allinone` then the demo: the baseline traces, the
      policies, the probe matrix, EICAR refused, single sign-on and global logout (the
      back-channel hairpin through the router), a Drive upload; then `v0.8.0` on the
      user's go.

Items:

- [x] `v0.7`: map `Suite.spec.apps.*` and connection Secrets to each chart's values (Docs,
      Drive, Messages; file-scanner with FileScanner in `v0.8`).
- [x] `v0.7`: Celery broker on the durable Valkey (ADR-0015 amendment): Drive's
      `DJANGO_CELERY_BROKER_URL` from `durableCache`; for Messages,
      `celery.broker.existingSecret: <suite>-messages-durable-cache` (`urlKey` `url`), the
      option added in the `lsn-messages` fork (95aa3a55, chart `0.1.0-startx.3`, relayed by
      lsn-main on 2026-12-09). `redis.existingSecret` stays the cache and sessions; unset,
      the broker falls back to the redis URL.
- [ ] `v0.9` (moved from `v0.7`: `pymta` is off until inbound mail): Messages: restart `pymta` when its TLS certificate is renewed. The chart
      does it with a `lookup` of the certificate Secret, which is empty when the operator
      renders the chart without cluster access; the operator must set the rollout
      annotation itself (a hash of the Secret) or rely on a reloader. Reported by
      lsn-assist on 2026-12-09.
- [x] Cross-app wiring: `DRIVE_BASE_URL` for Messages (done in `v0.7`, from the Secret
      `<suite>-messages-apps`); the file-scanner endpoint and JWT keys for Docs and Drive
      with FileScanner in `v0.8`.
      Done: `DRIVE_BASE_URL` in `v0.7.0` (a22724d), the file-scanner keys in `v0.8.0` (1a4bcb1), and the Drive picker values in `v0.8.1` (58c6924).
- [x] Drive upload ACL: with ACLs disabled on the bucket (the AWS default), Drive needs
      `AWS_S3_UPLOAD_ACL=default`; its default `private` adds an `x-amz-acl` header to the
      presigned PUTs. An app setting, not an S3 component setting. Reported by lsn-assist on
      2026-12-08, to confirm at the first Drive upload test on the SNO.
      Closed at the `v0.7` gate (2026-12-10): the presigned PUT with `private` answered 200
      on the AWS lab bucket and the item became ready; the default stays.
- [ ] Exposure: Routes on OpenShift (verify `spec.tls.externalCertificate` on 4.22), Ingress on kind.
- [ ] `v0.12` (user decisions of 2026-12-10, then ADR-0023): chart engine follow-ups, moved from
      [WP-0002](WP-0002-chart-engine-and-suite-releases.md) on 2026-12-09:
  - [ ] apply `spec.chart` overrides (today reported as `Supported=False`, reason
        `ChartOverride`, and the release chart is used);
  - [ ] HTTP chart repositories, for a `spec.chart` override (the release schema accepts
        `oci://` only);
  - [ ] watches on Routes and Prometheus monitors, so that their drift is corrected at
        once (today the 10-minute resync corrects it);
  - [ ] merge the extra volumes of `spec.values` with the ones the operator sets (the
        database CA, ADR-0015 amendment; in `v0.7` only if Drive or Messages need it): today, when a database has a CA, user
        `backend.extraVolumes` and `yhub.extraVolumes` are dropped and reported as
        `ValuesConflict` (accepted for `v0.4`, lsn-main 2026-12-09). The CA stays in the
        ConfigMap `<app>-database-ca` even once the charts accept secret volumes in their
        Jobs: it is public, and no secret material goes into a volume.
- [ ] `v0.9`: e2e on kind of Messages mail, the kind half of the end-to-end test of
      lsn-startx-context WP-0006: outbound mail and rspamd (`mpa`), with inbound mail.
      Not in the `v0.7` S6 e2e, which covers the Messages sign-in only: `pymta` and `mpa`
      are off until `v0.9` (lsn-operator, 2026-12-10).
- [ ] `v0.9`: Messages: LoadBalancer Service from the platform settings, `externalTrafficPolicy: Local`, relay Secret, `config.technicalDomain`.
      With the NetworkPolicies of [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md),
      a LoadBalancer Service is not behind a Route, so the default deny drops the inbound
      SMTP: add a `<suite>-loadbalancer-<service>` policy that lets every source in on the
      ports of the LoadBalancer Services of the Suite (lsn-main, 2026-12-10).
- [ ] `v0.9` (moved from [WP-0003](WP-0003-infrastructure-components.md) on 2026-12-10):
      the LoadBalancer check, with the LoadBalancer Service of Messages, the only one that
      needs it, by the address that the Service gets, which is the only reliable signal
      (no API tells that a cluster has a LoadBalancer implementation).
- [ ] `v0.9`: scanner availability ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)):
      the PodDisruptionBudgets of the scanner API and worker on, two worker replicas by
      default, and the ClamAV replicas as a size setting of the `FileScanner` (default 1);
      the ClamAV Deployment never recreated.
- [ ] `v0.9`: a documented re-scan of the Drive items left `SUSPICIOUS` by a scanner outage
      (error 9100 or 5000), as a Job if it stays simple ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)).
- [x] `v0.9`: the suite release pins docs-backend `6.1.1-startx.3` once it is published: Docs
      keeps a file without a verdict instead of deleting it, and has the command
      `rescan_unknown_attachments` (lsn-docs patch 0003 by lsn-assist, lsn-startx-context
      ADR-0025).
      Done early, in suite release `2027.1.0-alpha.9` (b512d1c, 2026-12-11), on the lab with operator `v0.8.1`.
- [ ] `v0.9`: run `rescan_unknown_attachments` every 15 to 30 minutes, as a CronJob of the Docs
      chart (lsn-docs fork) or a Job of the operator, with the Drive re-scan next to it
      ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)).
- [ ] `v0.9` gate: a scanner outage test (the F7 of the `v0.8` gate, never run): stop the
      scanner through the `Suite` values (the operator reverts a manual scale), once shorter
      and once longer than the retries (about 2.5 min), and check that a Drive item ends ready
      or suspicious then ready after the re-scan, and that a Docs attachment is kept
      ("Analyzing the file") then ready after `rescan_unknown_attachments`. Not proven on a
      cluster yet: the Docs patch has only its own tests (lsn-assist, 2026-12-11).
- [ ] `v0.9`: the user guide (file scanning) says what a user sees after a scanner outage:
      Docs shows "Analyzing the file" until the re-scan, and Drive items stay suspicious until
      theirs.
- [x] `v0.8`: decide and implement NetworkPolicies for `Suite` namespaces. Decided in
      [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md) (2026-12-10), implemented in
      the `v0.8` steps above.
      Inputs so far (relayed by lsn-main, 2026-12-09):
  - Docs: port 8081 (`internal`) of `<fullname>-media-proxy` only from the yhub and
    y-provider pods (WP-0002 notes).
  - Messages (lsn-messages `devel`, context WP-0006): pymta calls the backend Service over
    plain HTTP on `/api/v1.0/mta/` and `/api/v1.0/inbound/mta/`, which are exempt from
    `SECURE_SSL_REDIRECT`, with a signed short-lived JWT. Allow `backend:80` ingress only
    from the pymta, frontend and router pods, and from the internal doors where they
    exist.
      Done: decided in ADR-0019, implemented in S4 and S5 above, released in `v0.8.0` and enforced by OVN-Kubernetes at the `v0.8` gate.
- [ ] Run the lsn-startx-context WP-0008 scenario (single login, Drive attachment in
      Messages, EICAR rejected) on SNO and on a compact cluster.
- [ ] Run two `Suite`s (dev and prod) on tainted node pools of one cluster.

## Done criteria

- The scenario of lsn-startx-context [WP-0008](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0008-mvp-integration-openshift.md)
  passes when driven only by `SuitePlatform` and `Suite` resources.
- The dev and prod `Suite`s run on their own nodes, each with its own Keycloak and
  OpenSearch.

## Upstream contribution

None directly. Chart changes go through lsn-startx-context WP-0004 to WP-0006.
