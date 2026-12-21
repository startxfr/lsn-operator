# WP-0012: Security review follow-ups

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-12 · Updated: 2026-12-12
- Target: `v0.11`, after the four findings fixed for `v0.10.0` (see lsn-startx-context
  [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)
  for the dates)
- Related: [ADR-0021](../adr/ADR-0021-upgrade-gate-and-backup-before-upgrade.md),
  [WP-0006](WP-0006-olm-packaging-and-publication.md) (release chain)

## Objective

The findings of the security review of `v0.10` (session lsn-security, 2026-12-12) that are not
fixed in `v0.10.0` are fixed or decided, with an ADR for the operator RBAC.

## Scope

- In: the findings below.
- Out: the findings fixed in `v0.10`: O1 to O3 (actions pinned, no persisted token, checksums
  of downloaded tools), C1b (service account token Secrets), C3 (the Suite owns the release
  source of its apps, `plainHTTP` behind `--allow-plain-http-registries`), C4 (the backup gate
  decided from `status.upgrade`), C7 (the LoadBalancer policy of the inbound SMTP Service only).
- The security audit of 2026-12-12 adds [WP-0013](WP-0013-security-audit-hardening-plan.md): the items
  below stay tracked here, WP-0013 gives their release where it schedules them.

## Order of `v0.11` (user decisions of 2026-12-13)

- In `v0.11`: C5 (done), the small items below, WP-0013 A1 to A4 with B6 and W1 (one access-model ADR), B1, N1, D3, D5 (one
  bucket per `Suite` for the backups), D1 for OpenShift only (service-serving certificate on the Keycloak Service, HTTPS
  8443 with that CA for the operator and the apps, `httpEnabled` off), N2 as one egress NetworkPolicy per `Suite`
  namespace that allows everything except `169.254.169.254/32` (and `fd00:ec2::254/128` where there is IPv6), and the
  operator side of ProConnect (WP-0008) against a stand-in provider.
- Moved to `v0.12`: B2, B3, B1-psa-2 (it follows in `v0.11` only if the chart forks are ready by the release candidate),
  the Kubernetes half of D1, the full egress design of N2.

## Tasks

- [ ] Candidate for `v0.12` (lsn-main, 2026-12-13): a `Suite` with `deletionPolicy: Delete` leaves the Secret `docs-jwt-keys`, which
      the Job of the Docs chart makes at run time, so it has no owner and is in no inventory. The user guide says so. To make
      `Delete` exact, the operator would label the Secret it finds after the `pre` phase and delete it with the `Docs` under
      `Delete` (and keep it under `Retain`): a rule where the operator deletes a Secret it did not create, so it needs a
      decision. Only Docs does this today (the charts of Drive, Messages and the file scanner create no Secret at run time).

- [x] First, O6 (decided by lsn-main, 2026-12-12; [ADR-0026](../adr/ADR-0026-suite-releases-published-from-main-only.md)): suite releases are published from `main` only, with the
      signing identity `refs/heads/main`; `devel` may publish only to a separate development repository
      that the operator does not trust by default. It comes before the digest pin and the signature
      check. An ADR proposes how the e2e still runs on a new release before it is published (for
      example a CI-only development repository).
  - Done in ADR-0026: the workflow publishes from `main` only and `devel` validates; no development
    repository (the e2e pushes a new release into the kind registry instead). The two points below stay
    open and are done with C5.
  - Before the operator verifies signatures pinned to `refs/heads/main`, every suite release still
    in use (today `2027.1.0-alpha.11`) is published again from `main`, as a new version whose
    `upgradeFrom` lists the one signed from `devel`, so that no `Suite` stops at the operator upgrade.
    There is no list of accepted `devel` digests.
  - When the `Suite`s move matters (lsn-security): the republished version helps only if every `Suite`
    moves to it before the operator that enforces the signature is installed. Today the operator reads
    the current release too: each app resource fetches the release of its own `spec.version` at every
    reconcile after a restart (`app_reconciler.go`, `release()` and its in-memory cache), and the gate
    fetches the target only, and nothing when every app already runs it (`gateVersion`). An
    enforcing operator would therefore refuse `alpha.11` for the apps of a `Suite` that still runs it.
    Either the upgrade guide says "move every `Suite` to the republished release, then upgrade the
    operator", or the apps stop fetching the release they run (the digest recorded in the `Suite`
    status, C5, would let them apply it without a new fetch). The ADR decides.
  - User task before C5 (lsn-security F-O6-1): the `suite-releases` environment of the repository with a
    dedicated Quay robot (write on `startx_lsn/releases/suite` only), its token as the secret of that
    environment with the deployment branch rule "main only", and the write on `releases/suite` removed from
    the robot of `release.yml` and the other workflows. Steps in ADR-0026. Until then a `devel` pusher
    can replace the content under a published tag with the repository secret.
  - User task with it (lsn-security, on the check of `release.yml`): that check catches a mistake, not an
    attack, because the workflow that runs is the `release.yml` of the tagged commit; someone who can
    push `devel` can tag a commit whose workflow has no check and still get a valid keyless signature
    `release.yml@refs/tags/vX`. The controls are the user's: a GitHub ruleset that lets only an admin
    create or move `v*` tags; an environment `release` that holds the Quay robot of the operator images,
    with a deployment rule limited to `v*` tags (the release job already names it, `environment:
    release`).
  - Not needed with ADR-0026: no development repository exists. If one is created later, it is trusted
    only under an explicit operator flag, off by default.
- [ ] ADR on the RBAC of the operator, then its change (C1a): today the operator holds create,
      update and delete on Secrets, ServiceAccounts, ConfigMaps, Services, Deployments and
      StatefulSets in every namespace. Direction: cluster-wide reads and the CRDs only, and the
      write verbs in a `lsn-operator-tenant` ClusterRole bound by a RoleBinding in each managed
      namespace (created at onboarding of a `SuitePlatform` or a `Suite`).
  - Say in it that no role may ever grant update on `suites/status`: the record `status.upgrade` of
    the backup gate (C4) is safe only because the generated editor, admin and viewer roles give `get`
    only, so that only the operator writes it.
  - Taken over by ADR-0022 and WP-0013 A1.
- [ ] Cache of the manager (C2): `cache.ByObject` for Secrets with the managed-by label selector,
      user-named Secrets read through the API reader, metadata only for the connections watch.
  - Tracked here; WP-0013 schedules it for `v0.11` (task A3).
- [x] Release by digest (C5): resolve the tag once, record the digest in the `Suite` status, pass
      it to the apps and fetch by digest, so that what the gate checked is what the apps apply.
      Verify the cosign signature with the identity pinned to `suite-releases.yml@refs/heads/main`.
  - Also accept `version@sha256:<digest>` in `Suite.spec.version` and in the release setting of the
    platform, so that GitOps can pin a release by digest before any signature check exists.
  - Order (lsn-security, from its review of the registry): publish the suite releases from `main` only
    and send `devel` to a separate development repository (O6), then the digest pin, then the
    verification with sigstore-go. Today `2027.1.0-alpha.11` is signed with the identity
    `suite-releases.yml@refs/heads/devel`, so anyone who can push `devel` can produce a validly signed
    release, and a pinned identity is worth little until publishing is from `main` only
    (lsn-startx-context ADR-0027, rule 5).
  - Tracked here; WP-0013 schedules it for `v0.11` (task F1).
  - **Done in `devel` on 2026-12-13.** Step 1, the digest pin: `b1a6405`, `809e0c2`, then the fixes of the reviews `52762cf`,
    `ed44882`, `9b052eb` and `8dc83b7`. Step 2, the signature: `58f4d06`, `48a23c3`, `849f4ea`, `0668d71` (`make
    verify-release`), `b1199ca`, `2b0e52c` (30 s time bound); the e2e against the real registry, `c8fde7f` and `0eddd10`.
    `2027.1.0-alpha.12` was published from `main` (run 49067376663, manifest `sha256:84228c2836cc…249fff8`) and verified by
    lsn-security and by `make verify-release`. CI is green on `0eddd10`, and both specs of the signature e2e passed on kind
    against quay.io: alpha.11 refused with `SignatureInvalid`, alpha.12 accepted.
  - **Left before `v0.11.0` is tagged:** the order with the chart `cluster-lasuite` (below, the chart's to keep); in the
    release prep, `make refresh-trusted-root`, and the notes of `v0.11.0` that tell users to move every `Suite` to
    `2027.1.0-alpha.12` before they upgrade the operator (the upgrade guide has it). The GitHub and Quay steps of ADR-0026
    (dedicated robot, environments, tag ruleset) are the user's and do not block this item.
  - Design: [ADR-0027](../adr/ADR-0027-suite-releases-pinned-by-digest-and-verified.md) (accepted by the user, 2026-12-12): the digest pin first, then
    the signature check with `sigstore-go`; `2027.1.0-alpha.12` (alpha.11 published again from `main`) is in `devel`.
  - Before `v0.11.0` is tagged (conditions of lsn-security on step 2, release prep and gate): (1) an e2e on kind against the
    real registry proves the enforcement: `2027.1.0-alpha.11` is refused with `SignatureMissing` or `SignatureInvalid`,
    `2027.1.0-alpha.12` is accepted (it runs once alpha.12 is published from `main`; `make verify-release` checks it
    by hand); (2) the order with the chart `cluster-lasuite`. Its Subscription is on Automatic, but it pins the
    CatalogSource image by digest (version 21.3.473: the catalog of `v0.10.0`), so a `v0.11` operator reaches a cluster only
    when a new chart version changes that digest, and when the cluster takes it. The order is the chart's to keep (helm-hachley,
    2026-12-13): alpha.12 published and verified; a chart version whose default `Suite` uses `2027.1.0-alpha.12`; later a
    chart version with the `v0.11` catalog digest, whose README tells users to move their `Suite`s from alpha.11 to alpha.12
    first.
  - A time bound around the reading of a release (lsn-security's nit on step 2): done, `release.FetchTimeout` (30 s) covers the
    manifest, the layer, the referrers and the bundles of one release, so that a registry that hangs cannot hold a reconcile worker.
  - Step 1 (the digest pin) is in `devel`: `spec.version` accepts `version@sha256:`, the `Suite` records `status.releaseDigests`,
    its apps fetch that digest, a standalone app records its own; the signature check (step 2) is next.
- [x] The operator image by digest (F-REL-1, lsn-security, on `v0.10.0`): the CSV of the bundle names
      `quay.io/startx_lsn/lsn-operator:v0.10.0` by tag, in the Deployment of the manager and in
      `relatedImages`, so OLM pulls the manager by tag, and a tag can be moved. Right after C5:
  - At release, the bundle uses digests: `USE_IMAGE_DIGESTS=true`, or a rewrite to `@sha256:` before the bundle is built
    and signed (the image is built and pushed first, so its digest is known), and the catalog names the bundle by digest.
  - A CI check refuses a tag in the images of the CSV (the bundle step of `release.yml` and the OLM job).
  - `oc-mirror` needs the digests too (disconnected installs: WP-0006). WP-0013 E3 is the same item.
  - Done in `devel` for the next release: `make check-bundle-digests`, `IMG` set to the pushed image by digest
    in `release.yml`, `hack/pin-bundles.sh` for the catalog (the template names past bundles by digest, checked against the
    signature of their own tag; the script pins only the bundle pushed in the same job), and the same path run on a local
    registry by the OLM CI job.
    Checked locally on `v0.10.0`: a `make bundle` with the digest of the manager gives the digest in the Deployment, `relatedImages`
    and `containerImage`, and a tag is refused. It applies from the release after `v0.10.0`.
- [ ] `https` for the backup endpoint (C6): refuse `http://` in the backup settings of a
      `SuitePlatform`, unless an explicit flag allows it; support a CA for the endpoint.
- [ ] The `secure` TLS level of the relay of Messages (C8): the operator default must win over the
      release values, or a Warning event says when the level is lower while credentials are set.
- [ ] A comment and a test so that no default of the operator relies on an empty map protecting its
      path from user keys (C9, since `abb6b9d`).
- [ ] To look at: a `Suite` of any namespace may name any `SuitePlatform` and receive copies of its
      default external credentials and a realm in the shared Keycloak (`spec.allowedNamespaces` or a
      namespace selector on the platform); a `SuitePlatform` may adopt any namespace without the
      platform label, `kube-system` and `openshift-*` included (refuse system namespaces).
  - Covered by ADR-0022 and WP-0013 A4.
- [x] Candidate (lsn-main, 2026-12-12): read `--allow-plain-http-registries` also from an environment variable,
      which a `Subscription` `config.env` can set, so that the flag can be set under OLM. Not needed for the lab.
  - Done: `LSN_ALLOW_PLAIN_HTTP_REGISTRIES` sets the default of the flag.
- [x] Say it when the Pod Security label waits too long (lsn-security, on feec008): if the platform detection stays
      empty for about 5 minutes, a condition or a Warning event on the `Suite` ("Pod Security label waiting for the
      platform detection"). Otherwise a broken detection on Kubernetes silently leaves the namespace without its
      second line.
  - Done: a Warning event `PodSecurityPending` once the Suite is older than five minutes and the platform is still not detected.
- [x] The e2e fixtures that are pulled anonymously from docker.io (the S3 test service `pgsty/silo` and `pgsty/mc`, and
      others) hit the Docker Hub rate limit (a 429 failed the `identity` job on `ad7f671`, not our code), and will
      more as we push more. Mirror them by digest to `quay.io/startx_lsn` or another registry with no anonymous limit
      (lsn-main, 2026-12-12); the user does the Quay side.
  - Prepared (feat/netpol-n1-n2): the list of the five images with their digests, `hack/e2e-fixtures.tsv`; `hack/mirror-e2e-fixtures.sh` for the person who owns the Quay side (dry run by default, `--go` copies every platform with the same digest and checks it anonymously; it never reads a credential); `hack/check-e2e-fixtures.sh`, offline, which fails when a docker.io image of the tests or of the workflows is not in the list or has no digest. The two references that had none (the registry of the e2e and the service container of the OLM job) are now pinned by digest. **Done 2026-12-13**: the user ran the mirror (`hack/mirror-e2e-fixtures.sh --go`) after creating the five repositories as public on Quay; lsn-main and lsn-assist read each one anonymously (`skopeo inspect --no-creds`): the digest of every mirror is the one of its source. The tests (`identity_test.go`, `opensearch_test.go`), the test data (`s3.yaml`, `backup/bucket.yaml`, `docs/checks-job.yaml`) and the OLM workflow now pull `quay.io/startx_lsn/e2e/...`, with the same digests, and `hack/check-e2e-fixtures.sh` fails on any `docker.io` image of the tests or the workflows and on a mirror reference that is not in the list or lacks its digest. Not covered: `docker.io/valkey/valkey` in `config/manager/manager.yaml` is a product default, not a test fixture: a decision for the operator, not for this task.
  - Follow-ups (review of 39819d2, none blocks `v0.11`): `kindest/node` and `registry:3.1.3` of `environments/kind/versions.yaml` of `lsn-startx-context` are still pulled from Docker Hub (the registry by tag only): pin the registry by digest now (done in `lsn-startx-context`), and mirror both like the fixtures (a user run); the checker `hack/check-e2e-fixtures.sh` matched a file and a digest, not each reference with its digest. **Done (`feat/fixtures-checker`)**: it now reads each reference on its own (a Go string cut by `" +` is joined first) and fails on a second reference by tag alone or with a wrong digest next to a good one, on an image with no registry host (implicit Docker Hub: a YAML `image:` or a Go `...Image` constant), on `docker.io` in `hack/`, and on a mirror reference that is not the tag and digest of the list; `hack/check-e2e-fixtures-test.sh` checks the checker on small trees (30 cases: each way of naming an image with no host, the list itself, a non-UTF-8 file, each failure with its exit code 1 and its reason) and runs in `make check-e2e-fixtures` and the lint workflow. Still to do: mirror `kindest/node` and `registry` (a user run).
- [ ] A platform reports `ProviderAvailable=False` (`ProviderMissing`) for the kinds of component that its spec does not
      list, because the check runs on the defaults filled in: `objectStorage` (managed object storage is not
      implemented) and `opensearch` (no operator) on a platform that has neither. Seen on the OKD trial of 2026-12-12.
      It blocks nothing, but it misleads. Check only the kinds that the platform lists, or that a Suite needs.
- [ ] To look at (asked by lsn-security for lsn-socle): an optional S3 Secret per app
      (`spec.apps.<app>.s3SecretRef`, falling back to the one of the `Suite`), so that one key per
      bucket can be issued: today one Secret gives every app the keys to every app's bucket.
  - Part of ADR-0024 (per-`Suite` isolation of external data), WP-0013 D5.
- [ ] An allowlist of release repositories (W1): a standalone app's `spec.release` lets its creator have
      the operator apply any chart with its own identity (Roles, RoleBindings, Secrets and Deployments
      of its namespace). An operator flag or a ConfigMap in the operator namespace, by default the
      official repository only.
  - Covered by WP-0013 A4 and B6 (ADR-0022).
- [ ] Release chain, open from part 1 of the review: the exact tags in the comments of the pinned
      actions, the other workflows pinned by SHA with a Dependabot configuration for GitHub
      Actions, O4 (split the signing job by privilege), O5 (`ubi-micro` by digest), O7 (tags from `main` only, with a tag ruleset: the
      user's setting).

- [ ] The CA that the apps trust, from an object that the namespace of a Suite cannot write (a ClusterTrustBundle, or the CA in
      the pod spec), so that a writer of Secrets of that namespace can no longer change what running pods trust until the Suite
      writes the bundle back: the limit of `v0.11.1` that the user accepted on 2026-12-22 (ADR-0030). Target `v0.12`.

## Done criteria

Every task is done or has a decision recorded here or in an ADR.

## Upstream contribution

None.
