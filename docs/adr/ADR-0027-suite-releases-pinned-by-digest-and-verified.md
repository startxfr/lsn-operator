# ADR-0027: Suite releases are pinned by digest and their signature is verified

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (2026-12-12, both steps for `v0.11`, `enforce` by default), lsn-security (review), lsn-main
- Related: [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0013](ADR-0013-chart-engine-implementation.md),
  [ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [ADR-0026](ADR-0026-suite-releases-published-from-main-only.md),
  [WP-0012](../wp/WP-0012-security-review-follow-ups.md) (C5),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (F1)

## Context and problem

A suite release names the charts, the images and the default values that run in every namespace of a `Suite`.
The operator fetches it by tag (`oci://quay.io/startx_lsn/releases/suite:<version>`) and checks only the digests
of what it reads. Three gaps follow:

- **The tag can move.** Whoever can write to the repository can replace the content under a tag, and the operator
  applies it without noticing. The operator also keeps a release in memory by tag: after a restart it fetches
  again, and may get something other than what the upgrade gate checked.
- **The gate and the apps can read different things.** The `Suite` resolves `spec.version` for the gate, and each
  app resource resolves its own `spec.version` again.
- **Nothing says who published it.** Since [ADR-0026](ADR-0026-suite-releases-published-from-main-only.md) the
  signing identity of a release is `suite-releases.yml@refs/heads/main`, which only the promotion of a reviewed
  `devel` produces. The operator does not check it.

## Considered options

1. **Digest only.** Pin the digest in the `Suite` and the apps. It stops the tag from moving after the first
   read, not a wrong first read.
2. **Digest, then signature (chosen).** Resolve the tag once, verify the signature of that digest, and carry the
   digest to everything that applies the release.
3. **Signature only.** It does not tell the gate and the apps to read the same bytes, and costs a verification
   at every fetch.
4. **A key pinned in the operator** (`cosign` with a key pair, not keyless). It breaks the keyless chain of the
   other STARTX artifacts and leaves a key to rotate and protect.

## Decision

Chosen option: "digest, then signature", in two steps that can ship apart (the first needs no new dependency).

### 1. The digest pin

- **A reference with a digest.** `spec.version` of a `Suite` and of an app resource, and the release setting of a
  platform, accept `<calendar version>` or `<calendar version>@sha256:<digest>`. The second form fetches by
  digest, never by tag, so that GitOps can pin a release. **A digest given by a user is not a bypass**: in
  `enforce` it passes the same signature check as a tag (step 2), and the digest of a release signed from
  `devel`, or not signed, is refused. The CRD pattern
  allows both forms; everything that compares versions (the gate, `upgradeFrom`, `status.version`,
  `status.apps[].release`) uses the version part, and the digest is kept next to it.
- **The `Suite` resolves once and says what it resolved.** When the gate (ADR-0021) resolves a version given
  without a digest, it records the digest in the status (`status.releaseDigest` for the release it runs,
  `status.upgrade.digest` for the one it moves to). The `Suite` writes `version@digest` on the `spec.version`
  of the app resources it owns, so the apps fetch what the gate checked, by digest, and a restart cannot bring
  another content. A standalone app resolves its own tag, and records the digest in its status.
- **An app admin cannot change the release.** The admin of one app may edit its resource (ADR-0022), so they could
  rewrite the `version@digest` that the `Suite` wrote. The app of a `Suite` therefore applies only when the
  version and the digest of its spec both equal what the `Suite` records in its status (the rule of ADR-0021 C4,
  extended to the digest); otherwise it waits and says why (`ReleaseUnavailable`, "differs from the release
  of the Suite"). A test edits the digest of an owned app and checks that nothing rolls.
- **The cache is keyed by digest only.** A tag is resolved at the gate and is never cached or reused: a release
  in memory is the content of a digest, which cannot change.
- **A fetched release must hash to its reference.** The existing check that every byte matches its digest
  stays; the manifest digest must also equal the one asked for.

### 2. The signature check

- **What is verified.** The signature of the manifest digest of the release, with the Sigstore bundle that cosign v3
  stores as an OCI referrer of that manifest (`application/vnd.dev.sigstore.bundle.v0.3+json`), against the
  identity `https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main` and the
  issuer `https://token.actions.githubusercontent.com`. The check is offline once it has the trust root and the
  bundle: the certificate, the transparency log entry and the timestamp are in the bundle.
- **The signature is bound to the digest.** The verification policy requires that the signed artifact digest
  equals the manifest digest that is fetched (the artifact digest policy of `sigstore-go`). Anyone who can write to
  the repository can attach a referrer, so "a valid bundle among the referrers" proves nothing: a test attaches
  a valid bundle of another release to this one and checks that it is refused.
- **Finding the bundle.** The referrers API of the registry, and for a registry without it the referrers tag schema of
  OCI 1.1 (an index under the tag `sha256-<hex of the digest>`), which `oras` follows by itself; not the legacy
  `.sig` and `.att` tags of cosign v2, which are not read. The listing is cut short after 256 referrers or eight
  candidates, so that a registry that lists without end is not followed. Several bundles may exist; one that is valid
  for the policy is enough, and an invalid extra one does not fail the check.
- **The library.** `sigstore-go` v1.3.0 (the verifier of the Sigstore project), not the `cosign` command and not a
  copy of its code. It is the version that fits the Go of the operator, and the spike below measured its cost.
- **The trust root.** The public-good Sigstore root, embedded in the operator image, and no fetch of the TUF
  repository by default: the operator needs no outbound access for it, which fits the egress policies of
  ADR-0025, and a disconnected cluster verifies too. The release process refreshes the embedded root, and a test
  fails when it is older than six months. A file can replace it: `--sigstore-trusted-root=<path>`, read from a
  ConfigMap of the operator namespace only, never from a namespace of a `Suite`, for private Sigstore
  instances and disconnected clusters. **Failure mode:** when Sigstore rotates its keys, an operator with an old
  root cannot verify new signatures and the `Suite`s freeze (fail closed). The fix is to upgrade the operator
  or to mount a newer `trusted_root.json`; the upgrade guide says so.
- **The settings.** Operator flags, not a field of a user resource: a namespace actor must not be able to turn the
  check off. `--release-signature=enforce|warn|off`, `--release-signer-identity`, `--release-signer-issuer`,
  with the values above as defaults, only in the Deployment or the Subscription config of the operator (cluster
  admin). The identity and the issuer are exact strings: no regular expression and no prefix, which invite
  patterns that are too broad. A mirror that copies the releases and their referrers keeps the signature, because
  it is of the digest. A mirror that re-signs is not supported now; the override of the two strings is enough
  for a private chain.
- **What a failure does.** In `enforce`, a release without a valid signature of the expected identity is not
  resolved: `ReleaseResolved` is `False`, reason `SignatureInvalid` (or `SignatureMissing`), the message says
  which identity was found. For a `Suite` that already runs, the gate freezes it as for any unresolvable release
  (ADR-0021): nothing of the release rolls. The freeze does not switch the security controls off: the operator
  keeps reconciling what is not part of the release (NetworkPolicies, Pod Security labels, RBAC, the Secrets it
  rotates), and a test checks it. In `warn`, the release is resolved, a Warning event and a condition say that it is not
  verified. In `off`, nothing is checked, and the operator says so once in its log at start.
- **The default is `enforce`.** The only release still in use, `2027.1.0-alpha.11`, is published again from
  `main` as `2027.1.0-alpha.12` (ADR-0026), so no `Suite` has to stay on an unverifiable release. The
  upgrade guide for this operator says: move every `Suite` to `2027.1.0-alpha.12` first (an ordinary upgrade
  with its backup, which rolls no app), then upgrade the operator. A `Suite` that forgot keeps running and is
  frozen with a clear reason. At start, an operator in `enforce` lists once, in its log and in a condition of
  each `Suite`, the `Suite`s that run a release it cannot verify, so that a cluster on automatic OLM approval
  sees why they froze.

## Spike result (2026-12-12)

A read-only trial in a copy of the repository, nothing kept in `go.mod`:

- **Version.** `sigstore-go` v1.4.0 and v1.4.1 need Go 1.27.0, and the operator builds with Go 1.26.12: the first
  version to use is **v1.3.0** (needs Go 1.25.8). A later bump of Go allows v1.4.
- **Cost.** `go.mod` requires 133 modules and gets 166 (+33; the build list goes from 484 to 679). The manager binary
  grows from 90.6 MB to 94.9 MB (+4.3 MB, 4.8 %) with the offline path linked (embedded trusted root, no TUF
  fetch). `govulncheck` finds nothing that the code calls (one advisory in an imported package that is not
  reached). The cost is acceptable for a check of this value; the dependency list goes through review at the
  commit.
- **A real signature verifies.** The signature of the operator image `v0.10.0`, taken from the registry, is accepted
  against its real certificate identity (`release.yml@refs/tags/v0.10.0`, the GitHub issuer) with the live
  public-good root; it is refused for another artifact digest ("provided artifact digest does not match any digest
  in statement"), and for another identity (`@refs/heads/main`). The binding to the digest (requirement 1) works.
- **What cosign v3 stores.** The referrers of an image are Sigstore bundles of type
  `application/vnd.dev.sigstore.bundle.v0.3+json`: a DSSE in-toto statement of predicate
  `https://sigstore.dev/cosign/sign/v1` whose subject is the manifest digest (10 KB), and, next to it, the SBOM
  attestation bundles (`https://spdx.dev/Document`, 760 KB here). The registry (quay.io) answers the referrers API.
  The verifier therefore keeps only the bundles whose annotation `dev.sigstore.bundle.predicateType` is the
  sign predicate, and bounds the size it reads. The annotation is only a filter: anyone who can attach a
  referrer can set it. So the size is taken from the descriptor of the referrer and anything over 64 KiB is
  skipped before it is fetched, and after the verification the verifier checks the `predicateType` inside the
  signed DSSE statement (`https://sigstore.dev/cosign/sign/v1`), not the annotation. A test re-annotates a valid
  SBOM attestation bundle as a sign predicate and checks that it is refused. This is part of step 2.
- **Tests.** `sigstore-go` has a virtual Sigstore (`pkg/testing/ca`) that produces a trust root and signed entities,
  so the unit tests need no network: a valid bundle, a bundle of another digest, a bundle of another identity, one
  valid among invalid extras.

## Implementation (2026-12-13)

- **`sigstore-go` is pinned exactly at `v1.3.0` in `go.mod`** (`github.com/sigstore/sigstore-go v1.3.0`), the last
  version that builds with Go 1.26. A bump to v1.4 comes with the bump of Go to 1.27.
- **`govulncheck`** (v1.10.0) on the tree with the dependency reports the same one advisory as before it, **GO-2026-6094**
  (`github.com/google/cel-go` v0.29.2, fixed in v0.30.0), found in a package that is imported and never called; it comes
  from the Kubernetes dependencies and not from `sigstore-go`. A later run is compared with this ID.
- **The trusted root** is `internal/release/trustedroot/trusted_root.json`, downloaded by `make refresh-trusted-root`
  through the TUF repository of Sigstore (its date is in `DATE`). A test fails when it is older than six months.
- **The settings** are the flags `--release-signature`, `--release-signer-identity`, `--release-signer-issuer` and
  `--sigstore-trusted-root`, and the variables `LSN_RELEASE_SIGNATURE`, `LSN_RELEASE_SIGNER_IDENTITY`,
  `LSN_RELEASE_SIGNER_ISSUER` and `LSN_SIGSTORE_TRUSTED_ROOT`, because under OLM only the environment of the operator can
  be set (the Subscription). They are read at start, from the Deployment: a namespace actor cannot change them.
- **A real signature is in the tests**: the signature of the operator image `v0.10.0` (testdata), verified offline with
  the embedded root against its real identity, and refused for another digest and another identity.
- **A limit of the bound on candidates.** At most eight bundles are tried for a release, so someone who can write to
  the registry can attach eight small bundles with the right annotation ahead of the real one, and the check fails: the
  Suites that run that release are held. It is a denial of service that fails closed, and whoever can do it can also
  delete the release; the signature stays the protection against a forged release, not against a registry that
  is destroyed.
- **The e2e tests run with the check off** (`--release-signature=off`), since the releases they use are signed from `devel`
  or not at all; the check has its own tests.

## Consequences

- Good: what the gate checked is what the apps apply, across restarts. A moved tag is noticed at the next
  resolution, not applied silently. A release that `main` did not sign is refused.
- Good: GitOps can pin a release by digest. In `enforce` the pinned release must be signed by `main` too, so a pin
  is a choice among valid releases, not a way around the check.
- Bad: a new dependency (+33 required modules, +4.3 MB in the manager, see the spike result) and a trust root to keep current in
  the image. If the cost became unacceptable, step 1 ships alone and the signature waits.
- Bad: a cluster that mirrors the releases must copy the referrers too, or set its own identity and issuer.
- Bad: the in-memory cache grows with the number of digests in use. A release is small (at most 64 KiB), so
  this is negligible.
- Not covered: the Quay and GitHub settings of ADR-0026 (the user's steps). Until they are done, a workflow on
  any branch can still replace a tag; this ADR makes the operator notice.
- Follow-up: WP-0012 C5 (the two steps), WP-0013 F1; the upgrade guide; the republication of
  `2027.1.0-alpha.12` (done in `3f6afa5`, published at the next promotion of `main`).
