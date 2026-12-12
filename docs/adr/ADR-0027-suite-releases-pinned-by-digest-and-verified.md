# ADR-0027: Suite releases are pinned by digest and their signature is verified

- Status: proposed
- Date: 2026-12-12
- Deciders: lsn-security (review), lsn-main; the user accepts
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
  digest, never by tag, so GitOps can pin a release before any signature check exists. The CRD pattern
  allows both forms; everything that compares versions (the gate, `upgradeFrom`, `status.version`,
  `status.apps[].release`) uses the version part, and the digest is kept next to it.
- **The `Suite` resolves once and says what it resolved.** When the gate (ADR-0021) resolves a version given
  without a digest, it records the digest in the status (`status.releaseDigest` for the release it runs,
  `status.upgrade.digest` for the one it moves to). The `Suite` writes `version@digest` on the `spec.version`
  of the app resources it owns, so the apps fetch what the gate checked, by digest, and a restart cannot bring
  another content. A standalone app resolves its own tag, and records the digest in its status.
- **A fetched release must hash to its reference.** The existing check that every byte matches its digest
  stays; the manifest digest must also equal the one asked for.

### 2. The signature check

- **What is verified.** The signature of the manifest digest of the release, with the Sigstore bundle that cosign v3
  stores as an OCI referrer of that manifest (`application/vnd.dev.sigstore.bundle.v0.3+json`), against the
  identity `https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main` and the
  issuer `https://token.actions.githubusercontent.com`. The check is offline once it has the trust root and the
  bundle: the certificate, the transparency log entry and the timestamp are in the bundle.
- **The library.** `sigstore-go` (the verifier of the Sigstore project, in the Go module cache as v1.4.1 on
  2026-12-12), not the `cosign` command and not a copy of its code. A spike confirms the size of the dependency,
  that `govulncheck` stays clean, and the test setup (its virtual Sigstore CA gives a trust root and bundles to the
  unit tests).
- **The trust root.** The public-good Sigstore root, embedded in the operator image and refreshed with each
  release, because a cluster that cannot reach the TUF repository must still verify. A file can replace it:
  `--sigstore-trusted-root=<path>` (a ConfigMap mounted by the bundle), for private Sigstore instances and
  disconnected clusters.
- **The settings.** Operator flags, not a field of a user resource: a namespace actor must not be able to turn the
  check off. `--release-signature=enforce|warn|off`, `--release-signer-identity`, `--release-signer-issuer`,
  with the values above as defaults. A mirror of the releases in another repository re-signs or sets the
  identity it uses; a release that is only copied keeps its signature, because the signature is of the digest and
  travels with the manifest when the mirror copies the referrers.
- **What a failure does.** In `enforce`, a release without a valid signature of the expected identity is not
  resolved: `ReleaseResolved` is `False`, reason `SignatureInvalid` (or `SignatureMissing`), the message says
  which identity was found. For a `Suite` that already runs, the gate freezes it as for any unresolvable release
  (ADR-0021): nothing rolls. In `warn`, the release is resolved, a Warning event and a condition say that it is not
  verified. In `off`, nothing is checked, and the operator says so once in its log at start.
- **The default is `enforce`.** The only release still in use, `2027.1.0-alpha.11`, is published again from
  `main` as `2027.1.0-alpha.12` (ADR-0026), so no `Suite` has to stay on an unverifiable release. The
  upgrade guide for this operator says: move every `Suite` to `2027.1.0-alpha.12` first (an ordinary upgrade
  with its backup, which rolls no app), then upgrade the operator. A `Suite` that forgot keeps running and is
  frozen with a clear reason; moving it back to the right order fixes it.

## Consequences

- Good: what the gate checked is what the apps apply, across restarts. A moved tag is noticed at the next
  resolution, not applied silently. A release that `main` did not sign is refused.
- Good: GitOps can pin a release by digest on any operator of this version, signed or not.
- Bad: a new dependency, with its size and its advisories, and a trust root to keep current in the image. The
  spike decides if the cost is acceptable; if it is not, step 1 ships alone and the signature waits.
- Bad: a cluster that mirrors the releases must copy the referrers too, or set its own identity.
- Bad: the apps keep an in-memory cache keyed by the reference, so the memory use grows with the number of
  digests in use. A release is small (at most 64 KiB), so this is negligible.
- Not covered: the Quay and GitHub settings of ADR-0026 (the user's steps). Until they are done, a workflow on
  any branch can still replace a tag; this ADR makes the operator notice.
- Follow-up: WP-0012 C5 (the two steps), WP-0013 F1; the upgrade guide; the republication of
  `2027.1.0-alpha.12` (done in `3f6afa5`, published at the next promotion of `main`).
