# ADR-0026: Suite releases are published from `main` only

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (2026-12-12, including "no development repository"), lsn-main (O6), lsn-security (review)
- Related: [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0013](ADR-0013-chart-engine-implementation.md),
  [ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [WP-0012](../wp/WP-0012-security-review-follow-ups.md) (O6, C5),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (F1),
  lsn-startx-context [ADR-0027](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0027-ci-supply-chain-rules.md) (rule 5)

## Context and problem

A suite release is the most trusted input of the operator: it names the charts, the images and the
default values that run in every namespace of a `Suite`. The
[Suite releases](../../.github/workflows/suite-releases.yml) workflow publishes each file of
`releases/` to `oci://quay.io/startx_lsn/releases/suite:<version>` and signs it with cosign keyless. The
signing identity of keyless signing contains the ref of the workflow run.

The workflow ran on `devel` and on `main`, and a version already published is skipped. The first push
therefore decided the identity, and in practice it was `suite-releases.yml@refs/heads/devel` (the audit of
2026-12-12 found `2027.1.0-alpha.11` signed that way). `devel` is the working branch that sessions push, so
anyone who can push `devel` can publish a release that a verifier pinned to this workflow would accept. A
signature check on the operator side (WP-0012 C5, WP-0013 F1) is worth little until the identity is
`refs/heads/main`, which only moves by promotion of a reviewed `devel`.

Two questions come with it: how the e2e tests still run a release before it is published, and what happens
to the releases already published from `devel`.

## Considered options

1. Keep publishing from `devel` and `main`. Nothing to change, and the identity stays `devel`.
2. Publish from `main` only. `devel` validates the manifests and publishes nothing.
3. Publish from `main` to the production repository, and from `devel` to a separate development repository,
   which the operator trusts only under an explicit flag.
4. Publish from a signed tag. Same trust as `main`, one more release step for a file that has no code.

## Decision

Chosen option: "publish from `main` only" (2), because it removes the weak identity with one workflow change
and needs no second repository, no new secret and no operator flag.

- **The workflow.** `validate` (the `TestPublishedReleases` checks, no registry login, no signing right) runs
  on every ref that changes `releases/`. `publish` runs only on `refs/heads/main`, after `validate`, and
  checks `GITHUB_REF` again before it signs. It verifies the signature against the fixed identity
  `https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main` with the issuer
  `https://token.actions.githubusercontent.com`. A run started by hand from another ref only validates.
- **What it means for the flow.** A release file is reviewed on `devel`, and reaches the registry when
  `lsn-promote` moves `main`. A `Suite` cannot use a new release before that promotion.
- **The e2e on a release not yet published.** The e2e tests that run a real release use versions that are
  already published (`2027.1.0-alpha.10` and `2027.1.0-alpha.11`), so nothing changes for them today. For a
  new release, `TestPublishedReleases` checks the file as the operator reads it, and the e2e can push it
  into the registry of the kind cluster, as `opensearch_test.go` already does for its test release (the
  operator then runs with `--allow-plain-http-registries`, off by default). That is enough: no development
  repository is created. If a later need shows that a shared development repository is worth its trust
  question, a new ADR decides it, with the operator flag off by default.
- **The releases already published from `devel`.** They stay as they are: a published release never changes,
  and the current operator does not verify the signature, so nothing breaks now. Before an operator verifies
  signatures pinned to `refs/heads/main` (C5 and F1, `v0.11`), every release still in use (today
  `2027.1.0-alpha.11`) is published again from `main` as the next free version, with the same content except
  `version` and `upgradeFrom`, which lists the version signed from `devel`. There is no list of accepted
  `devel` digests: a release signed from `devel` is refused by the verifying operator, whatever its digest.
- **Moving the `Suite`s.** The apps of a `Suite` fetch the release of their `spec.version` again after an
  operator restart, so a verifying operator would refuse `alpha.11` for a `Suite` that still runs it. The
  upgrade guide for the verifying operator therefore says: first move every `Suite` to the republished
  release (an ordinary upgrade of ADR-0021, with its backup, and the same charts and images), then upgrade
  the operator. When C5 records the digest of the release in the `Suite` status, the apps apply it without
  a new fetch, and this ordering stops being needed.

## Consequences

- Good: no one who can only push `devel` can sign a release that verifies against the `main` identity. A
  verifier, now by hand and later in the operator, pins one identity. The `validate` job has no right to
  publish, as lsn-startx-context ADR-0027 asks (rules 3 and 5).
- Good: no operator code, manifest or CRD changes. The change is the workflow and the documentation.
- Bad: a new release reaches the registry at promotion, not at the push of `devel`. A trial on the lab of a
  release that is not promoted is not possible; the in-cluster registry covers the CI.
- Bad: the republication of `alpha.11` costs one ordinary upgrade (with a backup) for each `Suite`, once,
  before the verifying operator.
- Bad, until the user's steps below and C5 are done: `QUAY_PASSWORD` is a repository secret, so a workflow
  run on any branch can read it. Someone who can push `devel` can commit a workflow that uses it, and
  replace the content under an existing tag such as `releases/suite:2027.1.0-alpha.11`. They cannot make a
  signature of `main`, but today's operator fetches by tag and verifies nothing, so the result is the same as
  a forged release. The digest pin and the signature check of C5 close this on the operator side.

**The user's steps (GitHub and Quay settings, not done by agents).** The `publish` job already names the
environment `suite-releases`; until it is configured, GitHub creates it without rules and the repository
secrets still work. To make the guarantee real:

1. In Quay, a robot account with write on `startx_lsn/releases/suite` only.
2. In the GitHub repository, the environment `suite-releases`: that robot's token as its secret
   `QUAY_PASSWORD` (and `QUAY_USERNAME` as its variable), with the deployment branch rule "main only". Delete that token from
   the repository secrets: a workflow of `devel` may not use the environment, but it can still read a
   repository secret.
3. Remove the write on `releases/suite` from the robot that `release.yml` and the other workflows use. Moving
   the shared secret is not enough, because `release.yml` uses `QUAY_PASSWORD` too: the robot must be
   dedicated.
4. A protected `main`, as in ADR-0027.
5. For the operator images, `release.yml` (the same family): a GitHub ruleset that lets only an admin create or
   move `v*` tags, and the environment `release` (the release job names it) that holds the Quay robot of the
   operator images, with a deployment rule limited to `v*` tags. The check that a tagged commit is on `main`
   catches a mistake, not an attack: the workflow that runs is the one of the tagged commit, so someone who can
   push a tag can tag a commit without the check.

- Follow-up: the user's steps above (WP-0012, before C5); the republished release and the upgrade guide, with WP-0012 C5; an e2e helper that pushes the
  newest `releases/*.yaml` into the kind registry (WP-0012); the signature check in the operator (WP-0013 F1).
