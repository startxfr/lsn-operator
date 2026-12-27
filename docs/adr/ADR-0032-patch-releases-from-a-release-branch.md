# ADR-0032: Patch releases from a release branch

- Status: proposed (the user decided the first use on 2026-12-26: `v0.11.4`; the guard, the checks and the settings below are the requirements of lsn-security)
- Date: 2026-12-26
- Deciders: the user (2026-12-26, `v0.11.4` as a patch with one fix), lsn-main, lsn-security (review of the guard)
- Related: [ADR-0026](ADR-0026-suite-releases-published-from-main-only.md) (suite releases from `main`),
  [ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md) (catalog and channels),
  [WP-0006](../wp/WP-0006-olm-packaging-and-publication.md),
  [catalog/README.md](../../catalog/README.md),
  lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)
  (the gates of a patch), [ADR-0027](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0027-ci-supply-chain-rules.md)
  (rule 5, releases from `main`), and its lightweight ADR on release branches (to be written)

## Context and problem

Until now every tag of the operator, patch or minor, was cut on `main`. `main` only moves by `lsn-promote`, which is a
fast-forward of `devel`, and the release workflow refuses a tag whose commit is not an ancestor of `origin/main`
(`release.yml`, "Check that the tagged commit is on main"; context ADR-0027, rule 5).

That fits as long as `devel` holds nothing but the next patch. It does not fit once `devel` has passed a minor. On
2026-12-26 `devel` is 248 commits ahead of `main`, with API changes, for the next minor. A fix that must ship in
`v0.11.x` has two ways to reach `main`, and both fail:

- Promote `devel`. This ships the 248 commits, and a patch must carry no API change and no user action (context
  ADR-0023).
- Commit the fix on `main` itself. `main` then has a commit that `devel` does not have, the next `lsn-promote` is no longer
  a fast-forward, and rule 3 of the workspace (nobody commits on `main`) is broken.

The first case is real: a `SuitePlatform` whose namespace belongs to another platform got `NamespaceConflict` but went on
with identity work in that namespace (P1 of lsn-security, fixed on `devel` first). The user decided to ship it as
`v0.11.4` and nothing else.

## Considered options

1. **Keep `main` only.** Promote `devel` to patch. Rejected: a patch would carry a minor.
2. **Cherry-pick on `main`, merge `main` back into `devel`.** Rejected: `main` stops being a pure fast-forward of `devel`,
   which every tool of the workspace (`lsn-promote`, `lsn-sync`) relies on.
3. **Tag a detached commit** (the previous tag plus the fix) with no branch. The tag can be built, but CI does not run on a
   commit that no branch holds, a second fix has no base, and the review has no ref to compare.
4. **A release branch per minor** (`release/X.Y`), cut from `main`, that takes only reviewed commits of `devel`, as cherry-picks or as one squash
   whose patch equals theirs, and is never merged back.

## Decision

Chosen option: "a release branch per minor" (4), because it keeps `main` a fast-forward of `devel`, gives CI and the review a
ref, and keeps a patch as small as it is promised to be.

**When.** A patch `vX.Y.Z` (`Z` at least 1) is cut on `release/X.Y` when `main` cannot carry it: `devel` holds work for a later
minor. While `main` is still on the line of `vX.Y` and `devel` holds nothing else, a patch is cut on `main` as before.

**The branch.**

- `release/X.Y` is cut from a commit of `main` that holds the tag `vX.Y.0` and every patch tag of the line so far, and no tag of a later
  line. Normally this is the last `vX.Y.Z` tag, or the head of `main` while it is still on that line. That commit stays an ancestor of `main` after the next promotion, because
  `main` only moves by fast-forward.
- It takes **only commits that were already reviewed on `devel`**: cherry-picks (`git cherry-pick -x -S`), or, when the fix is made of
  several commits that do not apply one by one on the line, **one squash** whose patch equals the patch of those commits (the interdiff
  against `devel` is part of the review, and the message of the squash lists the commits of `devel`), then its own
  release-prep commit. The fix must be on `devel` first: otherwise the next minor brings the bug back. A fix that cannot be
  picked without change (it needs API of `devel`) is not a patch: it is a new commit on the branch with its own review, or a
  minor.
- It is **never merged back** into `devel` or `main`. The two things that have to reach `devel` (the bundle line of the
  catalog and the changelog entry) are listed under "Catalog and OLM" below.
- The review of a cherry-pick or of a squash checks that its patch is the one of its source (`git range-diff`, or the interdiff against
  the commits of `devel`), and says so when it is not.
- The branch is protected on the server side (see "What the server enforces"): no deletion, no force push, signed commits.

**The tags.** `vX.Y.Z` (`Z` at least 1) is created only on `release/X.Y`, signed as every tag. The patch gate of context
ADR-0023 applies unchanged: CI green on the tagged commit (unit tests, lint, envtest, the e2e test on kind, the OLM upgrade
on kind), no release candidate, no SNO gate; plus the review of the cherry-pick and of its release-prep commit (lsn-security
R11 when the fix is security-relevant). The tag is pushed by lsn-main after the review and the user's go, as for every
release. The CI workflows (lint, test, test-e2e, olm, gitleaks and govulncheck) run on a push to any branch, so `release/X.Y` has the
same CI as `devel`; `release.yml` runs on a tag `v*` only. `suite-releases.yml` stays on `devel` and `main` (ADR-0026): a release branch publishes no suite
release.

**The guard of `release.yml`.** The step "Check that the tagged commit is on main" refused a tag on `release/X.Y`. It is
replaced by a step that keeps the main route as it was and adds one for a release branch. **This amends rule 5 of
lsn-startx-context ADR-0027** ("only a commit promoted to `main` is released"): a plain patch on a protected release branch is
released too. The tag is read from `GITHUB_REF_NAME` (never from `${{ }}` inside `run:`), the locale is `C`, and any git error,
missing branch or unknown ref stops the job with a message of the guard (every command that a check reads is followed by one; a git command
that fails elsewhere stops the job through `set -e`, with the message of git). Every ref is written in full
(`refs/remotes/origin/main`, `refs/remotes/origin/devel`, `refs/tags/...`) and looked up with `git show-ref --verify`, so that a
tag called `origin/main` stands for nothing.

- (a) A commit is accepted if it is an ancestor of `refs/remotes/origin/main` (the main route, unchanged: status 1 of `git
  merge-base` means "not an ancestor", any other non-zero status stops the job). Otherwise the tag must match
  `^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.([1-9][0-9]{0,8})$` (no pre-release on the branch route, no number of more than
  9 digits, so that the arithmetic cannot wrap), `refs/remotes/origin/release/X.Y` must exist with `X.Y` taken from the tag, and
  the commit must be an ancestor of it.
- (b) On the branch route: the tag `vX.Y.(Z-1)` exists and is an ancestor of the commit, no tag `vX.Y.Z'` with `Z'` above `Z`
  exists, and a tag `vX.Y.<number>` whose number has a leading zero or more than 9 digits stops the job, and so does a tag of the history that
  begins with `v` and that the guard cannot parse as `vX.Y.Z` or `vX.Y.Z-pre`. No tag of a later line
  (a later minor or a later major) is merged into the history of the commit.
- (c) On the branch route: no merge commit in `origin/main..<commit>` (c1), no commit of `origin/main..<commit>` is reachable
  from `origin/devel` (c2), and at most 10 commits (c3). The list is printed in the job summary.
- (k1) On the branch route, `catalog/semver-template.yaml` differs from the fork point (the commit of `main` that the branch
  leaves, `git merge-base origin/main <commit>`) by **an exact set of added lines**: with `f` the highest plain `vX.Y.n` tag that
  the fork point holds, `Z - f` lines, which are the bundle of this version by tag, once, and one digest line
  (`@sha256:<64 hex> # vX.Y.n`) for each patch `n` from `f+1` to `Z-1`, each with an existing tag that is an ancestor of the
  commit. Nothing is removed or changed. (The first version of this rule compared with the previous tag; that fails on `v0.11.4`,
  whose fork point already holds the digest of `v0.11.3` that the tag does not have. The second accepted any number of digest
  lines.) The release-prep commit of a later patch pins the line of the patch before it, because `hack/pin-bundles.sh` stops on
  any other tag. Before the first tag after such a pin, the digest of each past pin is checked with `cosign verify` against
  `release.yml@refs/tags/vX.Y.n`: this is a line of the review checklist of the release, not a step of the workflow.
  (k3) No floating catalog tag: the release-prep commit moves the catalog tag of `getting-started.md` to this version.
- (k2) On both routes, after `make catalog-build` and before `make catalog-push`, `hack/catalog-effect-check.sh` reads what `opm`
  rendered and not what the template says: one bundle per `lsn-operator.v<version>`, named by digest; nothing above this version;
  exactly one bundle of this version, and it is the digest that this job pushed; one head per channel, and this version is the head
  of its channel; no bundle outside a channel; each `# vV` comment of the pinned template is the version that `opm` read from that
  digest. It stops on a layout that it does not know. The step also refuses a file in `dist/catalog` that is not the rendered catalog, a symbolic link in `dist` or `dist/catalog`, a
  `lsn-operator` that is not a real folder and a `catalog.yaml` that is not a regular file, after the render and before the image is built
  (the image takes `dist/` at the build, so the render and the build are two `make` calls), before the check and again right before the push, and the
  check of the release-prep commit refuses a file of `dist/` that git tracks. It was run on a catalog that `opm` rendered on 2026-12-22 (28 bundles, head `v0.11.3`: it passes at its head and fails on a wrong digest and on a lower version) and on 18 synthetic ones.
- (t1) Right after the login to the registry, and again before the GitHub Release is created: `git ls-remote origin` must give
  the tagged commit for the tag (the peeled line of an annotated tag, else the plain one). A tag that moved is not released.
- (t2) The job stops if a GitHub Release or an image `vX` of the operator, the bundle or the catalog already exists. Only a
  "not found" answer lets it go on: a command that fails with the status 1, and whose stderr is exactly the line
  `gh: Not Found (HTTP 404)` for `gh` and exactly `no such manifest: <image>` for `docker manifest inspect` (stdout is not read: `gh`
  writes its JSON body there without a final newline); any other status or text stops the job. Residual: the Docker client may print
  "no such manifest" for an answer 401 (read in its source, not tested), and a 404 for a repository that the token cannot see is
  the same text as a missing release. A half-run that failed is fixed by a **new patch version**, never by a re-run.
- The workflow has **no `workflow_dispatch`**.

`QUAY_NAMESPACE` is read as a **repository variable** (`vars.QUAY_NAMESPACE`): the job `guard` has no environment, so a variable that
only an environment holds would not reach it.

**The job `guard`.** The environment `release` has required reviewers, so no step of the job `release` runs before the approval,
and its summary of the commits of a patch could be read only after it. A separate job `guard` runs the same step before: it has no
environment and no secret, `permissions: contents: read`, `persist-credentials: false`, a full clone, and the job `release` needs
it (`needs: [govulncheck, guard]`). Both jobs have a timeout (15 minutes for the guard, 120 for the release), so that a hang stops them. It does not decide: the step of the job `release` does, on that job's own checkout, so that a
tag that moved between the two jobs is refused (t1 compares the tag read from the server with the commit of the run). Its summary lists
the commits that `main` does not have, in a fenced block (a subject cannot hide a line of the page), for the user to read before the click.

Every one of these checks catches a mistake, not an attack: the workflow that runs is the one of the tagged commit, so the route
is only as safe as the server-side settings below.

**Catalog and OLM.** Input of lsn-operator, from `catalog/README.md`, `catalog/semver-template.yaml`, `hack/pin-bundles.sh`
and `release.yml`; not checked by a render.

- Nobody writes `replaces` or `skips`: the catalog is an `opm` semver template with a single channel `candidate-v0` (for
  `0.x`), and `opm` computes the edges from the versions. The reading of lsn-operator, to prove with `make catalog-render` on the pinned copy
  (it pulls the bundle images, so it needs the network) and a read of `dist/catalog/lsn-operator/catalog.yaml`: `v0.11.4`
  becomes the head of `0.11` and skips `v0.11.0` to `v0.11.3` and the release candidates; `v0.12.x` then replaces `v0.11.4`.
  `hack/olm-upgrade-test.sh` can test `v0.11.3` to `v0.11.4`.
- The release-prep commit on `release/X.Y` names the new bundle **by tag** in `catalog/semver-template.yaml`, after the line of
  the version before it. For the first patch that line is already by digest on `main` (`v0.11.3` is, since `52a57010`); for a
  later patch the release-prep commit pins the line of the previous patch by digest, with the signature checked, as
  `catalog/README.md` says, because `hack/pin-bundles.sh` stops on any other tag. The workflow pins the tag line to the digest
  it pushed and publishes `lsn-operator-catalog:vX.Y.Z` (the catalog image is per version).
- After the tag and before any tag of the next minor, release candidate included, a **pin commit on `devel`** adds the same
  bundle line by digest, with the comment `# vX.Y.Z`, after the previous one, with the signature checked against
  `release.yml@refs/tags/vX.Y.Z`, and the `vX.Y.Z` entry of `CHANGELOG.md`. Without it the catalog of the next minor does not
  list `vX.Y.Z`, and a cluster on it has no upgrade path.
- Nothing else derives the "latest" version from git. `make changelog` does (`git describe --tags --abbrev=0 --exclude
  '*-rc.*'`, `Makefile`): on `release/X.Y` it starts from `vX.Y.(Z-1)`, which is right; on `devel` it starts from the newest
  tag reachable from `devel`, which does not include the patch tags. The changelog of the next minor then repeats the fixes
  that a patch already shipped, and its author marks them.
- `hack/olm-upgrade-test.sh` takes the previous bundle from the newest published line of the template: on the branch that is
  `vX.Y.(Z-1)`.

**What the server enforces.** Read from the repository settings on 2026-12-26 (names only). These settings exist today:

- `release-tags-create` restricts the creation of `v*` tags (an administrator may bypass it), and `release-tags-immutable` blocks
  their update and deletion. The environment `release` has required reviewers and a deployment policy for `v*` tags, and the
  environment `suite-releases` is `main` only. No repository secret exists: `QUAY_PASSWORD` is in these two environments only.
  The comment of `release.yml` that says the repository secrets "still work" (the environment of the job `release`) is therefore
  stale. It is not changed on the branch.

These are **preconditions, user actions, before the first push of the branch**, and they are not done yet:

- `refs/heads/release/*` in a ruleset (deletion, non fast-forward, required signatures, no bypass), and a restriction of the
  creation of such a branch (e2). The ruleset checks that a signature is valid, not whose key made it.
- A restriction of the creation of **every** tag (`refs/tags/*`), not only `v*`: a tag named `origin/main` or `origin/devel` would
  otherwise be a shadow of a branch in a short name (the guard reads full names, but the old guard and the humans do not).
- If the repository offers it, immutable releases, so that the assets of a published GitHub Release cannot be replaced.

Every session pushes with the user's own GitHub credentials, so these rules do not separate a session from the user. They make a tag
move, a branch rewrite or a deletion impossible. **The approval of a pending deployment, the re-run of a workflow and the edit of a
ruleset, of an environment, of a secret or of a GitHub Release stay the user's own clicks.** That is a rule of the workspace, not a guard
(see the residual below).

**The residual, in plain words.**

- The live guard hook of the workspace does not know `release/*`: it refuses neither a push of a release branch by hand nor the clicks above.
- A mistake of a session can fast-forward `release/X.Y` with signed commits that nobody reviewed.
- The ruleset (e2) prevents a force push and a deletion of the branch, not that fast-forward.
- The summary of the job `guard` shows the commits of the patch to the user before they approve the environment: an unreviewed commit is
  seen before a release, not before it is pushed to the branch.
- `lsn-push.sh` pushes only an approved hash (a fast-forward, never forced), and rule R3 of the workspace says that `release/*` of a
  STARTX repository is pushed only by `lsn-main`, through `scripts/lsn-push.sh <repo> --approved <sha>`, with the user's go. No session
  pushes `release/*` by hand. A later track (a git pre-push hook, see the ADR of lsn-startx-context on release branches) is meant to turn
  that rule into a guard.

**What a user can and cannot tell.** The signing identity stays `release.yml@refs/tags/vX.Y.Z`, so a user cannot tell the main route
from the branch route by the signature. With the tag rulesets that is acceptable. The release notes of such a release name the
branch (`release/X.Y`); the exact list of the commits is in the summary of the job `guard` and in `git log origin/main..vX.Y.Z`.

**First publication of a branch.** `lsn-push.sh` creates `origin/release/X.Y` only at a commit that is on `origin/main` and
contains the last tag `vX.Y.*` (the fork point), then every push is a fast-forward to a hash that was approved and given on the
command line. The first publication therefore takes two pushes: the fork point, then the approved head.

**Forward port.** The branch is never merged back, so before the first tag of the next minor (`v0.12.0`, release candidates
included) `devel` gets the pin commit of the catalog and the changelog entry (see "Catalog and OLM"). The same guard goes to
`devel` during the cycle of the next minor, before any `release/0.12`.

## Consequences

- Good: a fix reaches the clusters of a minor without the next minor, and `main` stays a fast-forward of `devel`.
- Good: the patch is small and reviewable: the fix as cherry-picks or one squash with its interdiff, one guard commit the first time, one
  release-prep commit.
- Good: `release.yml` still refuses a tag on any other commit, and the tags of minors and majors are unchanged.
- Bad: one more line of history to keep: `release/X.Y` holds commits that `main` and `devel` do not have, and the tag of a
  patch is not an ancestor of `main`. Nobody reads "latest" from `main` to know the newest patch.
- Bad: two manual steps outside the branch (the pin commit and the changelog entry on `devel`). If the pin commit is missed,
  the next catalog drops the patch. The checklist of the release says so, and the push message of every `v0.12` tag lists it.
- Bad: the changelog of the next minor repeats the fixes of the patches (above).
- Follow-up: the user's step to protect `release/*` (precondition above); the review of the guard by lsn-security; the
  lightweight ADR in lsn-startx-context (rule 3 of the workspace names only `main` and `devel`) and the changes to `lsn-push.sh` (a
  reviewed change before the first push; the guard hook is a later track); the render of the catalog and the upgrade test from `v0.11.3` to
  `v0.11.4`, before the tag; the pin commit on `devel` after the tag; the guard on `devel` for `release/0.12`.
