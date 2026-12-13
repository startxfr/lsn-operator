# Suite releases

A suite release pins, for one version of La Suite numérique, the chart of each app, its
images, its default values, the values paths of its components and the phase of its Jobs
([ADR-0006](../docs/adr/ADR-0006-charts-suite-releases-render-and-apply.md),
[ADR-0013](../docs/adr/ADR-0013-chart-engine-implementation.md)). An app resource names a
release in `spec.version`; the operator fetches it from `spec.release.repository`, by
default `oci://quay.io/startx_lsn/releases/suite`.

## Format

`<version>.yaml`, `apiVersion: release.lasuite.startx.fr/v1alpha1`, `kind: SuiteRelease`.
The Go types and checks are in [internal/release](../internal/release/release.go):

- `version`: calendar version, equal to the file name and to the OCI tag.
- `minOperatorVersion`, `upgradeFrom`: upgrade gate, enforced from `v0.10`.
- `apps.<docs|drive|messages|filescanner>`:
  - `chart`: `oci://` repository, version and manifest digest. The operator pulls the
    chart by digest and checks its name and version.
  - `images`: every image the chart runs, `registry/repository:tag@sha256:...`, for
    mirroring.
  - `values`: merged over the chart defaults, under the user and operator values.
  - `components.<name>.path`: values path that receives the placement of the component.
  - `jobs`: `template` (path in the chart, such as `templates/backend_job_migrate.yaml`)
    and `phase` (`pre` or `post`).
  - `capabilities`: what the app of this release can do that the operator relies on.
    `opensearch-index-prefix` (Messages): it reads `OPENSEARCH_INDEX_PREFIX` and puts it
    before the name of its indices, so that the `Suite`s of a platform share one
    OpenSearch. Without it, a `Suite` with Messages needs a dedicated OpenSearch
    (`dedicated: true` on its `opensearch` component). The operator ignores a capability
    that it does not know. From operator `v0.6`; an older operator refuses a release
    with this field, so such a release sets `minOperatorVersion` to `0.6.0` at least.
    `malware-rescan` (Docs, Drive): the backend image has the re-scan command of the STARTX
    fork, and from operator `v0.9` the operator runs it every 20 minutes in a CronJob
    while the app uses the file scanner ([ADR-0020](../docs/adr/ADR-0020-scanner-availability-and-recovery.md)).
    Declare it only in a release whose image has the command: `go test
    ./internal/apps/rescan/` refuses an app whose command the operator does not know
    ([internal/apps/rescan](../internal/apps/rescan/rescan.go)). An older operator ignores
    it and runs no CronJob, so it needs no higher `minOperatorVersion`.
  - `allowedValues`: the dotted value paths that a user may set on the app or its `Suite` (a path allows itself and
    every path under it; name each key: at least two keys, never `global`, and no key that `internal/valuepolicy` forbids,
    which `go test ./internal/release/` checks). Absent, the release limits
    nothing; `[]` allows no user value. An operator before `v0.11` refuses a release that has it, so such a release
    sets `minOperatorVersion` to `0.11.0` at least
    ([ADR-0029](../docs/adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)). The entry of Messages cannot carry it yet
    (`config.technicalDomain` is a host, and the pymta certificate is read before the filter): a release that tries is refused.

Unknown fields are refused.

## Publication

The [Suite releases](../.github/workflows/suite-releases.yml) workflow publishes from `main` only
([ADR-0026](../docs/adr/ADR-0026-suite-releases-published-from-main-only.md)). On `devel` (or any other ref)
it only validates the files. On `main` it pushes each file as an OCI artifact (artifact type
`application/vnd.startx.lasuite.suiterelease.v1alpha1`, one layer of media type
`application/vnd.startx.lasuite.suiterelease.v1alpha1+yaml`), then signs it with cosign keyless and
verifies the signature. A release file is reviewed on `devel` and reaches the registry when `devel` is
promoted to `main`.

A published release never changes: the workflow fails if a file differs from its published
version. Fix a release in a new version.

Check a file locally with `go test ./internal/release/ ./internal/apps/rescan/`.

### Verify a published release

The signing identity of a release is the workflow on `main`. Use cosign v3 or later:

```sh
repo=quay.io/startx_lsn/releases/suite
digest="$(oras manifest fetch --descriptor "$repo:2027.1.0-alpha.11" | jq -r .digest)"
cosign verify \
  --certificate-identity https://github.com/startxfr/lsn-operator/.github/workflows/suite-releases.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$repo@$digest"
```

With the code of the operator, which is what a `Suite` applies (the embedded Sigstore root, the identity of the workflow on
`main`): `make verify-release VERSION_REF=2027.1.0-alpha.12`. It prints the digest of the manifest and the signer, or why
the release is not accepted. `VERIFY_FLAGS=-identity=...` checks another signer (the releases up to `2027.1.0-alpha.11`
verify with the identity `...suite-releases.yml@refs/heads/devel`).

The releases published before ADR-0026 (up to `2027.1.0-alpha.11`) were signed from `devel`: the command
above fails for them, and they carry the identity `...suite-releases.yml@refs/heads/devel`. The operator
does not verify the signature yet. Before it does (WP-0012 C5, `v0.11`), the releases in use are published
again from `main` under a new version.
