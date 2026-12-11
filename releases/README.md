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

Unknown fields are refused.

## Publication

The [Suite releases](../.github/workflows/suite-releases.yml) workflow runs on `devel` and
`main` when this directory changes. It pushes each file as an OCI artifact (artifact type
`application/vnd.startx.lasuite.suiterelease.v1alpha1`, one layer of media type
`application/vnd.startx.lasuite.suiterelease.v1alpha1+yaml`), then signs it with cosign.

A published release never changes: the workflow fails if a file differs from its published
version. Fix a release in a new version.

Check a file locally with `go test ./internal/release/ ./internal/apps/rescan/`.
