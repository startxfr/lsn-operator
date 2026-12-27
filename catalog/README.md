# Catalog

The file-based catalog of lsn-operator is rendered from
[`semver-template.yaml`](semver-template.yaml), an `opm` semver template
([ADR-0009](../docs/adr/ADR-0009-olm-distribution-and-capability-roadmap.md),
[WP-0006](../docs/wp/WP-0006-olm-packaging-and-publication.md)). Only the template is
committed; the rendered catalog goes to `dist/catalog` and into the image
`quay.io/startx_lsn/lsn-operator-catalog`.

## Channels

`opm` names the channels from the maturity and the major version:

| Versions | Channel | Template list |
|---|---|---|
| `0.x` | `candidate-v0` | `Candidate` |
| from `1.0.0` | `stable-v1` | `Stable` |

`opm` computes the upgrade edges (`replaces`, `skips`) from the versions; nothing is
written by hand.

## Release

The release-prep commit on `devel`:

1. sets `VERSION` in the `Makefile`;
2. adds the bundle image of the new version to the right list **by tag**, for example
   `- Image: quay.io/startx_lsn/lsn-operator-bundle:v0.11.0`. A release candidate is replaced by its final version
   in the release-prep commit of that version. It is the only line of the template that has a tag;
3. replaces the tag line of the previous release by its digest, with the version as a trailing comment
   (`- Image: quay.io/startx_lsn/lsn-operator-bundle@sha256:... # v0.10.0`). Take the digest from the release (the
   digest in the release notes, or `skopeo inspect --format '{{.Digest}}' docker://...:v0.10.0`), and check that the
   bundle is signed by the workflow of its own tag, for example with `cosign verify` (v3 or later) or
   `sigstore-go`, against `release.yml@refs/tags/<version>`: the digest is reviewed in git, so nothing
   asks the registry about a past tag, which someone could have moved;
4. runs `make refresh-trusted-root`, reviews the diff and commits it: it is the Sigstore root that the operator trusts to
   verify the signature of the suite releases, and a test fails when it is more than six months old;
5. runs `make changelog` and commits `CHANGELOG.md`.

After the tag, the release workflow pushes the operator image and takes its digest, builds the bundle with the
manager image by that digest (`make check-bundle-digests` refuses a tag in the CSV: the Deployment,
`relatedImages` and `containerImage`), and pushes it. It then takes the digest that the registry gave to the
bundle it pushed, and writes `dist/semver-pinned.yaml` with `hack/pin-bundles.sh`, which replaces the one tag
line of the template by that digest and stops on any other bundle that is named by a tag. It then
builds the catalog image from the copy, in this order:

1. `make catalog-render` renders the catalog (it starts from an empty `dist/catalog`, pulls the bundle images and runs
   `opm validate`), and the step stops if `dist/catalog` is not exactly one regular file `lsn-operator/catalog.yaml` in a real
   folder (a symbolic link, in `dist` or in `dist/catalog`, or any other file stops it): the image takes `dist/` at the build;
2. `make catalog-build -o catalog-render` builds the image, which holds the whole of `dist/catalog` (the render is not made
   again, so what was checked is what is built);
3. the step stops if a bundle of the rendered catalog is named by a tag, and checks the files of `dist/catalog` again;
4. `hack/catalog-effect-check.sh` reads what `opm` rendered, not what the template says: one bundle per version, by digest,
   none above this version, exactly one of this version and it is the digest that the job pushed, one head per channel and
   it is this version, no bundle outside a channel, every `# vV` comment of the pinned copy is the version that `opm` read;
   it stops on a layout that it does not know;
5. the files of `dist/catalog` are checked a third time, and only then `make catalog-push`.

Before all of this, the check of the release-prep commit stops if a file of `dist/` is tracked by git.

A tag can be moved and a digest cannot, and `oc-mirror` needs the digests.

On a release branch (lsn-operator ADR-0032) the release-prep commit of a patch after the first also replaces the tag line
of the patch before it by its digest, with the signature checked as in step 3 of the release-prep commit above, because `hack/pin-bundles.sh` stops on any
other tag; the workflow checks that the template differs from the fork point by exactly these added lines.

## Local check

The bundle images must be pullable. `make catalog-validate` renders and validates a
catalog with the single bundle `BUNDLE_IMG`; CI runs it on every push with a local
registry. By hand:

```sh
make bundle VERSION=0.2.0
podman run -d --rm --name lsn-registry -p 127.0.0.1:5000:5000 docker.io/library/registry:3
podman build -f bundle.Dockerfile -t localhost:5000/lsn-operator-bundle:v0.2.0 .
podman push --tls-verify=false localhost:5000/lsn-operator-bundle:v0.2.0
make catalog-validate BUNDLE_IMG=localhost:5000/lsn-operator-bundle:v0.2.0 OPM_RENDER_FLAGS=--use-http
podman stop lsn-registry
```
