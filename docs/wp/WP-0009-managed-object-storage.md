# WP-0009: Managed object storage (ObjectBucketClaim, ODF)

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-10 · Updated: 2026-12-13
- Target: `v1.1`, after `v1.0.0` (user decision of 2026-12-13: there is no ODF on the `v0.12` compact cluster, so managed
  object storage cannot be tested before `v1.0`). First planned for `v0.4`, then `v0.12` (lsn-startx-context WP-0012 and
  [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)).
  Until then an S3 service is external (`managed: false`).
- Related: [WP-0003](WP-0003-infrastructure-components.md) (infrastructure, done in
  `v0.6.0`; this task comes from it), [ADR-0005](../adr/ADR-0005-infrastructure-components.md),
  [ADR-0015](../adr/ADR-0015-infrastructure-implementation-v0-4.md),
  [user guide: infrastructure](../user-guide/infrastructure.md),
  lsn-startx-context [ADR-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0010-infrastructure-providers.md)

## Objective

A `Suite` with `objectStorage` `managed: true` gets one bucket per enabled app from an
ObjectBucketClaim, reachable by the browsers of its apps, and the same connection Secrets
as with an external S3.

## Scope

- In:
  - one ObjectBucketClaim per enabled app, with its CORS rule for the app origin;
  - the S3 exposure for browsers (a Route on OpenShift, an Ingress on Kubernetes);
  - the per-app connection Secrets, in the layout of the external mode;
  - `Retain`/`Delete` of the claims, as for the other components;
  - the ODF (NooBaa) provider check (`ProviderAvailable`, `ProviderMissing`).
- Out: the external S3 (done in `v0.4`, WP-0003); the compact cluster and ODF themselves
  (lsn-startx-context WP-0012).

## Tasks

Moved from WP-0003 on 2026-12-10:

- [ ] S3, managed mode: OBC per app, tested on the compact cluster with ODF; S3 exposure
      for browsers.
- [ ] e2e on kind where an ObjectBucketClaim provider can run, otherwise envtest specs and
      the run on the compact cluster with ODF.

## Done criteria

- On the compact cluster with ODF, a `Suite` with a managed object storage deploys Docs,
  Drive and Messages, and a Drive upload from the browser goes through.

## Upstream contribution

None.

## Notes

Decisions from WP-0003 that the managed mode follows (2026-12-08 and 2026-12-09):

- External credentials Secret (decided 2026-12-08, asked by lsn-assist for the SNO
  baseline): it holds only `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, the keys of
  an ObjectBucketClaim Secret, so that managed and external S3 share one layout. It is
  named by `external.credentialsSecretRef`, in the platform namespace for a
  `SuitePlatform` default and in the `Suite` namespace for a `Suite` override.
- `external.endpoint` is the S3 URL. `external.settings` holds `region`, `bucket.docs`,
  `bucket.drive`, `bucket.messages`, and optionally `signatureVersion` (default
  `s3v4`). No addressing style: Docs and Drive address their bucket path-style on the
  endpoint, the regional one on AWS (checked on the real bucket on 2026-12-09), and have
  no setting for it.
- One bucket per app, as in ADR-0005, possibly under a single IAM user and a single
  credentials Secret. On the SNO: three AWS buckets in `eu-north-1`.
- The operator writes the per-app connection Secrets with the app setting names; the
  credentials Secret is never mounted in an app.
- Drive uploads with the ACL `private` by default (`AWS_S3_UPLOAD_ACL`): accepted by the
  AWS lab bucket at the `v0.7` gate; check it on NooBaa.
