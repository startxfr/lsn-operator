# e2e tests

Run on a kind cluster of their own (`make test-e2e`, see the README of the repository). One CI job
per Ordered container ([test-e2e.yml](../../.github/workflows/test-e2e.yml)): keep the focus of
each job and the skip of `other` in step.

| Container | What it proves |
|---|---|
| v1alpha1 API, reconciliation | the CRDs and the first reconcile |
| A Suite with Docs | the infrastructure of a Suite, Docs, sign-in, media, collaboration |
| A managed Keycloak gives a Suite | identity, Docs, Drive, Messages (inbound and outbound mail), the file scanner, the re-scans, the policies |
| A Suite upgrade with a backup | the upgrade gate and the backup before an upgrade, with the Barman Cloud plugin (below) |
| A Suite when CloudNativePG is removed, OpenSearch | the providers |

## Versions chosen for the backup test

The test installs what the operator checks and never installs, each manifest checked by SHA-256 and
its images pinned by digest:

- CloudNativePG 1.31.0, the release of the lab: it revokes CONNECT from PUBLIC on the databases that it creates.
- cert-manager **v1.21.3**, the upstream release, chosen on 2026-12-12: the lab runs the Red Hat
  cert-manager operator 1.21.0, the same minor (lsn-main read it on the lab).
- The Barman Cloud plugin **v0.16.0** for CloudNativePG, in the namespace of the CloudNativePG operator.

A new version is a change of the URL, the SHA-256 and the digests in `backup_test.go`, and a rerun.
`UpgradePathMissing` is tested in envtest only: every published suite release lists the ones before it.
