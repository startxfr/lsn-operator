# ADR-0018: FileScanner in a Suite

- Status: accepted (2026-12-10: scope by the user, technical points by lsn-main)
- Date: 2026-12-10
- Deciders: STARTX La Suite numérique team; user decisions of 2026-12-10 (the webhook
  patch in the forks, a STARTX fork of file-scanner, one scanner per `Suite`) and
  lsn-main's (the broker, the backends out of scope, the freshclam mirror, who does the
  app and chart work), both relayed by lsn-main
- Related: [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md),
  [ADR-0017](ADR-0017-suite-composition.md),
  [ADR-0019](ADR-0019-networkpolicies-of-a-suite.md),
  [WP-0005](../wp/WP-0005-wave-1-apps.md) (`v0.8`), lsn-startx-context
  `docs/analysis/v0.8-filescanner-and-networkpolicies.md` (lsn-assist's study of
  2026-12-10) and [WP-0008](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0008-mvp-integration-openshift.md)
  (EICAR rejected)

## Context and problem

Docs and Drive check uploaded files through django-lasuite's malware detection. Both run
its Dummy backend today: every file is reported safe at once. `Suite.spec.apps.fileScanner`
exists in the API since `v0.3`, and the `FileScanner` kind too, but nothing deploys it.
The project's scanner is `suitenumerique/file-scanner`: an API (`app`), a worker, ClamAV
and a broker, with a Helm chart. django-lasuite has a `FileScannerBackend` in the versions
that Docs and Drive pin.

lsn-assist's study found that the verdict never reaches the apps: the scanner posts it to
the webhook view of django-lasuite (`lasuite.malware_detection.urls`), which neither
Docs nor Drive mounts. Upstream Drive has an open pull request (#818) for it, Docs nothing.
The chart also fixes the ClamAV user and group IDs, which OpenShift's `restricted-v2`
refuses. We must decide where the scanner runs, how the apps trust it and reach it, where
its queue lives, when the apps switch to it, and where the code and chart fixes go.

## Considered options

Where the scanner runs:

1. One scanner per `Suite`, in its namespace, created by the `Suite`.
2. One scanner per platform, shared by its `Suite`s, like OpenSearch.

App and chart fixes:

1. Patch Docs and Drive in the forks now, and file-scanner in a STARTX fork.
2. Wait for upstream (Drive #818, nothing for Docs), and use the upstream chart with
   release values only.

Queue of the scanner:

1. The bundled Redis of the chart, without persistence.
2. The durable Valkey of the `Suite`, on a database index of its own.

## Decision

One scanner per `Suite` (user, 2026-12-10), the fixes in the forks now (user), the queue
on the durable Valkey (lsn-main).

**The resource.** When `Suite.spec.apps.fileScanner.enabled` is true, the `Suite` creates
the `FileScanner` resource `filescanner` in its namespace, as it does for the other apps
([ADR-0017](ADR-0017-suite-composition.md): field manager `suite`, controller reference, no
adoption, `AppsReady`). The `FileScanner` controller renders the chart of the suite release
with the generic app reconciler. It has no hostname: the scanner is reached inside the
cluster only, and its chart's ingress stays off.

**The chart and images.** A STARTX fork `lsn-file-scanner`, created by the user (rule R2),
carries the OpenShift fixes in its chart (the ClamAV and exav security contexts, so that
clamd runs under the random user of `restricted-v2`), not only in release values (user,
2026-12-10). Its chart is published to `oci://quay.io/startx_lsn/charts/file-scanner` and
pinned by digest in the suite release, like the other charts. The images are the
upstream ones, pinned by digest, unless a code fix needs a STARTX build. Components that
receive a placement: `app`, `worker`, `clamav`.

**The webhook in the apps.** The webhook route of django-lasuite is added in the forks
`lsn-drive` and `lsn-docs` now, as close as possible to upstream Drive #818 so that it
stays mergeable, and offered upstream after `v1.0` (user, 2026-12-10; rule R6 applies to
that pull request). New STARTX images and chart versions follow. This app and chart work is
lsn-assist's, reviewed by lsn-operator and lsn-main (lsn-main, 2026-12-10).

**Trust: Ed25519 key pairs, no shared secret.** The operator generates,
once, and keeps in the Secret `<suite>-filescanner-keys` owned by the `Suite`:

- one key pair per consuming app (`docs`, `drive`): the app signs each request to the
  scanner with its private seed; the scanner knows the public keys in `JWT_ISSUER_KEYS`
  (`docs:<public>,drive:<public>`);
- the scanner's own signing key and key ID (`JWT_SIGNING_KEY`, `JWT_SIGNING_KID`): it
  signs the verdicts, and the apps fetch its public half from
  `<base_url>/.well-known/jwks.json`.

The keys are never rotated silently: a missing key is generated, an existing one is kept.
Deleting the Secret regenerates all of them at once, and the pods roll with the
connections hash.

**Wiring the apps.** The connection Secret `<suite>-<app>-apps` of Docs and Drive gets
the URL of the scanner (`http://<filescanner Service>.<namespace>.svc`), the app's issuer
name and private seed, and the app's webhook base URL: the internal Service of its backend,
so that verdicts stay in the namespace ([ADR-0019](ADR-0019-networkpolicies-of-a-suite.md)
allows it). The apps' charts build `MALWARE_DETECTION_PARAMETERS`, a JSON value, from these
keys with `$(VAR)` expansion, so that the private seed never sits in the values (chart work
of the forks). The scanner's values list the S3 host of the presigned URLs in
`ALLOWED_URL_HOSTS` and the apps' internal backend hosts in `SSRF_ALLOWED_HOSTS`.

**When the apps switch.** Docs and Drive use `FileScannerBackend` only once the
`FileScanner` of their `Suite` is `Available`; until then, and when the scanner is
disabled, they keep the Dummy backend. The Dummy backend is a security gap: every file is
reported safe. The compatibility notes and the deploying-apps guide say so, and
`Suite.status.apps` shows whether the scanner is in use.

**The queue.** The worker's broker is the durable Valkey of the `Suite`, on a database
index of its own, as each app has its own index today
([ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md)): the `Suite` writes the
connection Secret `<suite>-filescanner-durable-cache`, and the chart's bundled Redis is
off. A restart of the worker keeps the queued scans. The two analysis CronJobs of Drive
resubmit the analyses that stay pending or processing.

**Out of scope** (lsn-main, 2026-12-10): the ICAP and JCOP backends, the exav engine, and a
scanner per platform. The signatures come from `freshclam` in the ClamAV pod, which needs
outbound HTTPS to the ClamAV mirrors: on a cluster without that access, a mirror is a
documented prerequisite, set through the values, not operator work.

## Consequences

- Good: uploads to Docs and Drive are scanned, and the EICAR test file is refused (the
  `v0.8` gate). No secret is shared between the apps and the scanner, and the private
  seeds stay in Secrets.
- Good: one scanner per `Suite` follows the `Suite` boundary of the other apps, and its
  NetworkPolicy stays inside the namespace.
- Bad: about 3.2 GiB of memory requests per `Suite` (ClamAV 2 GiB). Two `Suite`s fit on the
  SNO lab; a platform with many small `Suite`s pays it each time.
- Bad: three forks change (Docs, Drive, file-scanner), with new images and a new suite
  release before the operator work can be tested end to end.
- Follow-up: [WP-0005](../wp/WP-0005-wave-1-apps.md) `v0.8` steps; the fork
  `lsn-file-scanner` (user) and the app patches (lsn-assist); the upstream pull requests
  after `v1.0` need a decision recorded in lsn-startx-context (R6).
