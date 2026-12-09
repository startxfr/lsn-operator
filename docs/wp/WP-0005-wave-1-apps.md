# WP-0005: Wave 1 apps: Docs, Drive, Messages, FileScanner

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-09
- Target: `v0.7` (2027-01-29): Docs, Drive, Messages, `Suite` composition; `v0.8` (2027-02-12): FileScanner, Messages inbound, NetworkPolicies (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0004](../adr/ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0008](../adr/ADR-0008-platforms-and-exposure.md),
  lsn-startx-context [ADR-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0014-deployment-waves-and-mvp.md),
  [WP-0004 to WP-0006](https://github.com/startxfr/lsn-startx-context/tree/main/docs/wp) (charts)
  and [WP-0008](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0008-mvp-integration-openshift.md) (MVP integration)

## Objective

One `Suite` deploys the wave 1 MVP on OCP 4.22 (SNO and compact) and on kind. This
reproduces the manual installation of lsn-startx-context WP-0008, which ends at capability
level I.

## Scope

- In:
  - the four app controllers and their values mapping;
  - cross-app links (Messages → Drive, file-scanner for Docs and Drive);
  - hostnames, Routes and Ingresses;
  - the Messages SMTP LoadBalancer, relay and mail domains;
  - `Suite.status.apps[]`;
  - deciding NetworkPolicies between `Suite` namespaces;
  - the dev and prod example of ADR-0010.
- Out: wave 2 apps, backups and restore (level III).

## Tasks

- [ ] `v0.7`: map `Suite.spec.apps.*` and connection Secrets to each chart's values (Docs, Drive, Messages, file-scanner).
- [ ] `v0.7`: Celery broker on the durable Valkey (ADR-0015 amendment): Drive's
      `DJANGO_CELERY_BROKER_URL` from `durableCache`; for Messages,
      `celery.broker.existingSecret: <suite>-messages-durable-cache` (`urlKey` `url`), the
      option added in the `lsn-messages` fork (95aa3a55, chart `0.1.0-startx.3`, relayed by
      lsn-main on 2026-12-09). `redis.existingSecret` stays the cache and sessions; unset,
      the broker falls back to the redis URL.
- [ ] `v0.7`: Messages: restart `pymta` when its TLS certificate is renewed. The chart
      does it with a `lookup` of the certificate Secret, which is empty when the operator
      renders the chart without cluster access; the operator must set the rollout
      annotation itself (a hash of the Secret) or rely on a reloader. Reported by
      lsn-assist on 2026-12-09.
- [ ] Cross-app wiring: `DRIVE_BASE_URL` for Messages, file-scanner endpoint and JWT keys for Docs and Drive.
- [ ] Drive upload ACL: with ACLs disabled on the bucket (the AWS default), Drive needs
      `AWS_S3_UPLOAD_ACL=default`; its default `private` adds an `x-amz-acl` header to the
      presigned PUTs. An app setting, not an S3 component setting. Reported by lsn-assist on
      2026-12-08, to confirm at the first Drive upload test on the SNO.
- [ ] Exposure: Routes on OpenShift (verify `spec.tls.externalCertificate` on 4.22), Ingress on kind.
- [ ] Chart engine follow-ups, moved from [WP-0002](WP-0002-chart-engine-and-suite-releases.md)
      on 2026-12-09:
  - [ ] apply `spec.chart` overrides (today reported as `Supported=False`, reason
        `ChartOverride`, and the release chart is used);
  - [ ] HTTP chart repositories, for a `spec.chart` override (the release schema accepts
        `oci://` only);
  - [ ] watches on Routes and Prometheus monitors, so that their drift is corrected at
        once (today the 10-minute resync corrects it);
  - [ ] merge the extra volumes of `spec.values` with the ones the operator sets (the
        database CA, ADR-0015 amendment): today, when a database has a CA, user
        `backend.extraVolumes` and `yhub.extraVolumes` are dropped and reported as
        `ValuesConflict` (accepted for `v0.4`, lsn-main 2026-12-09). The CA stays in the
        ConfigMap `<app>-database-ca` even once the charts accept secret volumes in their
        Jobs: it is public, and no secret material goes into a volume.
- [ ] `v0.8`: Messages: LoadBalancer Service from the platform settings, `externalTrafficPolicy: Local`, relay Secret.
- [ ] `v0.8`: decide and implement NetworkPolicies for `Suite` namespaces (ADR if needed).
      Inputs so far (relayed by lsn-main, 2026-12-09):
  - Docs: port 8081 (`internal`) of `<fullname>-media-proxy` only from the yhub and
    y-provider pods (WP-0002 notes).
  - Messages (lsn-messages `devel`, context WP-0006): pymta calls the backend Service over
    plain HTTP on `/api/v1.0/mta/` and `/api/v1.0/inbound/mta/`, which are exempt from
    `SECURE_SSL_REDIRECT`, with a signed short-lived JWT. Allow `backend:80` ingress only
    from the pymta, frontend and router pods, and from the internal doors where they
    exist.
- [ ] Run the lsn-startx-context WP-0008 scenario (single login, Drive attachment in
      Messages, EICAR rejected) on SNO and on a compact cluster.
- [ ] Run two `Suite`s (dev and prod) on tainted node pools of one cluster.

## Done criteria

- The scenario of lsn-startx-context [WP-0008](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0008-mvp-integration-openshift.md)
  passes when driven only by `SuitePlatform` and `Suite` resources.
- The dev and prod `Suite`s run on their own nodes, each with its own Keycloak and
  OpenSearch.

## Upstream contribution

None directly. Chart changes go through lsn-startx-context WP-0004 to WP-0006.
