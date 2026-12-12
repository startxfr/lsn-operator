# WP-0010: Hardening before v1.0

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-10 · Updated: 2026-12-11
- Target: `v0.12` (2027-03-05), the hardening before `v1.0.0-rc.1` (2027-03-19) of
  lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)
  (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md),
  the release roadmap, not this WP)
- Related: [WP-0003](WP-0003-infrastructure-components.md) and
  [WP-0004](WP-0004-identity.md) (done in `v0.6.0` and `v0.7.0`; these tasks come from
  them), [ADR-0007](../adr/ADR-0007-identity-keycloak-admin-api.md),
  [ADR-0014](../adr/ADR-0014-keycloak-database-modes-and-external-levels.md),
  [ADR-0015](../adr/ADR-0015-infrastructure-implementation-v0-4.md),
  [user guide: identity](../user-guide/identity.md)

## Objective

The infrastructure and the managed Keycloak keep working through a CA rotation, carry
no secret in clear over the network, expose no admin console publicly, and leave nothing
behind when a platform changes its identity mode.

## Scope

- In: the CA rotations of the CloudNativePG clusters (the `Suite` databases and the
  managed Keycloak database), the managed Keycloak (its lifecycle, resources, TLS from the
  operator, admin console, initial admin).
- Out: the chart-engine follow-ups of `v0.12` (WP-0005), the managed object storage
  (WP-0009), the OLM and community items of `v1.0.0-rc.1` (WP-0006).

## Tasks

Moved from WP-0003 and WP-0004 on 2026-12-10:

- [ ] Follow a rotation of the CloudNativePG CA, for the `Suite` databases (from
      WP-0003) and the managed Keycloak database (from WP-0004 T7):
  - `Suite` databases: the operator copies the `ca.crt` of `<suite>-postgresql-ca` into
    the database connection Secrets and the Docs ConfigMap `<docs>-database-ca`, but only
    on a later reconcile. Since the app pods roll on a change of their connection Secrets
    (connections hash), what remains is to refresh the copies when the CA Secret changes.
    Re-read the CA Secret on its changes, update the copies, and roll the app when
    `ca.crt` changes (a hash in a pod-template annotation).
  - Keycloak database: CloudNativePG renews the CA of `<cluster>-ca`, but the trust Secret
    is only refreshed on a later reconcile and Keycloak reads its truststore at start
    only. Watch or re-read `<cluster>-ca`, update the trust Secret, and roll Keycloak when
    `ca.crt` changes: a hash of it in a pod-template annotation through the resource's pod
    template, if the Keycloak resource supports it, or the deletion of its pod.
  - Review of df81157, lsn-main 2026-12-09.
- [ ] Delete the `Keycloak` resource and its Route or Ingress when the platform moves to
      an external Keycloak (today they stay until the `SuitePlatform` is deleted; from
      WP-0004 T6).
- [ ] A `resources` field on the managed Keycloak, as the components have, instead of the
      lab values (300m and 768Mi requested, 1536Mi limit) written in the `Keycloak`
      resource (from WP-0004 T6).
- [ ] TLS between the operator and Keycloak. The bootstrap sends the initial admin
      password, and later the client secret, over HTTP to the Keycloak Service on port
      8080. Plan a certificate on the Service (the OpenShift service-serving certificate,
      with the service CA as the operator's trust; a certificate from the platform issuer
      on Kubernetes). Until then the NetworkPolicies of `v0.8` (WP-0005) must restrict who
      reaches port 8080 (review of 940ebf8, lsn-main 2026-12-09; from WP-0004 T8).
  - Taken over by WP-0013 D1 (ADR-0025 point 1), in `v0.11` (the user, 2026-12-12).
- [ ] Restrict the admin console. The Route or Ingress exposes `/admin` and the master
      realm publicly: a separate admin hostname (the Keycloak `hostname-admin` option), or
      path rules. Known limitation in the identity guide (from WP-0004 T8).
  - Stays here, in `v0.12`: no WP-0013 task covers it (WP-0013, Scope).
- [ ] With an ADR (user decision of 2026-12-10: written at `v0.12`): the lifecycle of the
      temporary initial admin that the Keycloak operator writes (Keycloak 26 shows it as
      temporary in the console). It is kept, since a new bootstrap and the rotation of the
      client secret need it; the options are to replace it with a permanent break-glass
      admin kept in a Secret, or to keep it as it is. The client secret is rotated by
      deleting its Secret; no periodic rotation (from WP-0004 T8).
  - Superseded: moved to `v0.11` by ADR-0025 point 4 (the user, 2026-12-12); task D3 of WP-0013.

- [ ] Keycloak 9000 (management, health and metrics): the Keycloak operator opens it to
      every source, and [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md) leaves it
      so in `v0.8` (lsn-main, 2026-12-10). Restrict it to monitoring through the
      `Keycloak` resource.
- [ ] Apply PersistentVolumeClaims of the charts (kind, RBAC, a bound claim left as it
      is), for the ClamAV signatures of the file scanner. In `v0.8` the suite release turns
      `clamav.persistence` off: the signatures go to an emptyDir, and chart
      `0.6.0-startx.3` seeds it from the database bundled in the image, then fetches the
      differences (lsn-main, 2026-12-10). The volume must be `ReadWriteMany`, or the emptyDir
      stays: a `ReadWriteOnce` claim makes the chart recreate ClamAV, an outage at every roll
      ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md), 2026-12-11).
      - [ ] A chart change, to propose to the lsn-file-scanner fork (ask lsn-main first):
            chart `0.6.0-startx.4` sets `strategy: Recreate` whenever
            `clamav.persistence.enabled` is true, `ReadWriteMany` included
            (`templates/clamav.yaml`, the `if .Values.clamav.persistence.enabled` block of the
            Deployment). With a `ReadWriteMany` volume, ClamAV must roll; until the chart
            changes, the emptyDir stays (lsn-operator, 2026-12-11).
- [ ] The LoadBalancer class and a fixed IP of the inbound SMTP Service of Messages:
      chart `0.1.0-startx.11` has no value for `loadBalancerClass` nor `loadBalancerIP`, so
      `SuitePlatform.spec.network.loadBalancer.class` and `spec.inbound.loadBalancerIP` are
      not applied (`Supported` False, reason `NotApplied`). A chart change to propose to the
      lsn-messages fork (`templates/pymta.yaml`, the Service): ask lsn-main first
      (lsn-operator, 2026-12-11).
- [ ] A non-root user for the spam filter of Messages on Kubernetes in the chart itself:
      chart `0.1.0-startx.11` gives rspamd, its Valkey and its unbound one security context
      with `runAsNonRoot` and no user on Kubernetes, so the Valkey and unbound images run
      as root and are refused. The operator sets `mpa.securityContext.runAsUser` 10001 as a
      default since `6b0d2c2`. A chart change to propose to the lsn-messages fork
      (`templates/mpa.yaml`, `messages.securityContext`): ask lsn-main first (lsn-operator,
      2026-12-11).
- [ ] An app whose Deployment stays unavailable reports `Degraded` with the reason and
      message of the last termination of its pods (`CrashLoopBackOff`, `OOMKilled`, the exit
      code), instead of `Reconciling` until a timeout. Needs `get` and `list` on pods, read
      without cache (the API reader) once a Deployment has been unavailable for a while. Found
      at the `v0.8` e2e: the file scanner of `2027.1.0-alpha.6` exited at start on its
      `MAX_URL_SIZE`, and the `FileScanner` said only `Reconciling` (lsn-main, 2026-12-10).
- [ ] Egress NetworkPolicies: not in `v0.8` (user, 2026-12-10). Decide whether and how,
      with an ADR: each customer's S3, registry and proxy, the ClamAV mirrors, and the load
      balancer address that the back-channel logout goes through.
  - Replaced by WP-0013 N2 and ADR-0025 point 6, in `v0.11` (the user, 2026-12-12).
- [ ] `v0.12` (user decisions of 2026-12-10, then ADR-0023): chart engine follow-ups, moved from
      [WP-0002](WP-0002-chart-engine-and-suite-releases.md) on 2026-12-09:
  - [ ] apply `spec.chart` overrides (today reported as `Supported=False`, reason
        `ChartOverride`, and the release chart is used);
  - [ ] HTTP chart repositories, for a `spec.chart` override (the release schema accepts
        `oci://` only);
  - [ ] watches on Routes and Prometheus monitors, so that their drift is corrected at
        once (today the 10-minute resync corrects it);
  - [ ] merge the extra volumes of `spec.values` with the ones the operator sets (the
        database CA, ADR-0015 amendment; in `v0.7` only if Drive or Messages need it): today, when a database has a CA, user
        `backend.extraVolumes` and `yhub.extraVolumes` are dropped and reported as
        `ValuesConflict` (accepted for `v0.4`, lsn-main 2026-12-09). The CA stays in the
        ConfigMap `<app>-database-ca` even once the charts accept secret volumes in their
        Jobs: it is public, and no secret material goes into a volume.
      (moved from WP-0005, 2026-12-11)

## Done criteria

- On kind, a CA rotation of a `Suite` database and of the managed Keycloak database is
  followed by the apps and by Keycloak without a manual step.
- The operator reaches Keycloak over TLS only, and the admin console is not on the public
  host.
- A platform moved to an external Keycloak keeps no managed `Keycloak` resource.

## Upstream contribution

None.
