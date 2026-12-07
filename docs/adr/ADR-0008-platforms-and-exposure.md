# ADR-0008: Supported platforms and exposure

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: lsn-startx-context [ADR-0009](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0009-openshift-target-platforms.md),
  [ADR-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0010-infrastructure-providers.md),
  [ADR-0012](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0012-openshift-support-in-upstream-charts.md),
  [ADR-0014](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0014-deployment-waves-and-mvp.md)

## Context and problem

The target is OCP and OKD 4.22, and kind stays the reference for the charts
(lsn-startx-context ADR-0009). The charts already switch between Ingress and Route with
`openshift: auto|true|false`. Messages needs inbound SMTP through a LoadBalancer, and
browsers must reach S3 for presigned uploads.

## Considered options

1. OpenShift and Kubernetes, OpenShift first-class.
2. OpenShift only.

## Decision

Chosen option 1.

- **Detection**: `SuitePlatform.spec.platform: auto | openshift | kubernetes`. `auto`
  checks for `route.openshift.io/v1`. The result goes to every chart as an explicit
  `openshift: true|false`.
- **Supported versions**: OCP and OKD 4.22, and the Kubernetes minor of OCP 4.22 with
  the two before it (set as `minKubeVersion` in the bundle).
- **HTTP**:
  - On OpenShift, the charts render Routes with edge TLS and router timeouts.
    Certificates come from the router's default certificate. A custom domain uses
    cert-manager, with the Route referencing the Secret through
    `spec.tls.externalCertificate` (to verify on 4.22 in WP-0005).
  - On Kubernetes, the charts render Ingresses with a configurable class and
    cert-manager annotations.
  - Gateway API follows when the charts support it.
- **Hostnames**: `<app>.<Suite.spec.domain>` by default, overridable per app. Keycloak
  uses the platform hostname.
- **TCP/UDP**: `SuitePlatform.spec.network.loadBalancer` holds the class and
  annotations for a MetalLB pool or a cloud NLB. For Messages SMTP (port 25 → 2525), the
  Service uses `externalTrafficPolicy: Local`, and a `Suite` can request a fixed IP.
  LiveKit UDP (wave 2) waits for its own ADR in lsn-startx-context.
- **S3 for browsers**:
  - With OBC, the bucket host is internal, so the operator exposes the S3 service with a
    Route or Ingress on `s3.<domain>`.
  - With external S3, the endpoint must already be public.
  - In both cases the operator sets the bucket CORS rules for the app origins when the
    credentials allow it.
- **Security context**: everything the operator creates itself runs under
  `restricted-v2` / PSS restricted, with no fixed UID and no custom SCC in wave 1.
- **Kubernetes providers**: CNPG, the community Keycloak operator, the OpenSearch
  operator and cert-manager. S3 is external, or Rook OBC.

## Consequences

- Good: e2e tests run on kind in CI. OpenShift is tested on the SNO lab.
- Good: the OperatorHub.io audience includes plain Kubernetes users.
- Bad: two code paths for exposure and providers to test.
- Follow-up: [WP-0005](../wp/WP-0005-wave-1-apps.md) and the e2e suite in
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md).
