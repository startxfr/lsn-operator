# ADR-0002: A Kubernetes operator written in Go

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [WP-0001](../wp/WP-0001-bootstrap-operator-project.md),
  [lsn-startx-context ADR-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0007-lsn-operator.md)

## Context and problem

Deploying La Suite numérique takes about ten Helm charts installed in a set
order and wired to a shared OIDC provider, PostgreSQL, Redis and S3, with
cross-application settings (search indexing, token exchange, Docs URLs…).
Nothing upstream manages the suite as a whole, its upgrades or its day-2
operations.

## Considered options

1. Umbrella Helm chart or helmfile.
2. Kubernetes operator written in Go.
3. Operator in another language (Ansible or Helm-based operator SDK, Python/kopf).

## Decision

Chosen option 2: a Kubernetes operator written in Go from the start.

Go is the native language of the Kubernetes ecosystem (controller-runtime,
client-go), gives typed APIs for the custom resources, and avoids a later
rewrite from a Helm- or Ansible-based operator.

Left open, to be decided in [WP-0001](../wp/WP-0001-bootstrap-operator-project.md)
and recorded in following ADRs:

- scaffolding framework (Kubebuilder or Operator SDK);
- API design: one `Suite` resource, per-product resources, or both;
- reconciliation strategy: render the upstream Helm charts, or own the
  manifests;
- how shared services (OIDC, PostgreSQL, Redis, S3, OpenSearch, LiveKit) are
  provided or referenced;
- distribution (OLM bundle, Helm chart, plain manifests).

## Consequences

- Good: one reconciled description of a whole suite installation.
- Bad: more upfront work than a helmfile; the operator must track every
  upstream chart and configuration change.
- Follow-up: the local kind environment of `lsn-startx-context`
  (WP-0001 there) is the first test target.
- Resolved on 2026-12-07: the open points above are decided in
  [ADR-0003](ADR-0003-scaffolding-and-repository-layout.md) to
  [ADR-0010](ADR-0010-environments-and-workload-placement.md); overview in
  [architecture](../architecture.md).
