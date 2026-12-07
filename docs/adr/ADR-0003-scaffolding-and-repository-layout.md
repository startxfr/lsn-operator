# ADR-0003: Scaffolding, API group and repository layout

- Status: accepted
- Date: 2026-12-07
- Deciders: STARTX La Suite numérique team
- Related: [ADR-0002](ADR-0002-kubernetes-operator-in-go.md), [ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md),
  [WP-0001](../wp/WP-0001-bootstrap-operator-project.md)

## Context and problem

ADR-0002 chose Go but left the scaffolding tool, the API group and the layout open.
The operator has to ship as an OLM bundle on OperatorHub.io and community-operators,
and it has to run on OpenShift and plain Kubernetes.

## Considered options

1. Operator SDK CLI (Go plugin, Kubebuilder `go/v4` layout).
2. Plain Kubebuilder, plus `operator-sdk` only to generate the bundle.

## Decision

Chosen option 1: it covers the bundle, `bundle validate` and the scorecard that
the community catalogs require, on the same layout as Kubebuilder.

- **API group** `lasuite.startx.fr`, first version `v1alpha1`. Kinds are listed in
  [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md).
- **One binary**, one manager, one controller per kind, leader election on.
- **Validation in the CRD schema** (OpenAPI and CEL `x-kubernetes-validations`).
  No admission webhook in `v1alpha1`. The move to `v1beta1` needs no conversion webhook
  ([ADR-0011](ADR-0011-api-versioning-and-conversion.md)).
- **Layout:**

  ```text
  api/v1alpha1/              types and CEL rules
  internal/controller/       one package per kind
  internal/release/          suite release manifests: fetch, verify, resolve
  internal/chart/            chart pull, render, server-side apply, prune
  internal/component/        postgresql, valkey, opensearch, objectstorage
  internal/keycloak/         Admin API client and realm reconciler
  internal/platform/         OpenShift/Kubernetes and provider CRD detection
  config/                    kustomize bases (CRDs, RBAC, manager, samples)
  bundle/                    generated registry+v1 bundle
  catalog/                   file-based catalog
  test/e2e/                  end-to-end tests on kind
  docs/                      ADRs, WPs, architecture, user guide
  ```

- **Go**: latest stable release at scaffold time, pinned in `go.mod` and CI.
  controller-runtime matches the Kubernetes version of OCP 4.22.
- **Images** on `quay.io/startx_lsn`, the STARTX artifact organisation (lsn-startx-context [ADR-0015](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0015-startx-artifact-registry.md)):
  `lsn-operator`, `lsn-operator-bundle`, `lsn-operator-catalog`. The base image is
  UBI 9 micro, which keeps a later Red Hat certification of the operator image open.
  Built for `amd64` and `arm64`.
- **Tests**: unit tests, envtest for controllers, e2e on kind in CI. OpenShift e2e
  runs on the SNO lab of lsn-startx-context WP-0003.
- **CI**: GitHub Actions. Lint (golangci-lint), test, build, `bundle validate` with
  the operatorframework suite, scorecard, and a gitleaks secret scan (lsn-startx-context
  [ADR-0018](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0018-secret-scanning-pre-commit-hook.md)).
- **Commits**: Conventional Commits, signed (`-S`), on `<type>/<slug>` branches.

## Consequences

- Good: standard layout that contributors and the community catalog reviewers know.
- Good: no webhook means no certificate management and fewer OLM v1 constraints.
- Bad: cross-field rules that CEL cannot express wait for a webhook in a later version.
- Every repository description on `quay.io/startx_lsn` states that it is a STARTX
  project built on La Suite numérique, not an official DINUM or ANCT one.
- Follow-up: scaffold in [WP-0001](../wp/WP-0001-bootstrap-operator-project.md).
