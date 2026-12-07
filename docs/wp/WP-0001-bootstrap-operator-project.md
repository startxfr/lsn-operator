# WP-0001: Bootstrap the operator project

- Status: draft
- Owner: –
- Created: 2026-12-07 · Updated: 2026-12-07
- Related: [ADR-0002](../adr/ADR-0002-kubernetes-operator-in-go.md),
  [lsn-startx-context WP-0002](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0002-lsn-operator-bootstrap.md)

## Objective

Decide and set up the structure of the project, so that the first controller
can be written: framework, API design, repository layout, build and test
tooling, each choice recorded in an ADR.

## Scope

- In: the open questions listed in ADR-0002, repository layout, Go version,
  Makefile, linting, unit and envtest tests, CI, container image build.
- Out: implementing the product controllers (later WPs).

## Tasks

- [ ] ADR: scaffolding framework (Kubebuilder or Operator SDK).
- [ ] ADR: API design and first CRDs (group, versions, resources).
- [ ] ADR: reconciliation strategy (upstream charts versus owned manifests).
- [ ] ADR: shared services (provided by the operator or referenced).
- [ ] ADR: distribution and supported Kubernetes versions.
- [ ] Scaffold the project, CI and a first no-op controller tested on kind.

## Done criteria

- The ADRs above are `accepted`.
- `make test` and `make build` pass in CI; the operator runs on the kind cluster
  of `lsn-startx-context` and reconciles an empty resource.

## Upstream contribution

None: no upstream equivalent.

## Notes

Inputs: the Kubernetes section of the
[repository map](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/la-suite-numerique-map.md#installing-the-suite-on-kubernetes)
and the upstream charts (`docs`, `drive`, `meet`, `desk`, `find`, `menshen`, `conversations`…).
