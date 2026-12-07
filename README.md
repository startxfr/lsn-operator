# lsn-operator

A Kubernetes operator, written in Go, that deploys
[La Suite numérique](https://lasuite.numerique.gouv.fr) (Docs, Drive, Meet,
People, Conversations, Messages…) and the services they share.

Status: **design done, no code yet**. Read the
[architecture overview](docs/architecture.md) first; the scaffold is
[WP-0001](docs/wp/WP-0001-bootstrap-operator-project.md).

In short: a cluster-scoped `SuitePlatform` (shared Keycloak and OpenSearch, provider
defaults, placement) and one namespaced `Suite` per tenant, which creates one resource
per app. Apps are deployed from the upstream charts at the version of a suite release
pulled from OCI, rendered in-process and server-side applied. Distributed as an OLM
bundle without dependencies, on OpenShift 4.22 and Kubernetes.

## Why

Upstream provides one Helm chart per product but no way to install the whole
suite: about ten charts must be installed by hand, in order, and wired to a
shared OIDC provider, PostgreSQL, Redis and S3. See the
[repository map](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/la-suite-numerique-map.md)
in `lsn-startx-context`.

## Decisions and work

- Architecture overview: [docs/architecture.md](docs/architecture.md)
- Architecture decisions: [docs/adr/](docs/adr/)
- Work packages: [docs/wp/](docs/wp/)
- STARTX contribution context and rules:
  [startxfr/lsn-startx-context](https://github.com/startxfr/lsn-startx-context)
  ([ADR-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0007-lsn-operator.md))

Images, bundle, catalog and suite releases are published on `quay.io/startx-lsn`.
This is a STARTX project built on La Suite numérique, not an official DINUM or ANCT one.

## License

MIT, see [LICENSE](LICENSE).
