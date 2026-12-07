# lsn-operator

A Kubernetes operator, written in Go, that deploys
[La Suite numérique](https://lasuite.numerique.gouv.fr) (Docs, Drive, Meet,
People, Conversations, Messages…) and the services they share.

Status: **design phase**. No code yet; the project structure is defined in
[WP-0001](docs/wp/WP-0001-bootstrap-operator-project.md).

## Why

Upstream provides one Helm chart per product but no way to install the whole
suite: about ten charts must be installed by hand, in order, and wired to a
shared OIDC provider, PostgreSQL, Redis and S3. See the
[repository map](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/la-suite-numerique-map.md)
in `lsn-startx-context`.

## Decisions and work

- Architecture decisions: [docs/adr/](docs/adr/)
- Work packages: [docs/wp/](docs/wp/)
- STARTX contribution context and rules:
  [startxfr/lsn-startx-context](https://github.com/startxfr/lsn-startx-context)
  ([ADR-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0007-lsn-operator.md))

## License

MIT, see [LICENSE](LICENSE).
