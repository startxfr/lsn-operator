# lsn-operator

A Kubernetes operator, written in Go, that deploys
[La Suite numérique](https://lasuite.numerique.gouv.fr) (Docs, Drive, Meet,
People, Conversations, Messages…) and the services they share.

Status: **v0.10**. The `SuitePlatform` controller detects the platform, creates or adopts
its namespace, and provides the identity: a managed Keycloak, run by a Keycloak operator
on its own database (a managed CloudNativePG cluster, a database in an existing one, or an
external PostgreSQL), or an external Keycloak, and the OpenSearch shared by its `Suite`s.
A `Suite` provides the infrastructure of its apps, PostgreSQL (CloudNativePG, server
certificate verified), Valkey, external S3 and OpenSearch for Messages, managed or
external, gets its realm and the OIDC clients of its apps, with single sign-on and the
back-channel logout between them (effective in the apps with suite release
`2027.1.0-alpha.11`), writes their connection Secrets, and creates and owns the
resources of its apps: `Docs`, `Drive` and `Messages` deploy each app from the chart of
its suite release on these Secrets, and roll its pods when one of them changes. The
values of an app are set on the `Suite` or on the app, and the `Suite` is `Available`
only when its apps are (`AppsReady`). From `v0.8`, a `Suite` fences its namespace with
NetworkPolicies ([ADR-0019](docs/adr/ADR-0019-networkpolicies-of-a-suite.md)) and can run
a file scanner (ClamAV) that checks the uploads of Docs and Drive
([ADR-0018](docs/adr/ADR-0018-filescanner-in-a-suite.md)). Read the
[architecture overview](docs/architecture.md) first; the chart engine is
[WP-0002](docs/wp/WP-0002-chart-engine-and-suite-releases.md), the release pipeline
[WP-0006](docs/wp/WP-0006-olm-packaging-and-publication.md) (OLM bundle, [catalog](catalog/README.md)).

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

## API

Group `lasuite.startx.fr`, version `v1alpha1` (breaking changes are still allowed, see
[ADR-0011](docs/adr/ADR-0011-api-versioning-and-conversion.md)):

| Kind | Scope | Short name | Purpose |
|---|---|---|---|
| `SuitePlatform` | cluster | `lsp` | One environment: shared Keycloak and OpenSearch, component defaults, network, placement |
| `Suite` | namespace | `ls` | One tenant: suite release, domain, identity, components, apps |
| `Docs`, `Drive`, `Messages`, `FileScanner` | namespace | | One app, created by a `Suite` or on its own |

Examples: [config/samples/](config/samples/).

## Releases

Each `v*` tag publishes, on `quay.io/startx_lsn` (`linux/amd64`):

- `lsn-operator`: the operator image;
- `lsn-operator-bundle`: the OLM bundle;
- `lsn-operator-catalog`: the file-based catalog, channel `candidate-v0` for `0.x`
  ([catalog/README.md](catalog/README.md)).

User guide ([index](docs/user-guide/README.md)): start with
[getting started](docs/user-guide/getting-started.md), then
[deploying an app](docs/user-guide/deploying-apps.md),
[identity](docs/user-guide/identity.md) (Keycloak, its database, external providers),
[infrastructure components](docs/user-guide/infrastructure.md) (PostgreSQL, Valkey, S3:
managed or external, sizes, checks),
[connection Secrets](docs/user-guide/connections.md) (database, caches, object storage,
OIDC) and [troubleshooting](docs/user-guide/troubleshooting.md).

Tested versions of Kubernetes, OpenShift, suite releases and charts:
[docs/compatibility.md](docs/compatibility.md).

The GitHub Release carries the changelog section, the plain manifests (`install.yaml`,
for clusters without OLM), the rendered catalog and the SPDX SBOMs. The three images are
signed with cosign keyless and carry their SBOM as an attestation, both stored as OCI
referrers in the Sigstore bundle format: verify them with cosign v3 or later.

```sh
tag=v0.11.0-rc.2
identity="https://github.com/startxfr/lsn-operator/.github/workflows/release.yml@refs/tags/$tag"
issuer=https://token.actions.githubusercontent.com
cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" \
  "quay.io/startx_lsn/lsn-operator:$tag"
cosign verify-attestation --type spdxjson --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" "quay.io/startx_lsn/lsn-operator:$tag"
```

## Development

Requirements: Go (version in `go.mod`), `kubectl`, and for the e2e tests `kind` and
`helm`, with `vm.max_map_count` at 262144 at least on the host, for OpenSearch
(`sudo sysctl -w vm.max_map_count=262144`).

```sh
make build          # generate code and CRDs, then build bin/manager
make test           # unit tests and API validation tests (envtest)
make lint           # golangci-lint
make check          # before a commit: test, lint, check-api-text, check-api-docs (api.md matches the types), then tidy-check (go.mod and go.sum tidy)
make crd-docs       # regenerate docs/reference/api.md after an API change
make test-e2e       # build, load and deploy the operator on kind, then test it
make install        # install the CRDs in the current kubectl context
```

The Go doc comments of the API types become the CRD descriptions that users read with
`kubectl explain`. Write them so they explain the behaviour on their own, without citing
an ADR; `make check-api-text` (run by `make bundle` and the Tests workflow) enforces it on
the CRDs and the CSV. ADR references belong in `docs/` and in comments that do not become
descriptions.

The e2e tests run on a kind cluster of their own, `KIND_CLUSTER` (default
`lsn-operator-e2e`), created with the node image pinned by
[lsn-startx-context](https://github.com/startxfr/lsn-startx-context) (`environments/kind`).
They end with `make undeploy`, which removes the CRDs and every lasuite object, so never
point them at the shared `lsn` cluster. They use their own kubeconfig,
`bin/e2e.kubeconfig`; `make cleanup-test-e2e` deletes the cluster.

With rootless podman (RHEL 9), two steps need help:

- `kind create` fails with `requires setting systemd property "Delegate=yes"` when the shell
  runs without the delegated cgroup controllers, as a terminal of VS Code does: create the
  cluster in a delegated scope, `systemd-run --user --scope -p Delegate=yes make
  setup-test-e2e`, then run `make test-e2e` as usual.
- `kind load docker-image` fails (`ctr ... import --all-platforms`: *no unpack platforms
  defined*), so the suite cannot load the operator image. Put first on `PATH` a `kind`
  script that, for `load docker-image <image> --name <cluster>`, runs `podman save <image> |
  podman exec -i <cluster>-control-plane ctr --namespace=k8s.io images import --no-unpack -`
  and hands every other command to the real `kind`.

## Decisions and work

- All the documentation, by what you want to do: [docs/](docs/README.md)
- Architecture overview: [docs/architecture.md](docs/architecture.md)
- Architecture decisions: [docs/adr/](docs/adr/)
- Work packages: [docs/wp/](docs/wp/)
- STARTX contribution context and rules:
  [startxfr/lsn-startx-context](https://github.com/startxfr/lsn-startx-context)
  ([ADR-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0007-lsn-operator.md))

Images, bundle, catalog and suite releases are published on `quay.io/startx_lsn`.
This is a STARTX project built on La Suite numérique, not an official DINUM or ANCT one.

## License

MIT, see [LICENSE](LICENSE).
