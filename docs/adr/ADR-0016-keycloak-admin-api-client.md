# ADR-0016: Keycloak Admin API client

- Status: accepted
- Date: 2026-12-09
- Deciders: STARTX La Suite numérique team (user decision of 2026-12-09)
- Related: [ADR-0007](ADR-0007-identity-keycloak-admin-api.md),
  [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md),
  [WP-0004](../wp/WP-0004-identity.md) (T5)

## Context and problem

ADR-0007 has the operator reconcile the platform Keycloak through the Admin API: the
bootstrap of the `lsn-operator` client in `master`, then for each `Suite` a realm, its user
profile, a copy of the first-broker-login flow, one client per app with its secret,
mappers, default client scopes and the roles of `serviceaccount-messages`; ProConnect adds
an identity provider and its mappers in `v0.6`. That is about 30 Admin calls on realms,
users/profile, authentication flows, clients, client secrets, client scopes, protocol
mappers, service-account role mappings and identity providers, plus the token endpoint
(password grant for the bootstrap, client credentials afterwards). The client must trust
a CA given by `caSecretRef`, tell 401, 403, 404 and 409 apart for the conditions, and be
tested against RHBK 26.6 on the SNO and the community Keycloak operator on kind. Which
client does the operator use?

## Considered options

1. **gocloak** (`github.com/Nerzal/gocloak`, Apache-2.0, maintained, about 330 methods,
   tested against Keycloak 26.8). It covers every call above, the user profile, the flows
   and the client secrets included. `v15.0.0` needs Go 1.26, the version of this project;
   `v15.1.0` (2026-11-21) needs Go 1.27.
2. **A small internal package** over `net/http` and `encoding/json`: only the calls above,
   typed with the fields the operator manages, errors typed by status code. No new
   dependency, but about 800 lines to write and keep up with Keycloak.
3. **A client generated** from the OpenAPI document that Keycloak publishes for the Admin
   API (for example with `oapi-codegen`): complete, but several thousand generated lines,
   and the document has gaps and loose types for representations with free-form maps.

## Decision

Chosen option 1, gocloak (user decision of 2026-12-09, against the internal package first
proposed): it already covers every call the operator needs and is maintained, so the
operator does not write and maintain its own Admin API client.

gocloak stays behind a small internal interface in `internal/keycloak`:

- the reconcilers depend on that interface only, compare only the fields the operator
  declares, check the ownership tag on every object, and use fakes in their unit tests;
- the wrapper is the single place for the token source (password grant for the
  bootstrap, client credentials afterwards), the TLS trust of `caSecretRef`, the timeouts,
  and the mapping of 401, 403, 404 and 409 to typed errors for the conditions.

## Consequences

- Good: no Admin API client to write; new calls (People in wave 2, ProConnect in `v0.11`)
  are mostly there already; the interface keeps gocloak's types out of the reconcilers.
- Bad: new direct dependencies in an operator that holds cluster-wide RBAC and the
  Keycloak admin credentials: `github.com/Nerzal/gocloak/v15`, `github.com/go-resty/resty/v2`
  and `github.com/golang-jwt/jwt/v5`; OpenTelemetry (`go.opentelemetry.io/otel`, already
  an indirect dependency through Kubernetes) moves from `v1.45.0` to `v1.47.0`.
  govulncheck on the module with gocloak `v15.0.0` (2026-12-09) finds nothing new, and
  two fewer findings, those of `otel` and `otel/trace` fixed in `v1.47.0`.
- Bad: the gocloak version is tied to the Go version: the operator pins `v15.0.0` while it
  builds with Go 1.26, and moves to `v15.1` or later together with Go 1.27.
- Follow-up: WP-0004 T5 adds the dependency and `internal/keycloak` with the token source
  and the calls of T8 (bootstrap) first; T9 and T10 add theirs. The Keycloak versions
  tested are recorded in [compatibility](../compatibility.md).
