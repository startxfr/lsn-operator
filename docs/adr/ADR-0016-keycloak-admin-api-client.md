# ADR-0016: Keycloak Admin API client

- Status: proposed
- Date: 2026-12-09
- Deciders: STARTX La Suite numérique team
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
   tested against Keycloak 26.8). It covers every call above. `v15.0.0` needs Go 1.26, the
   version of this project; `v15.1.0` (2026-11-21) already needs Go 1.27. It brings
   `go-resty/resty/v2`, `golang-jwt/jwt/v5` and OpenTelemetry tracing as direct
   dependencies.
2. **A small internal package** `internal/keycloak` over `net/http` and `encoding/json`:
   only the calls above, typed with the fields the operator manages, the token from
   `golang.org/x/oauth2/clientcredentials` (already in the module graph), errors typed by
   status code.
3. **A client generated** from the OpenAPI document that Keycloak publishes for the Admin
   API (for example with `oapi-codegen`): complete, but several thousand generated lines,
   and the document has gaps and loose types for representations with free-form maps.

## Decision

Proposed: option 2, a small internal package, because:

- the operator uses a stable subset of about 30 calls, and the reconcilers need their
  own types anyway: they compare only the fields that the operator declares (ADR-0007)
  and check the ownership tag on every object;
- no new third-party dependency in an operator that holds cluster-wide RBAC and the
  Keycloak admin credentials, and no tie between the operator's Go version and a
  library's minimum (gocloak raised it one minor release after `v15.0.0`);
- TLS with the CA of `caSecretRef`, timeouts and the mapping of 401, 403, 404 and 409 to
  conditions are written once, in one place, without going through resty's hooks.

Option 1 stays the fallback if the subset grows well beyond the list above (for example
for People in wave 2): its types can then replace the internal ones call by call.

## Consequences

- Good: a small, readable client; unit tests with `httptest` replaying recorded Keycloak
  answers; the same code tested on kind (community operator) and on the SNO (RHBK).
- Bad: about 800 lines to write and keep up with Keycloak changes ourselves; each new
  call needs its representation typed by hand.
- Follow-up: WP-0004 T5 creates `internal/keycloak` with the token source and the calls of
  T8 (bootstrap) first; T9 and T10 add theirs. The versions tested are recorded in
  [compatibility](../compatibility.md).
