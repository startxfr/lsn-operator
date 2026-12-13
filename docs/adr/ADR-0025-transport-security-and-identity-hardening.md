# ADR-0025: Transport security and identity hardening

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (decisions of 2026-12-12, on the security audit of lsn-security), lsn-main
- Related: [ADR-0007](ADR-0007-identity-keycloak-admin-api.md),
  [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md),
  [ADR-0016](ADR-0016-keycloak-admin-api-client.md),
  [ADR-0019](ADR-0019-networkpolicies-of-a-suite.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [WP-0010](../wp/WP-0010-hardening-before-v1.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)

## Context and problem

The audit of 2026-12-12 found the managed Keycloak served over plain HTTP inside the cluster (port
8080). Over that link travel:

- the initial admin password and the operator's client secret;
- the realm-admin tokens;
- each app's code exchange, with its client secret and tokens that carry personal data;
- the JWKS. An attacker on the path could replace the signing keys.

**External endpoints:** an external Keycloak, OpenSearch or S3 may be `http://`; Valkey has no TLS;
PostgreSQL may be `require` (no server check) or `disable`.

**Identity:** the realms have no brute-force protection, no password policy and no PKCE. The
temporary master admin is kept and reused for ever. No secret has a rotation procedure.

ADR-0019 decided ingress-only NetworkPolicies for `v0.8`. Egress is left to a later ADR.

## Considered options

1. TLS everywhere by default, with an explicit and visible opt-out per external endpoint.
2. TLS where the provider offers it, plain text otherwise.
3. Rely on an encrypted cluster network (IPsec) and keep HTTP inside.

## Decision

Chosen option 1, with option 3 recommended as well to the cluster operators (lsn-socle) for
SecNumCloud.

1. **Keycloak inside the cluster over HTTPS only.**
   - A certificate on its Service: the OpenShift service-serving certificate, or one from the
     platform issuer on Kubernetes.
   - The operator and the apps use `https://…:8443` with that CA.
   - `httpEnabled` is off.
   - Keycloak trusts `X-Forwarded-*` only from the router addresses (`proxy-trusted-addresses`).
2. **External endpoints are `https`, and the database is `verify-full`, by default.**
   - An `insecure: true` on one endpoint allows plain text, or `require`. It sets a Warning condition
     that names the endpoint.
   - Valkey supports `rediss://`.
   - Each external component accepts a `caSecretRef`.
   - The operator no longer writes a database connection Secret before the CA exists.
3. **Realms and clients.**
   - Realms get brute-force protection, a password policy and refresh token rotation.
   - Clients get PKCE `S256`, set in the values of the apps that support it.
   - The drift check of a client covers `implicitFlowEnabled` and the PKCE setting.
   - Redirect URIs never accept `*` in the host.
4. **The initial master admin** is disabled once the operator's own client works. A new bootstrap
   needs a credential that a person gives, in a Secret that the operator deletes after use.

   **User decision of 2026-12-13: strict.** The initial admin is disabled as soon as the client of the operator works, with no
   opt-out and no grace period; an admin of its own for the console is made by the cluster admin.

   Done in `v0.11` (D3): the initial admin of a Keycloak that the operator runs is disabled by the pass that bootstraps its
   client, or by the first pass after an upgrade; an admin that a person gives in the Secret `<keycloak>-bootstrap-admin` is
   used first, deleted after use and never disabled; the admin of a Keycloak of the customer is never touched. The console is
   left without an admin by this: an admin of your own is made with the `bootstrap-admin` command of Keycloak (the user that it
   makes is temporary: create a normal admin with it, then delete it).

   The order avoids a lock-out: the client is recorded before the initial admin is disabled, the Admin API must accept the client,
   the legacy client of `v0.5` is deleted while the initial admin still works, and the retirement is recorded last. An initial
   admin that a person enables again is not disabled again, and a new database of Keycloak gets its new initial admin disabled.
   Only "Account disabled" is recorded as retired: the other refusals (`invalid_grant` is also a wrong password or a lockout)
   are a note at every pass. The old client of `v0.5` is deleted with an admin of the target, through a mark that survives a crash,
   since the own client of the platform cannot delete a client of the master realm.

   This takes up the decision that [WP-0010](../wp/WP-0010-hardening-before-v1.md) planned for
   `v0.12`, and moves it to `v0.11` (the user, 2026-12-12).
5. **Secrets keep their meaning across the life of a `Suite`, and can be rotated.**
   - Generated Secrets that protect data (the `SALT_KEY` of Messages, the Django `SECRET_KEY`s) carry
     the label of the `Suite`, and are kept with its data when it is deleted with `Retain`.
   - Every generated secret can be rotated by an annotation on its resource. Rotation follows a
     written procedure: the Keycloak client secrets, the database and Valkey passwords, and
     `SALT_KEY` in its list form.
6. **Egress NetworkPolicies** (the follow-up of ADR-0019).
   - Each `Suite` namespace denies egress by default.
   - It allows DNS, the platform namespace, the API server only for pods that need it, and the
     external endpoints declared in its platform.
   - The cloud metadata address is never allowed.
   - The operator namespace gets its own ingress and egress policies.

## Consequences

- Good: no credential and no token crosses the network in clear, inside or outside the cluster.
- Good: the identity side meets the usual OIDC and ANSSI expectations.
- Bad: certificates for Keycloak to manage on Kubernetes (the platform issuer); more Warning
  conditions for labs that use plain-text services.
- Bad: egress policies need the list of every outside service of a customer (S3, registry, proxy,
  ClamAV mirrors). A missing entry breaks an app, so they are introduced with an audit mode first.
- Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (tasks N1 to N5, D1 to D8).
