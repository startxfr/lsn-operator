# WP-0008: ProConnect identity provider

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-10 · Updated: 2026-12-21
- Target: `v0.12` (moved on 2026-12-21: `v0.11.0` does not configure ProConnect); before that `v0.11` (2027-02-19), first planned for `v0.6` and then `v0.8`, moved by
  lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md)
  (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [WP-0004](WP-0004-identity.md) (identity, done in `v0.7.0`; these tasks come
  from it), [ADR-0007](../adr/ADR-0007-identity-keycloak-admin-api.md),
  [ADR-0014](../adr/ADR-0014-keycloak-database-modes-and-external-levels.md),
  [user guide: identity](../user-guide/identity.md),
  lsn-startx-context [ADR-0011](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0011-identity-federation-keycloak-broker.md)
  and [WP-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0007-identity-keycloak-realm.md)

## Objective

A `Suite` in public-sector mode (`identity.mode: public-sector`) gets ProConnect as the
identity provider of its realm, with the first-login flow and mappers that the realm of
WP-0004 already prepares, reconciled through the Admin API like the rest of the realm.

## Scope

- In:
  - the ProConnect identity provider of the realm, from `identity.proconnect`
    (environment `integration`, `internet` or `rie`, `clientSecretRef`);
  - its first-login mappers and the redirect and post-logout URIs to register, given in
    the status;
  - the nonce check on the ProConnect integration platform.
- Out: the realm, its clients, the user profile (`siret`, `proconnect_roles`) and the
  operator's copy of first-broker-login, done in WP-0004 (`v0.5`); the ProConnect
  registration itself, done by hand by the user.

## Decisions of 2026-12-13

- **The operator side is built and tested in `v0.11` against a stand-in identity provider only.** The real run needs a
  ProConnect client for the integration platform, which the DataPass procedure gives, and the user starts DataPass later:
  the test against the real platform most likely comes after `v0.11`, and the `v0.11` notes say that it is pending DataPass.
- **No real ProConnect account on a cluster where Keycloak is still served over HTTP** (lsn-security): the tokens and
  the account data that cross it would be readable on the cluster network. The stand-in provider in the e2e tests is fine.
  The OpenShift half of the HTTPS of Keycloak (WP-0013 D1) is in `v0.11`, the Kubernetes half in `v0.12`, so the real run
  is possible on OpenShift first.

## Decisions of 2026-12-21 (user, through lsn-main)

- **`v0.11.0` does not configure ProConnect.** A `Suite` in public-sector mode runs as a private realm, its ProConnect client
  Secret is not read, and the warning condition `ProConnectNotConfigured` says so; nothing is refused. The tasks below move
  to `v0.12`.
- **A brokered realm needs a fixed Keycloak**: the Red Hat build of Keycloak 26.6.10 or later, or community Keycloak 26.8.3
  or later (CVE-2026-127227, a takeover of an account through a brokered login). `v0.11.0` documents it; `v0.12` checks it.

## Tasks

Moved from WP-0004 on 2026-12-10 (user decisions: 2026-12-09, first to `v0.6` and then
to `v0.8`; 2026-12-10, ADR-0023, to `v0.11`; `v0.5` ships in private mode):

- [ ] ProConnect IdP, from lsn-startx-context
      `environments/openshift/identity-test/proconnect/70-idp-job.yaml`: endpoints and JWKS
      from the discovery document of `integration`, `internet` or `rie`; RS256;
      `forwardParameters: claims`; first-login mappers (`usual_name`, `siret`); immutable
      client ID; the redirect and post-logout URIs to register given in the status.
- [ ] Configure the ProConnect integration platform as a generic OIDC identity provider
      (`v0.12`, moved 2026-12-21, before that `v0.11` and `v0.8`). Check that it handles:
  - [x] userinfo returned as a signed JWT (Keycloak side, fake upstream; to repeat with the real platform);
  - [ ] `nonce`, and a `state` of at least 32 characters (`state` is 238 characters, **`nonce` is 22**: below the minimum, see the ProConnect section of lsn-startx-context WP-0007).
        Merged with the earlier task of this WP: test the 22-character Keycloak nonce on the
        ProConnect integration platform (minimum 32 documented); fall back to
        `disableNonce: true` only if ProConnect accepts it;
  - [x] no extra authorize parameter (`Y000400`) (the request carries only the six standard parameters; to repeat with the real platform);
  - [ ] `acr` requested through `claims` (not sent by default; possible by forwarding the `claims` parameter of the application, see the ProConnect section of lsn-startx-context WP-0007);
  - [x] logout via `session/end` (Keycloak sends `id_token_hint`, `state` and `post_logout_redirect_uri`; to repeat with the real platform).
      (moved from lsn-startx-context WP-0007, 2026-12-11; the ticked checks were made there, on a fake upstream)
- [ ] Write the DataPass procedure: one ProConnect client per tenant realm, filed on behalf of
      the administration, with STARTX as the technical contact.
      (moved from lsn-startx-context WP-0007, 2026-12-11)
- [ ] e2e on kind with a stand-in OpenID Connect provider for ProConnect (`v0.12`).
- [ ] The run on the SNO lab against the ProConnect integration platform: pending DataPass (the user starts it later),
      and Keycloak over HTTPS (D1).
- [ ] `v0.12` (decision of 2026-12-21): the operator reads the version of the Keycloak that runs (managed, or external through
      the Admin API) and raises a condition when a realm of a `Suite` brokers an identity provider and that version is below the
      minimum (Red Hat build of Keycloak 26.6.10, community 26.8.3; CVE-2026-127227). Until then the minimum is documented in
      the compatibility matrix and the identity guide.

## Done criteria

- On kind, with a stand-in provider, a user signs in to an app of a public-sector `Suite` and lands with the `siret` and
  `usual_name` mapped (`v0.12`).
- On the SNO lab, a user signs in to an app of a public-sector `Suite` through the
  ProConnect integration platform, and lands with the `siret` and `usual_name` mapped (after DataPass).

## Upstream contribution

None.
