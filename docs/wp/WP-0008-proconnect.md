# WP-0008: ProConnect identity provider

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-10 · Updated: 2026-12-10
- Target: `v0.11` (2027-02-19), first planned for `v0.6` and then `v0.8`, moved by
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

## Tasks

Moved from WP-0004 on 2026-12-10 (user decisions: 2026-12-09, first to `v0.6` and then
to `v0.8`; 2026-12-10, ADR-0023, to `v0.11`; `v0.5` ships in private mode):

- [ ] ProConnect IdP, from lsn-startx-context
      `environments/openshift/identity-test/proconnect/70-idp-job.yaml`: endpoints and JWKS
      from the discovery document of `integration`, `internet` or `rie`; RS256;
      `forwardParameters: claims`; first-login mappers (`usual_name`, `siret`); immutable
      client ID; the redirect and post-logout URIs to register given in the status.
- [ ] ProConnect nonce: test the 22-character Keycloak nonce on the ProConnect
      integration platform (minimum 32 documented); fall back to `disableNonce: true` only
      if ProConnect accepts it.
- [ ] e2e on kind with a stand-in OpenID Connect provider for ProConnect, and the run on
      the SNO lab against the ProConnect integration platform.

## Done criteria

- On the SNO lab, a user signs in to an app of a public-sector `Suite` through the
  ProConnect integration platform, and lands with the `siret` and `usual_name` mapped.

## Upstream contribution

None.
