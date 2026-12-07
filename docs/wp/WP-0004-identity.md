# WP-0004: Identity: Keycloak instance, realms and clients

- Status: draft
- Owner: Christophe Larue
- Created: 2026-12-07 · Updated: 2026-12-07
- Target: `v0.5` (2027-01-08) (lsn-startx-context [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md))
- Related: [ADR-0007](../adr/ADR-0007-identity-keycloak-admin-api.md),
  lsn-startx-context [ADR-0011](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0011-identity-federation-keycloak-broker.md)
  and [WP-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0007-identity-keycloak-realm.md)

## Objective

The `SuitePlatform` provides a Keycloak, managed or external. Each `Suite` gets its realm,
one client per app with its Secret, and in public-sector mode the ProConnect broker. All
of it is reconciled continuously through the Admin API.

## Scope

- In:
  - managed `Keycloak` resource and its CNPG cluster;
  - external Keycloak;
  - the `lsn-operator` admin client bootstrap;
  - Admin API client;
  - realm, clients, `serviceaccount-messages`, mappers;
  - ProConnect identity provider and first-login flow;
  - ownership tagging;
  - other OIDC providers (client Secrets supplied);
  - `IdentityReady` condition.
- Out: the realm content itself, which is validated by hand in lsn-startx-context WP-0007
  and then encoded here. People's resource server (wave 2).

## Tasks

- [ ] Choose the Admin API client (a small internal package, or a maintained library),
      pinned to the RHBK version tested.
- [ ] Managed Keycloak: `Keycloak` resource, database, hostname, `instances`, placement.
- [ ] Bootstrap the `lsn-operator` client from the initial admin Secret; rotate its secret.
- [ ] Realm reconciler: managed settings, first-broker-login flow with "detect existing user".
- [ ] Clients per enabled app; write the OIDC connection Secret in the tenant namespace.
- [ ] `serviceaccount-messages` with realm-management roles and `kc-admin-api`.
- [ ] ProConnect IdP: environments `integration`, `internet`, `rie`; mappers; immutable client ID.
- [ ] Reconcile only objects tagged `lasuite.startx.fr/managed`; tests prove admin objects are untouched.
- [ ] e2e: community Keycloak operator on kind; RHBK on the SNO lab.

## Done criteria

- A local Keycloak user logs in to an app deployed by WP-0002 through the generated client.
- Deleting a client in the Keycloak console makes it come back, with a new secret
  propagated to the app.

## Upstream contribution

None.
