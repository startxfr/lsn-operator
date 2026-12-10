# ADR-0017: Suite composition: the Suite creates its app resources

- Status: accepted (2026-12-10: key points by the user, the rest by lsn-main)
- Date: 2026-12-10
- Deciders: STARTX La Suite numérique team; user decisions of 2026-12-10 relayed by
  lsn-main (values on both levels, chart-engine follow-ups in `v0.9`, since moved to
  `v0.12` by lsn-startx-context ADR-0023, the lab `Suite`s
  recreated)
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0010](ADR-0010-environments-and-workload-placement.md),
  [ADR-0012](ADR-0012-lighter-placement-below-suite.md),
  [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md),
  [WP-0005](../wp/WP-0005-wave-1-apps.md), lsn-startx-context
  [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)
  (`v0.7`)

## Context and problem

[ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md) decided that a `Suite` owns
one child resource per app and that edits to the fields the `Suite` sets are reverted.
Until `v0.6`, a user creates the `Docs` resource by hand and installs Drive and Messages
with Helm. In `v0.7` the `Suite` creates `Docs`, `Drive` and `Messages` itself. We must
decide which fields of an app resource the `Suite` writes, how the values of the `Suite`
and of the app resource combine, how a user sees the result, what happens to an existing
resource of the same name, and what disabling an app does.

The user decided on 2026-12-10 that app values are given on both levels:
`Suite.spec.apps.<app>.values` and the app resource's own `spec.values`, and that the
`Suite` never writes the user's field.

## Considered options

Values on the app resource:

1. One field, `spec.values`, written by the `Suite` and editable by the user: the next
   reconcile of the `Suite` reverts the user's edit.
2. Two fields: `spec.suiteValues`, written by the `Suite` only, and `spec.values`, written
   by the user only. Server-side apply keeps them apart.
3. Values on the `Suite` only: the app resource carries none.

Field ownership:

1. The `Suite` updates the whole app resource (`Update`): it overwrites what the user set.
2. The `Suite` server-side applies only the fields it owns, with field manager `suite`.

An existing resource with the name the `Suite` wants:

1. Adopt it.
2. Never adopt it: report a conflict.

## Decision

Values option 2, ownership option 2, existing resource option 2.

**Names and owner.** For each enabled app, the `Suite` creates an app resource named after
the app (`docs`, `drive`, `messages`, `filescanner` from `v0.8`) in its namespace, with a
controller owner reference to the `Suite`. It never adopts a resource of that name without
that owner reference: the `Suite` reports `AppsReady=False`, reason `AppConflict`, naming
the resource, and leaves it alone, as for a realm it did not create
([ADR-0007](ADR-0007-identity-keycloak-admin-api.md)). On the lab, the `Docs` resources
and the Drive and Messages installations made by hand are deleted and the `Suite`s
recreated, not migrated (user decision of 2026-12-10; lab data loss accepted).

**Fields the `Suite` owns.** The `Suite` server-side applies the app resource with field
manager `suite` and `force`, with these fields only:

| Field of the app resource | From |
|---|---|
| `spec.version` | `Suite.spec.version` |
| `spec.release` | `SuitePlatform.spec.releases` |
| `spec.connections` | the connection Secrets that the `Suite` writes |
| `spec.openshift` | the platform detection |
| `spec.hostname` | `Suite.spec.apps.<app>.hostname`, default `<app>.<Suite.spec.domain>` |
| `spec.chart` | `Suite.spec.apps.<app>.chart` |
| `spec.placement`, `spec.components` | the placement inherited from the `SuitePlatform`, the `Suite` and `Suite.spec.apps.<app>` ([ADR-0010](ADR-0010-environments-and-workload-placement.md), [ADR-0012](ADR-0012-lighter-placement-below-suite.md)) |
| `spec.suiteValues` (new) | `Suite.spec.apps.<app>.values` |
| Messages: `mailDomains`, `relay`, `inbound` | `Suite.spec.apps.messages` |

A user edit of one of these fields is set back at the next reconcile of the `Suite`
([ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md)); a user's server-side
apply of one of them fails with a field conflict, which says so at once. The `Suite`
never sends `spec.values`, so it never changes or removes it: that field belongs to
whoever set it. A user sets it with `kubectl edit`, `kubectl patch`, or a server-side
apply of `spec.values` alone under their own field manager.

**Precedence of values.** From lowest to highest, each layer overriding the one below
key by key:

1. the defaults of the chart;
2. the operator defaults (`render.Input.OperatorDefaults`), such as the session engine
   and the silent login of the `keycloak` preset;
3. the values of the suite release;
4. `Suite.spec.apps.<app>.values`, through `spec.suiteValues`;
5. the app resource's `spec.values`;
6. the values the operator owns: connections, hosts, platform, placement. They always win;
   a user value at one of their paths is dropped and the app reports `Supported=False`,
   reason `ValuesConflict`, listing the paths, as today.

This differs from the proposal relayed by lsn-main in one place: the operator defaults
stay below the suite release (layers 2 and 3), as they are since `v0.6`. A suite release
is a tested combination of charts and values; it must be able to turn a default off for
an app version that breaks with it, without a new operator release. The operator owned
values (layer 6) are not defaults: they wire the app to its infrastructure, and nothing
above may replace them.

**How a user sees the effective values.** On each render, the app controller writes:

- the merged values into the Secret `<app>-values` (key `values.yaml`), owned by the app
  resource and named in `status.valuesSecret`. A Secret, because user values may hold
  credentials;
- an event `ValuesOverridden` on the app resource when `spec.values` replaces a path of
  `spec.suiteValues`, listing the paths (no values), so that a value set on the `Suite`
  that has no effect is visible;
- the existing `Supported=False`, reason `ValuesConflict`, for layer 6.

```sh
kubectl get secret docs-values -n <namespace> -o jsonpath='{.data.values\.yaml}' | base64 -d
```

**Disabling an app** deletes its app resource, and with it the objects rendered from its
chart and the user's `spec.values` on it: values meant to last belong on the `Suite`.
This ADR does not change what the `Suite` does with the infrastructure of a disabled app
([ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md)), nor its identity client,
which is deleted with its `oidc` Secret since `v0.6`.

**Status.** `Suite.status.apps[]` gives, for each enabled app, its URL, its chart version
and whether it is `Available`, read from the app resource. A new condition `AppsReady` is
`True` when every enabled app is `Available`; `Available` of the `Suite` requires it, as it
requires `InfrastructureReady` and `IdentityReady`.

**Out of `v0.7`** (user decision of 2026-12-10): the chart-engine follow-ups of
[WP-0005](../wp/WP-0005-wave-1-apps.md) (applying `spec.chart` overrides, HTTP chart
repositories, watches on Routes and monitors) move to `v0.9`, and then to `v0.12` with the
release cadence of lsn-startx-context [ADR-0023](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0023-release-cadence-from-v0-7.md). The merge of user
`extraVolumes` with the operator's stays in `v0.7` only if Drive or Messages need it.

## Consequences

- Good: one `Suite` drives the whole tenant, and a user can still tune one app on its own
  resource without the `Suite` erasing it.
- Good: server-side apply makes the ownership visible in `managedFields`, and a conflict
  is reported at once instead of silently reverted.
- Good: the effective values are readable without reading the operator's code.
- Bad: two values fields to explain; a value set on the app resource is lost when the app
  is disabled.
- Bad: one more Secret per app, and the Suite controller needs to create, update and
  delete the app resources (RBAC).
- Follow-up: [WP-0005](../wp/WP-0005-wave-1-apps.md) `v0.7` steps S1 to S7; the API
  change (`spec.suiteValues`, `status.valuesSecret`, `AppsReady`, `AppConflict`) in S4.
