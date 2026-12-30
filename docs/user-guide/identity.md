# Identity: Keycloak, its database, and external providers

Every app of a Suite signs users in through OpenID Connect. This guide shows the five
ways to provide identity, from the default to an OIDC provider that the operator does
not manage. Pick the case that matches what you already run.

| Case | Keycloak | Keycloak database | Realms and clients | ProConnect broker |
|---|---|---|---|---|
| [1](#case-1-managed-keycloak-with-a-managed-cnpg-database) | managed by the operator | CNPG cluster created by the operator | operator | not configured in `v0.11` |
| [2](#case-2-managed-keycloak-with-an-existing-cnpg-cluster) | managed by the operator | your CNPG cluster | operator | not configured in `v0.11` |
| [3](#case-3-managed-keycloak-with-an-external-postgresql) | managed by the operator | your PostgreSQL | operator | not configured in `v0.11` |
| [4](#case-4-external-keycloak-through-the-admin-api) | yours, admin rights given | yours | operator | not configured in `v0.11` |
| [5](#case-5-external-keycloak-in-connection-only-mode) | yours, no admin rights | yours | you | you |

The `SuitePlatform` declares the Keycloak once, for every Suite of the platform. Each
`Suite` declares its side in `spec.identity`: its realm, its mode (`private` or
`public-sector`), and in case 5 its client Secrets.

> Status: the API and the validation below are available since operator `v0.3`. The
> operator configures Keycloak, its database, the realms and the clients since `v0.5.0`.
> Single sign-on and global logout since `v0.6`, working from suite release
> `2027.1.0-alpha.4`. Two parts come later: the S3 backup of a managed Keycloak database
> in `v0.10` (with the other CloudNativePG backups), and ProConnect, which `v0.11` does not
> configure yet ([WP-0008](../wp/WP-0008-proconnect.md)): a `public-sector` Suite runs as a
> `private` realm, and its ProConnect client Secret is not read. From `v0.11.0` such a Suite
> shows the warning condition `ProConnectNotConfigured` (`True`), with a message of its own
> when it gives its own clients (case 5); nothing is refused.

## Common checks

The API refuses an inconsistent spec when you apply it. For example, `cnpgClusterRef`
and `external` together, an `adminSecretRef` with `realmManagement: None`, or both
`proconnect` and `clients` in a Suite. The message names the rule.

The rest depends on the platform and is reported in the conditions:

```sh
kubectl get suiteplatform <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl get suite <name> -n <namespace> -o jsonpath='{range .status.conditions[?(@.type=="IdentityReady")]}{.status} {.reason}: {.message}{"\n"}{end}'
```

| Object | Condition and reason | Meaning |
|---|---|---|
| SuitePlatform | `IdentityReady=True`, `Reconciled` | Keycloak and its database are ready, or the operator's client works in your external Keycloak: Keycloak itself took its token. The operator reads a realm that cannot exist and takes as ready only an answer of Keycloak: its own JSON 404 (when the list of the realms confirms it, or Keycloak refuses the list with its own JSON 403), a 404 that the list confirms, names, or answers with a JSON list over its bounds, a 403 with a JSON body, or the realm. A 5xx, a page of a proxy (as the 404, as a 403 or as the list), an empty list, a redirect, an answer that the operator cannot use, a refused token or login, or no answer leaves it not ready, with the reason in the message. |
| SuitePlatform | `IdentityReady=True`, `ConnectionOnly` | Case 5: the operator does not call your Keycloak; the Suites give their realm and clients. |
| SuitePlatform | `IdentityReady=False`, `ProviderMissing` | Managed Keycloak: no Keycloak operator serves `keycloaks.k8s.keycloak.org`, or, on OLM, none watches the platform namespace (its ClusterServiceVersion is not there, or not `Succeeded`). The message names what is missing; `ProviderAvailable` repeats it. |
| SuitePlatform | `IdentityReady=False`, `ComponentNotReady` | Managed Keycloak: the `Keycloak` resource `<platform>-keycloak` in the platform namespace is starting or has errors; the message repeats what its operator reports. |
| SuitePlatform | `IdentityReady=False`, `DatabaseUnavailable` | The Keycloak database, or the CNPG cluster it lives in, is missing or not ready. In case 1, the cluster `<platform>-keycloak-db` is starting or its CA is not written yet: Keycloak is created once it is ready. |
| SuitePlatform | `IdentityReady=False`, `DatabaseRoleMissing` | Case 2 with `roleManagement: Customer`: declare the role given in the message. |
| SuitePlatform | `IdentityReady=True`, `DatabaseRoleConflict` | Case 2: another tool keeps removing the Keycloak role from the CNPG cluster spec. Keycloak keeps working, but its password rotation and deletion are no longer managed. |
| Suite | `IdentityReady=True`, `Reconciled` | The operator manages the realm and its clients. |
| Suite | `IdentityReady=False`, `PlatformIdentityNotReady` | The Suite uses the managed Keycloak of its SuitePlatform, which is not ready yet (the message repeats why). The Suite is not `Available` meanwhile; Suites with another identity are not affected. |
| Suite | `IdentityReady=False`, `RealmConflict` | A realm of that name exists in Keycloak but was not created by the operator, which never adopts a realm, or it belongs to another Suite, which the message names (`<namespace>/<name>`), or it is `master`, which no Suite uses. Set `spec.identity.realm` to another name; once it is set it cannot change: delete the Suite and make it again with another realm. A realm that Keycloak refuses to show, or shows without its attributes, is never one to remove: an admin of Keycloak checks whose realm it is. A realm of the record of the Suite that lost its tag gets its attribute `lasuite.startx.fr/managed` back, once checked. |
| Suite | `IdentityReady=True`, `RealmDrift` | The first broker login flow of the realm has a step missing, added or different, which the operator cannot repair in place: delete the flow in the Keycloak console, the operator creates it again. The clients stay in sync and the Suite stays available: that flow only serves identity brokering. Steps that only come back in another order, as after a restart of Keycloak, are put back in order without a report. |
| Suite | `IdentityReady=True`, `ConnectionOnly` | Sign-in works; the operator does not manage the realm. The message lists what is unavailable. |
| Suite | `IdentityReady=False`, `ClientsRequired` | Case 5: the Suite must list one client Secret per app. |
| Suite | `IdentityReady=False`, `ClientsNotAllowed` | Cases 1 to 4: the operator creates the clients; remove `clients` from the Suite. Meanwhile the apps that the Suite already runs wait as they are (`Progressing`, the warning event `OIDCSecretWaiting`): from `v0.11.3` none is rendered anew on the Secrets that `clients` names, but an app rendered on them before (`v0.11.2` and earlier did) keeps them until you remove `clients`. List these Suites before the upgrade: `IdentityReady=False`, reason `ClientsNotAllowed`. |

## Single sign-on

The apps of a Suite share its realm, so a user signed in to one of them gets into the
others without a click. Each app first tries a silent login, an OpenID Connect request
with `prompt=none` that Keycloak answers without a login page when the user already has
a session there (`FRONTEND_SILENT_LOGIN_ENABLED`, on by default with the `keycloak` preset
of the charts). Docs tries it once per browser; Drive and Messages try it after a 401
from their API, at most every 30 seconds; Messages does not try it in its native mobile
apps.

There is no single sign-on between Suites: each Suite has its own realm, so two Suites
on one platform do not share a session.

## What the operator owns in a realm

With a managed Keycloak, the operator creates the realm of each Suite and owns part of
it. Change these in the Keycloak console and the operator sets them back:

- on every check of the Suite, at least every 3 minutes: the realm settings `enabled`,
  `displayName`, `sslRequired` (`external`), `registrationAllowed`,
  `resetPasswordAllowed`, `rememberMe` and `duplicateEmailsAllowed` (all false),
  `loginWithEmailAllowed` (true), the access token lifespan (300 s), the SSO session idle
  and maximum lifespans (8 h and 12 h), and the attribute `lasuite.startx.fr/managed`;
- when the realm is created again or the Suite changes: the user profile attributes
  `username`, `email`, `firstName`, `lastName`, `siret` and `proconnect_roles`, with
  `unmanagedAttributePolicy: ADMIN_EDIT`, and the flow `lsn first broker login` with its
  sub-flows and their two authenticator configurations.

The clients that the operator creates carry the attribute `lasuite.startx.fr/managed`:
one per enabled app that signs users in (`docs`, `drive`, `messages`, and `grist` with the
flag on). On every check a deleted client is created again, with a new secret in its
connection Secret `<suite>-<app>-oidc`; when the Suite changes, their enabled flag, name,
flows, URLs, redirect URIs, web origins, logout settings and `siret` mapper are set back.
A client of the same name without the attribute is never adopted.

### The identity sync client of Messages

Since `v0.12` the operator no longer makes the identity sync client of Messages,
`serviceaccount-messages`, nor its Secret `<suite>-messages-identity-sync` (F28): that
client could manage the users of the realm, and nothing used it, neither the operator nor
the chart of Messages. The one that an earlier operator made is revoked on the next pass, at
once and in every realm that the Suite names or records on the Keycloak of its platform, its
default realm `<namespace>-<name>` included even when `spec.identity.realm` names another one
(never `master`, nor a name over 255 bytes), whatever the tag or the UID of that realm, without
reading it: only the client
`serviceaccount-messages` whose attribute `lasuite.startx.fr/managed` is the Suite exactly. Then
its Secret is deleted: also for a Suite whose identity the operator still manages, one that is
refused, or one whose realm is in conflict or kept by an earlier Suite of that name. It is an
unused credential that can manage users, so no owner loses anything, and it is the only write
that the operator makes in a realm that is not the Suite's. A Suite of the same namespace and
name on another cluster that uses this Keycloak loses its unused identity sync client too. A
deleted Suite revokes it too, before it is released, by the classes of a failed cleanup. A list
or a delete that fails (5xx, a transport error, no answer), or no Admin API client at all
(Keycloak cannot be reached, the operator client is not bootstrapped, the HTTPS check holds),
holds the deletion, whatever the other realms are, with the Warning `IdentityCleanupWaiting` on
every pass that holds (the realms, and a fixed class: "Keycloak did not answer, failed, or gave an
answer that the operator cannot use", or why there is no Admin API client); the other realms are
cleaned up meanwhile.
Past the bound the Suite is released with an entry `Unreachable` only for a recorded realm (one
that its record names, not `fromSpec`), and the Warning `IdentitySyncNotRevoked` with a line in
the operator log for the others: the realm of its spec, its default realm, a `fromSpec` entry. A
refusal (a 403, or a list of the clients that shows nothing to measure: a client listed without
its attributes, a list without the realm's own client, or an empty list) is an
entry `Forbidden` for a recorded realm and that Warning for the others, and releases the Suite at
once; so does a realm that answers 404 while the client of the operator sees no realm, with the
Warning `IdentityRealmNotConfirmed` for a recorded one. A Secret of that client that an earlier
operator released holds a dead credential once its client is gone (the operator deletes that
client in every realm that the Suite names on this Keycloak, whoever owns the realm, and only
that client): delete it then. Every realm of the record and the default realm are asked, one
whose other clients are revoked included, until a new list of the clients shows it gone in every
one of them, and never on no realm at all; then
`status.managedIdentity.identitySyncRevoked` says so, its Secret goes, and the operator asks
Keycloak no more about it; a list or a delete that fails sets nothing, and the next pass asks
again. Until then a full record makes no room for a new realm (the Warning `IdentityRecordFull`):
a revoked realm of the record may still hold that client. A record of another Keycloak waits,
with no call, and so does the client in the realm of the spec on this Keycloak: a deleted Suite
whose record names another Keycloak is released with no call on this one, and that client may
stay in the realm of its spec here; the cluster admin deletes it there as the operator would
(only `serviceaccount-messages` tagged with the Suite exactly).

#### A deletion held on the identity sync client

A Suite deleted while the operator cannot act on the Keycloak of its platform (the operator
client is not bootstrapped, Keycloak cannot be reached, or the HTTPS check holds) is held, with
a record or without one: the identity sync client of Messages may still be in the realms that
the Suite names (the realm of its spec, its default realm `<namespace>-<name>`, and the realms of
its record), and with no Admin API client the operator cannot tell a client that was never
made from one whose Secret went later. Every pass that holds gives the Warning
`IdentityCleanupWaiting`: "the deletion of this Suite waits: the identity sync client of
Messages may be left in the realms ..., and ...; once its namespace goes away, past the bound,
it is released (identity.md)". The ways out:

1. The admin of the platform restores the operator client (the bootstrap of the platform) or
   the reach of Keycloak. The next pass revokes that client, lists the clients again to see it
   gone, and releases the Suite. Nothing else is needed.
2. Only when the operator will never reach that Keycloak again (it may still run, kept for
   another team): the owner of the namespace of the Suite deletes that namespace. This is
   destructive: everything in that namespace goes. Before, the admin of the platform copies the
   realm names from the Warning `IdentityCleanupWaiting`: events are objects of that namespace,
   they go with it, and expire anyway. That Warning names 5 realms at most (then "and N more"):
   for a longer list, the names are the realm of the spec of the Suite, its default realm
   `<namespace>-<name>`, and `status.managedIdentity.realms`. The Suite is released 30 minutes after the later of the
   deletion of the namespace and the deletion of the Suite. A realm that its record names gets
   an entry `Unreachable` in `status.identityResiduals` of the `SuitePlatform` (the Warning
   `IdentityLeftInKeycloak`): after the release, that entry is the only trace that lasts. Any
   other realm (the realm of its spec and its default realm, for a Suite with no record or a
   `fromSpec` entry) gets
   the Warnings `IdentitySyncNotRevoked` and `IdentityNotChecked` and no entry; its name is then
   only in the operator log line "the identity sync client of Messages of a deleted Suite may be
   left in realms that its record does not name: the Suite is released with a Warning, and no
   entry". Then the admin of that Keycloak, never a user of the team, deletes in each of these
   realms the client `serviceaccount-messages` only when its attribute
   `lasuite.startx.fr/managed` is the deleted Suite exactly, as the operator would; a client
   without that attribute, or with another Suite there, stays. A Keycloak that is destroyed
   takes its realms with it: check that it is gone.

Switching the management of the realms off on a `SuitePlatform` (an external Keycloak whose
`realmManagement` goes from `Managed` to `None`), or pointing it at another Keycloak (a move
from the managed Keycloak to an external one included), is itself the trigger, whatever the state of its Suites
(live or deleted, held or not): from then on the operator no longer revokes the identity sync
client of Messages of these Suites in those realms, and names none of them. So BEFORE that
change the platform admin lists, for every Suite of that platform whose
`status.managedIdentity.identitySyncRevoked` is not `true`, deleted or not, the realm of its
spec, its default realm `<namespace>-<name>`, and `status.managedIdentity.realms`. A Suite
deleted after the switch of the management of the realms is released at once. With no record,
nothing names its realms. With a record, a realm that it names (not `fromSpec`) gets an entry
`RealmsNotManaged` (the Warning `IdentityLeftInKeycloak`) when its clients are not all revoked
or it keeps clients, and with `deletionPolicy: Delete` whatever its clients; a `fromSpec` entry
whose clients are not all revoked, or that keeps clients, gets the Warning `IdentityNotChecked`
and no entry; nothing names the realm of its spec or its default realm otherwise. For a Suite deleted after a change of Keycloak, see
[Cleaning up by hand](#cleaning-up-by-hand). After a switch of the management of the realms, the
admin of the Keycloak of that platform, never a user of a team, deletes in each listed realm the
client `serviceaccount-messages` only when its attribute `lasuite.startx.fr/managed` is that
Suite exactly. After a change of Keycloak, the clients left in the realms of the former one are
a residual for its owner, as in [Cleaning up by hand](#cleaning-up-by-hand).

Do not set `status.managedIdentity.identitySyncRevoked` by hand, and do not remove the finalizer
of the Suite: each skips the revoke, and nothing measures that the client is gone. Do not change
the `SuitePlatform` (its Keycloak, or whether it manages the realms) to get a held Suite
released: the operator checks both before the hold, so the Suite is released at once, as above,
and the identity sync client of Messages is not revoked where it was held.

### When the operator looks at a Suite

When the operator looks at a Suite, and what it sets back then:

- It looks at the Suite when its spec, metadata or status changes, when an object it owns
  changes (such as a connection Secret), when its `SuitePlatform` changes, and at least
  every 3 minutes.
- Each of these passes sets the realm settings and the settings of the managed clients
  back (an `extraClients` entry included; since `v0.7`, before only on a full pass),
  creates a deleted realm or client again, and writes a deleted connection Secret again.
  A change made in the console to the URL of a managed client is therefore undone within
  3 minutes, and the operator logs the settings it set back.
- A full pass also sets back the user profile and the flows of the realm, the roles of
  the service account and the contents of the client Secrets: after a change of the
  Suite spec (a new `metadata.generation`), while `IdentityReady` is not `True` or its
  reason is `RealmDrift`, and when the realm is created again. An annotation on the Suite
  starts a pass, but not a full one; to force one, change the Suite spec.
- A client that you create by hand is never changed and gets no owner attribute.

Since `v0.6` the client of each app has the back-channel logout of OpenID Connect:
`backchannel.logout.url` is `https://<host>/api/v1.0/backchannel-logout/` and
`backchannel.logout.session.required` is `true`, and its front-channel logout is off.
When a user signs out of one app, Keycloak calls the others, which end their session too.

The global logout works from suite release `2027.1.0-alpha.4`: its charts give the apps
`OIDC_OP_URL`, the public issuer of the realm that they compare with the issuer of the
logout token, and its Docs backend keeps its sessions in the database (`cached_db`), where
the logout finds them. With `2027.1.0-alpha.3` the apps refuse these calls, and an app
session goes on until it expires (`SESSION_COOKIE_AGE`, 12 hours by default). Know that:

- A back-channel logout ends **all** the sessions of the user in that app, on every
  device, not only the session of the browser that signed out: the apps do not keep the
  session ID (`sid`) of Keycloak, so they end every session of the user they find.
- The first upgrade of Docs to `2027.1.0-alpha.4` signs its users out once: their cache
  sessions are not carried over to the database.
- Since `v0.7` the `Suite` deploys Docs, Drive and Messages, and their charts of
  `2027.1.0-alpha.5` set `OIDC_OP_URL` and the database sessions. An app that you render by
  hand from its chart needs the `keycloak` preset of the charts of `2027.1.0-alpha.4` or later.

Keycloak makes these calls from its pod, to the public host of each app: it must trust
the certificate of the apps. A managed Keycloak trusts:

- on OpenShift, the CA of the default router certificate, which the operator copies from
  the ConfigMap `openshift-config-managed/default-ingress-cert`;
- the CA of `network.tls.trustedCASecretRef`: a Secret of the platform namespace with
  `ca.crt`, for a private CA, such as a private cert-manager issuer or a custom router
  certificate signed by your own CA.

A certificate from a public CA needs nothing. The operator copies only certificates, into
the Secret `<platform>-keycloak-ingress-trust`, and refuses a bundle that holds anything
else, such as a key; Keycloak restarts when that bundle changes, since it reads its
truststores at start. An external Keycloak is yours: give it the CA of the apps yourself.

Since `v0.6` the attribute names its owner, `<namespace>/<name>` of the Suite, so that two
Suites never take a realm from each other. A realm or a client tagged by another Suite is
left alone: the Suite reports `IdentityReady=False`, reason `RealmConflict`, naming the
owner, and its `deletionPolicy: Delete` never removes that realm. The realms and clients
of operator `v0.5`, tagged `true`, are taken by a Suite only when the cluster admin names that
realm for it in the annotation `lasuite.startx.fr/adopt-legacy-realms` of the `SuitePlatform`,
as `namespace/name=realm` entries separated by commas or spaces (since `v0.12`, user decision
F of 2026-12-22: before, the Suite whose realm name matched took it, with its users and its
clients, and a team could name another team's realm). A Suite without that entry reports
`RealmConflict`, and the message gives the entry to write. Even with the entry, when several
Suites on the same Keycloak use that name none takes it, and each reports `RealmConflict`
until each has its own `spec.identity.realm`.

Each `SuitePlatform` has its own admin client in the `master` realm,
`lsn-operator-<platform>`, tagged with the platform name, so that two platforms can use
one Keycloak. A platform of operator `v0.5` used the client `lsn-operator`: it moves to its
own client only once the credentials of its Secret log in on this Keycloak, or once Keycloak refuses them
as gone or disabled and the client is not found either (gone: the move then copies nothing). It moves
with the admin of the master realm (the initial admin of a managed Keycloak, or
`adminSecretRef`), gives the new client the roles of the old one, including the admin roles of the
realms that the old client created, and then deletes the old client, unless another
`SuitePlatform` uses the same Keycloak. Any other answer leaves the move waiting, with no role copied and nothing deleted
(**A client of `v0.5` that waits**). Without a working admin it keeps the old client,
and its `IdentityReady` message says so.

Everything else stays as you set it: themes, other realm settings and attributes, users,
groups, your own flows and clients. A realm deleted in the console is created again on
the next check.

### The record of the realms of a Suite

Since `v0.12` the operator records, in `status.managedIdentity` of the Suite, the realms that it manages for it and the
Keycloak that holds them: the UID of the `SuitePlatform`, and `managed:<namespace>/<name>` for the Keycloak that the
operator runs or the URL of an external one. A Suite that an earlier operator managed gets its record on its first pass
after the upgrade. The operator acts on a realm, to revoke the clients of the Suite there or to delete it, only when this
record names it, on that very Keycloak: a `SuitePlatform` made again under the same name has another UID, and the same URL
may be a Keycloak that was built again. The record is in the status, which no team can write; a Suite made again under the
same name starts with none. A realm that the operator makes is recorded, and that record written, before the realm is made:
when that write fails, the realm is not made, and the next pass tries again.

### The UID of the Suite on its realm (decision I)

Since `v0.12` a realm that the operator makes or takes for a Suite carries, next to the tag `lasuite.startx.fr/managed`, the
attribute `lasuite.startx.fr/suite-uid`: the UID of that Suite. A realm is the Suite's only when it carries both its tag and its
UID. The tag outlives the Suite; the UID does not: a Suite made again under the same `namespace/name`, by a team, by a restore
(Velero) or by GitOps when it deletes and makes the object again, is a new object with another UID. It never takes alone a realm
that an earlier Suite of that name kept (`deletionPolicy: Retain`):

- It reports `IdentityReady=False`, reason `RealmReleased`, and the message gives the exact entry to add, with the annotation and
  the `SuitePlatform`: `namespace/name=realm@<UID of the earlier Suite>`. It names only the realm, the Suite and that UID (or
  `kept-before-v0.12`, below), nothing else of the realm. The earlier Suite is one of that name that kept the realm (deleted with
  `Retain`, or with `Delete` while another Suite kept the realm or Keycloak refused its delete, or one that only named it), or one
  of that name live on another cluster that uses this Keycloak (`namespace/name` is unique in a cluster).
- The cluster admin adds that entry to the annotation `lasuite.startx.fr/adopt-released-realms` of the `SuitePlatform`, entries
  separated by commas or spaces. Only the exact entry counts. The next pass takes the realm and writes the UID of the new Suite in
  it, with every other attribute as read. The entry hands over the realm with its users: add it only for your own restore, your
  own re-creation by GitOps, or a Suite of the same owner, after asking the owner of the earlier Suite, and remove it once the
  realm is taken. Besides the cluster admin, anyone with `suiteplatform-admin-role` or `suiteplatform-editor-role` can write that
  annotation, and so give such a realm: grant those roles as you would that right.
- Until then nothing of that realm is touched for the new Suite: no setting is set back, no client is made or revoked but the
  identity sync client of Messages tagged with the name (above), and its `deletionPolicy: Delete` never deletes it. When the
  record of the Suite follows that realm, the Suite reports that it cannot verify it (`CannotVerify`), as for a realm tagged with
  another owner; when only its spec named it, it is left alone.

A UID that is not one is never printed, and the operator never takes such a realm: an admin of Keycloak who knows whose realm it
is sets that attribute to the UID of that Suite.

The operator writes the attributes of a realm as a whole map, every attribute that it does not own as it read it. A change that
someone makes in the console between that read and the write, in the same pass, is lost; the next pass shows the realm as it is.

An Argo CD `Replace` sync replaces the object: it keeps its UID, and the Suite keeps its realm. Only a `Replace` with `Force`, or
a delete and a create, makes a new object with another UID.

To see, read only, which realms carry a tag and which carry a UID, list the names and these two attributes only, with an admin
of the master realm (the `kcadm.sh` rules of **A refused client**; the filter of the attributes is not verified on every
version of `kcadm.sh`):

```bash
kcadm.sh get realms --fields 'realm,attributes(lasuite.startx.fr/managed,lasuite.startx.fr/suite-uid)' --config <path>
```

#### The realms of the Suites before `v0.12`

A realm that a Suite before `v0.12` made has the tag and no UID. The `SuitePlatform` marks them, on its Keycloak:

- On its first pass with `v0.12`, before anything that may stop that pass and whatever it does with the realms, it writes its
  first start: `status.identityFirstStart`, mirrored in the annotation `lasuite.startx.fr/identity-first-start` (an RFC 3339 time
  in UTC). It is the earliest of that time and of the first start of every other `SuitePlatform` of the cluster, whatever its
  Keycloak, from a whole list of the API server that shows the platform itself; when that list fails or does not show it,
  nothing is written, and nothing is marked until it is. The first start is never moved, whatever Keycloak the platform names
  later. A platform that is being deleted writes it too. A value of the annotation later than now counts as absent: the Suites
  wait, and the platform writes a first start of its own.
- On its first pass on a Keycloak, it writes when the marking began there, once for that Keycloak and never moved: the earliest of
  that time, of its first start and of the first start of every other `SuitePlatform` of the cluster on that Keycloak (read from
  the API server; a list that fails writes nothing, and nothing is marked). It is written once the platform has checked its
  identity provider: while a platform waits there, its Suites wait and their deletions hold. A platform that is being deleted
  writes it without that check. It is `status.identityStamping` (the
  key of the Keycloak, `since`, `complete`), mirrored in the annotation
  `lasuite.startx.fr/identity-stamping-since` (`<key>@<RFC 3339 time>`) for a restore that drops the status. The status wins over
  the annotation; the annotation is written again from the status.
- It marks a realm only with starts that the API server holds: the pass that writes them marks nothing, and a later pass reads the
  platform again from the API server and goes on only when it gives the same first start, and the same start for the same
  Keycloak. A read that fails marks nothing either.
- Then, until the marking is complete, it reads the realms that each Suite of the platform names, refused and deleting Suites
  included: the realm of its spec when the Suite signs its users in with the identity of the platform, and the realms of its record
  on that Keycloak (an entry `fromSpec`, a guess, never counts as one); never `master`. Each realm is read once per pass, the realms
  are read at most once every 2 minutes, and the platform asks for a pass every 2 minutes on a Keycloak that the operator runs, every
  3 minutes on an external one, until the marking is complete. It writes the UID of the Suite in a realm tagged with that Suite and
  carrying no UID, read again right before, only when that Suite was made more than 2 minutes before the earlier of the first
  start and the start on that Keycloak (the clocks of the operator and of the API server differ), and the realm is one that its
  record names, or, with no record or a record that names none, the realm of its spec. The pass reads whether a Suite uses the
  managed identity from its spec only: a Suite made before the upgrade that is refused for another reason, and whose spec uses the
  managed identity, gets its tagged unmarked realm marked; `v0.11` would have given it that realm inside the window anyway.
- Once every such realm is gone, refused for good (a 4xx other than 401, 408, 425 and 429: a 4xx that the operator does not know,
  such as 407, 421 or 423, completes it too, which fails closed), shown without its attributes, over the bounds of the operator, or
  tagged with another owner, marked, or not the Suite's to mark, it sets `status.identityStamping.complete`, mirrored in the annotation
  `lasuite.startx.fr/identity-stamps-complete` (`<key>`). Complete is never unset for that Keycloak. A 5xx, a 401, 408, 425 or 429,
  a transport error, an answer that is not the realm asked, a mark that does not take, a list of the Suites that fails, the guard
  of HTTPS or a client of the operator that cannot be made keeps it open, with the Warning `IdentityStampingIncomplete` on the
  platform; the next pass tries again. A Keycloak that does not answer stops the pass at its first realm.
- Over the bounds of the operator means a 200 that decodes as that realm, its name read and the one asked, with more than 512
  attributes; or one JSON object in a 200 at the URL of that realm over 1.5 MiB, with more than 5000 JSON values, or with a key
  over 4096 bytes, which counts as that realm: its name is not read. No Suite can use such a realm either. A realm over the bounds only while the pass reads it stays kept before `v0.12` for
  good once trimmed, and a proxy that answers such an object completes the marking for good: both fail closed. An answer that is
  not JSON, or a 200 that decodes as another realm, keeps the marking open.

What a realm with the tag of a Suite and no UID is meanwhile:

| State of the marking | The realm is |
|---|---|
| no start yet | no verdict: the Suite waits (`RealmMarkingPending`), its left realms too; its deletion waits, a Suite with no record included, and once its namespace goes away, past the bound of the cleanup, the Suite is released: with an entry `MarkingNotBegun` for a recorded realm, and for a realm that only its spec names (a guess) with the Warning `IdentityLeftUntouched` and no entry; the realm is never deleted |
| started, not complete | the Suite's only for a Suite made more than 2 minutes before the start and named by its record as above; for any other Suite it is a realm kept before `v0.12`; a guess (below) is never written, but for the identity sync client of Messages |
| complete | a realm kept before `v0.12`: taken only with the entry `namespace/name=realm@kept-before-v0.12` |

A Suite made in the 2 minutes before the first pass of its platform with `v0.12`, or that did not use the managed identity or had a
record that named other realms when the marking ran, is refused on its own realm: its message says that the realm may be its own; add the entry for it as above.

`v0.13` removes the middle row: from then on, an unmarked realm with the tag of a Suite is always a realm kept before `v0.12`.

Who can write the annotations of the marking: the operator; the cluster admin; and anyone with `suiteplatform-admin-role` (all
verbs on `suiteplatforms`) or `suiteplatform-editor-role` (`patch` and `update` on `suiteplatforms`). The status is written by the
operator only: those roles have `get` on `suiteplatforms/status`. Each value fails closed:

- A value that does not parse exactly, with the key of the current Keycloak where it has one, counts as absent.
- `identity-stamps-complete` set early makes every unmarked realm a realm kept before `v0.12`: refused without its entry. Once
  read, it is copied into `status.identityStamping.complete`, which stays: removing the annotation then changes nothing. Only when
  the status is gone too (a restore) does the marking count as not complete until its next complete pass.
- `identity-stamping-since` and `identity-first-start` count only when the status holds nothing for them (a restore), and only up
  to what the operator would write now: a start later than now counts as absent, and the Suites wait. Moving one earlier narrows the Suites that may take an
  unmarked realm; moving it later, up to now, widens them, for unmarked realms only, on that platform: it is in the hands of
  whoever administers that platform. An early `identity-first-start` on another platform of the cluster narrows this one too
  (fail closed); a garbage value counts as absent there, and narrows nothing.
- With the CRDs of `v0.11` the status fields of the marking are pruned, and the annotations are the only store: the status does
  not win, removing `identity-stamps-complete` reopens the window, and the roles above can move both starts. On another platform
  of the cluster, the same roles can make the first start of that platform not count for the earliest one (garbage counts as
  absent). Install the CRDs of `v0.12` first.

A new Keycloak (another URL, the same one under another URL, or a managed one instead of an external one) starts the marking again
on it, from a new start, not complete; a Suite made after the first start of the platform still takes no unmarked realm without
the entry.

Residuals: the first start of a platform is the earliest among the platforms of its cluster. Several clusters on one Keycloak do not
see each other (see **One external Keycloak per cluster** in the upgrade notes). A platform that was deleted, with no other one in
the cluster to carry its first start, leaves none: a platform made later starts from its own first pass. And a Suite made before
the upgrade against a platform name that did not exist yet stays eligible on that platform once it is made, inside its window. On
a platform made after the first pass of `v0.12` in the cluster, a Suite made before its own first pass but after that earliest
first start needs the entry.

A realm that only the spec of a Suite names, when that Suite does not use the managed identity (a guess: the Suite has no record
on this Keycloak, or only entries `fromSpec`, shown as the Suite's or keeping clients included), is never written, but for the
identity sync client of Messages (above), unless it carries
the UID of the Suite: a namespace given to another team keeps the realms of the team before it, and a Suite of the new team that only
connects never made them. Marked with that UID, its clients are revoked as before. With no UID, in the window or kept before
`v0.12`, the operator lists its clients, read only: when a client tagged with the Suite is left there (the identity sync client of
Messages apart, above), a live Suite reports `IdentityLeftover` with a fixed text ("clients tagged with this Suite are left in the
realms R, which carry no Suite UID: they may be another team's, and the operator writes nothing there; ask the owner of each
realm"), and its record keeps the realm; a deleted Suite gets the Warning `IdentityLeftUntouched` and one line in the operator log,
and is released. Neither writes an entry in `status.identityResiduals`: a team controls this case, and must not fill that bounded
list. Nothing is written in Keycloak, but the delete of the identity sync client. When none is left, it is done. Marked with another UID, or with a value that is not a UID, it
is done, with no report. A list that fails, or is refused, is no verdict: a live Suite asks again on the next pass; a deleted one
waits until the bound, then is released with the Warning. `v0.11` revoked these clients by their tag; `v0.12` reports them rather
than touch a realm that may be another team's. Ask the owner of the realm first, as for any entry (above); then delete them by hand
after the checks of **Cleaning up by hand**, the check of the Suite UID included, or give the realm to the Suite by the entry. A
realm that the record names (an entry without `fromSpec`) keeps the rule of the pass: marked, then revoked. Before the marking is
complete, a Suite that turns the managed identity on, if only for one pass, makes the realm of its spec its own by the legacy rule
(marked, then revoked): it is no guess while it uses the managed identity.

#### After a restore, or a Suite made again by GitOps

A `Suite` restored by Velero, or deleted and made again by GitOps, is a new object: another UID, and a `creationTimestamp` of now.
It is refused on its kept realm (`RealmReleased`). Check first that the realm is the one of your own earlier Suite: it is an earlier
Suite of that name that kept it (deleted with `Retain`, or with `Delete` while another Suite kept the realm or Keycloak refused its
delete, or one that only named it), or a Suite of that name live on another cluster that uses this Keycloak; ask its owner when it
is not you. Then read the entry in its message, and add it to the annotation of the `SuitePlatform`, the whole list at once, since
`kubectl annotate --overwrite` replaces the value. Give the `resourceVersion` that you read, so that the write is refused when
someone changed the platform in between:

```bash
kubectl get suiteplatform <platform> -o jsonpath='{.metadata.resourceVersion} {.metadata.annotations.lasuite\.startx\.fr/adopt-released-realms}'
kubectl annotate suiteplatform <platform> --overwrite --resource-version=<resourceVersion read> \
  lasuite.startx.fr/adopt-released-realms='<entries already there>,<namespace>/<name>=<realm>@<UID>'
```

Once the Suite reports `IdentityReady=True`, remove that entry the same way. The apps of that Suite do not sign users in until the
entry is there. A `SuitePlatform` restored without its status keeps its annotations: the first start, the start and the complete
flag come back from them. When they are gone, it writes a new first start and a new start, and the strict rule holds for every
realm marked since `v0.12`; only realms that never got a UID follow the window of the table above, for Suites made before that new
first start, until the marking is complete again. A `SuitePlatform` made again also has another UID, so the records of its Suites
no longer match it (`RecordMismatch`): see **When a Suite is deleted (F20)**.

### When a Suite leaves its realm (F20, F24)

A Suite leaves the realm that the operator managed for it when the last app that signs users in is disabled and no extra
client is left, when it moves to `spec.identity.external` with `spec.identity.clients`, when its `SuitePlatform` no longer
manages the realms (`realmManagement: None`), or when `spec.identity.realm` is set on a Suite that had none. Then, on each
pass, before the other steps and even while its hosts are refused, the operator revokes the clients of the Suite in that
realm:

- only the clients tagged `lasuite.startx.fr/managed: <namespace>/<suite>` exactly: never a client of another Suite, nor one
  of the operator `v0.5` (`true`), and **never the realm**, which stays with its users;
- an extra client and `serviceaccount-messages` at once;
- the client of an app (`docs`, `drive`, `messages`, `grist`) once that app runs on the Secret that the Suite gives now: its
  spec names that Secret, the Secret is not one that the operator made (when the team gives its own), and the app is
  `Available` at its generation with that very version of the Secret in its last render (`status.oidcSecretVersion`). An
  app that keeps a Secret of the operator (Grist before you write yours, or an app with no entry in
  `spec.identity.clients`) holds its client. An app that is disabled or gone holds nothing. There is no timeout, and the
  wait shows in the condition below. After `spec.identity.realm` is set, the former clients go once the new realm and its
  clients are reconciled and each app has rolled onto the Secret of the new realm;
- a client that the team reuses is kept: the Secret that the Suite gives for that app (`spec.identity.clients.<app>`, or
  `<suite>-grist-oidc`) is one that `connectionOnly` accepts, names the client of that same app (`clientId: docs` for
  Docs), has its own `issuer` that is exactly the issuer of that realm on the Keycloak of the platform (a provider of the
  team with a realm of the same name is another issuer), and its `clientSecret` is the secret that Keycloak holds for that
  client (compared in constant time, never logged). Never `serviceaccount-messages` nor an extra client. Each pass, and
  at least every few minutes, checks it all again, the secret included: once the team no longer reuses that client (the
  Secret is gone, names another client or provider, holds another secret, or the Suite manages its identity again), it is
  revoked. A kept client is revoked when the Suite is deleted.

The Secret of a client (`<suite>-<client>-oidc`, `<suite>-messages-identity-sync`) that the Suite controls goes once its
client is gone, never before: a client that Keycloak refuses to delete keeps its Secret, so that a credential that still
works is never lost. The revocation is done once a new list of the clients of the realm shows it; the operator then asks
Keycloak nothing more for that realm, until the Suite manages it again. After `spec.identity.realm` is set the Secrets stay:
they are the ones of the new realm.

A Suite refused because it gives `spec.identity.clients` to a platform that manages the realms (`ClientsNotAllowed`) has not
left its realm: nothing is revoked while it is refused, but `serviceaccount-messages`. A Suite refused for its hosts
(`DomainNotAllowed`) is revoked as usual: the revocation only removes. A Suite refused for its namespace (not enrolled, or
no right of the operator there) is not: nothing is written in a namespace that the platform refuses, until the refusal
ends or the Suite is deleted (below). A Suite that never passed its guardrails has nothing to revoke.

`IdentityReady` does not change. The condition `IdentityLeftover` says what is left, and the `SuitePlatform` lists these
Suites in its condition `IdentityLeftovers`:

| `IdentityLeftover` | What it means |
|---|---|
| `True`, `RevocationPending` | Clients wait for the apps that use them, or for the new realm; the message names them. |
| `True`, `RevocationFailed` | Keycloak refused a delete or did not answer; the operator log has the error, and the next pass tries again. |
| `True`, `CannotVerify`, "clients tagged with this Suite are left in the realms ..." | A guess (decision I): clients of the Suite are left in a realm that only its spec names and that carries no Suite UID. They may be another team's: the operator writes nothing there. Ask the owner of the realm, then delete them by hand or give the realm by the entry. |
| `True`, `CannotVerify` | The realm cannot be read with its owner (403, or a realm without its attributes), or Keycloak refuses to list its clients or to show the secret of a kept client (403): nothing is revoked. Give the client of the operator the rights to view the realm and its clients, or [clean up by hand](#cleaning-up-by-hand). |
| `True`, `RecordMismatch` | The record names another Keycloak: nothing is done; its realms are a residual for the owner of that Keycloak ([Cleaning up by hand](#cleaning-up-by-hand)). |
| `True`, `RealmsNotManaged` | The platform no longer manages the realms: nothing can be revoked. [Clean up by hand](#cleaning-up-by-hand). |
| `True`, `PlatformIdentityNotReady` or `ComponentNotReady` | The Keycloak of the platform is not ready, or holds HTTPS. |
| `False`, `ClientsKept` | Only the clients that the team reuses are left. |

**On a platform that no longer manages the realms** (an external Keycloak whose `realmManagement` goes from `Managed` to
`None`; a move from the managed Keycloak to an external one is another Keycloak for the record, and gives `RecordMismatch`, whose
realms there are a residual: **The step of `v0.5` on a former Keycloak**) the operator has no Admin API (user decision A of
2026-12-22): the
clients stay, and once no app uses them the copies of their secrets that the Suite controls are deleted. The client of the
operator in the master realm, `lsn-operator-<platform>`, stays too, with the admin roles of the realms that it created. Under
`None` the operator never bootstraps again, so once no Suite needs that client, in this order:
1. rule out a platform of the same name there: it uses that same client; with one, or if you cannot tell, stop here, and tell the
   owners of both; never
   remove or rename another platform yourself;
2. check by hand whether the client `lsn-operator` of `v0.5` is there, whatever the annotation
   `lasuite.startx.fr/legacy-client-pending` says (the operator can clear it while that client stays), and in any case when the
   Secret `<name>-keycloak-operator-client` still names the client `lsn-operator` (this platform is still on `v0.5`; read its
   client id as in **To stop the operator**). If another platform still on `v0.5` logs in with it (another cluster on a shared
   Keycloak, for instance), or you cannot tell, leave it in place, and, after you tell its owners, remove from it the
   `<realm>-realm` roles of the realms of this platform (the realms that the records of its Suites name, checked by their tag as in
   step 2 of **A refused client**). Otherwise, once the client of each other platform that already moved holds, after you tell its
   owner, the roles of
   the realms that the records of its Suites name (as in **The client of `v0.5` by hand**), delete `lsn-operator`: no platform of
   this cluster needs its roles once the realms are not managed, and
   nothing goes to `lsn-operator-<platform>`;
3. delete `lsn-operator-<platform>` in the console, then the Secret `<name>-keycloak-operator-client`;
4. delete the former `adminSecretRef` Secret, and change the password of that admin on this Keycloak, the one that the platform
   still names (or delete that admin), unless another platform or a person logs in with that admin, or you cannot tell: then keep
   it, and tell its owners. The delete of its Secret revokes nothing, since the password went through etcd and its backups.

**A Suite that left the managed identity before `v0.12`** has no record: the operator looks once at the realm that its
spec names (`spec.identity.realm`, or `<namespace>-<suite>`), revokes there only the clients tagged with the Suite, and
records the realm with `fromSpec: true`. It never deletes such a realm: the attribute holds no UID, and a Suite made again
under that name with `Delete` would delete the realm that the former one kept with `Retain`.

**What the team does.** Give each enabled app that signs users in a Secret of your own ([connections](connections.md)),
named outside `<suite>-*-oidc`, with no label `lasuite.startx.fr/suite` and no owner. An app whose oidc Secret is one that
the operator made waits (event `OIDCSecretWaiting`), whatever its kind, and `IdentityReady` is `False`, reason
`ClientsRequired`, while `spec.identity.clients` names such a Secret. For Grist, whose Secret is `<suite>-grist-oidc`,
delete the one that the operator made and write your own. A move back to managed identity, a revert of the spec included,
makes the clients again.

Known limits: a token already given works until it expires (300 s for an access token of a realm of the operator), and an
app session opened through the old realm lasts until the app session expires (12 hours, see the known limitations below).
After `spec.identity.realm` is set the apps keep the names of their Secrets, so the operator cannot see when their pods
rolled: sign-in may fail for a moment during the rollout. A Grist that still runs on the Secret of the operator may lose
sign-in when its client is revoked before it notices the leftover: it then waits for your Secret.

### When a Suite is deleted (F20)

The operator cleans up from the record only:

- `deletionPolicy: Retain`, the default, revokes every client of the Suite in its recorded realms, the kept ones
  included, and deletes their Secrets; it keeps the realms and their users. **This is a change of `v0.12`** (user
  decision B of 2026-12-22): before, the clients and their Secrets stayed. The infrastructure is released first, so that
  a Keycloak that fails holds only the clients, never the data; the client Secrets are not released, they go with the
  Suite.
- `deletionPolicy: Delete` deletes each recorded realm that is the Suite's (its tag and its UID, or the rule of the realms
  before `v0.12`: decision I above), read again right before the delete. Another Suite of the same namespace that uses the realm (its external provider is that realm, or it gives its
  own client Secrets for it) keeps it: only the clients of the deleted Suite go, and the event `RealmKept` counts those
  Suites (the operator log names them). No Suite records that realm afterwards: once those Suites are gone too, it stays
  in Keycloak, and the cluster admin deletes it by hand if no one uses it. It writes no entry to `status.identityResiduals`: nothing is left for the
  cluster admin to revoke, and a team must not be able to push the entries of other teams out of that bounded list. A Suite of the
  namespace that only names the realm (in `RealmConflict`, it manages nothing there) keeps nothing. A Suite of another
  namespace keeps nothing either (user decision G): the realm is deleted, and the event `RealmSharedAcrossNamespaces`
  counts the Suites that name it or use it as their provider. Never share a realm across namespaces. A realm recorded
  `fromSpec` is never deleted: its clients are revoked.
- A Suite with no record (deleted right at the upgrade, held before its identity step, or whose status was lost), or
  whose record holds only the realm that its spec names (`fromSpec`: the guess that a Suite with its own provider saves
  when it leaves a realm): the operator looks at that realm, revokes only the clients tagged with the Suite there when the
  realm is the Suite's by decision I (a guess only when it carries the UID of the Suite: decision I above), and never deletes
  it; with `Delete`, a realm tagged with the Suite that stays gets the Warning `RealmKeptNoRecord`. The team chose that name, so
  that look holds the Suite in three cases only: while its platform has not begun the marking (the first row of the table of
  decision I, with the Warning `IdentityCleanupWaiting`), while the revoke of the identity sync client of Messages there fails (not
  a refusal: above) or the operator has no Admin API client while that client may be left, and, for a guess, while Keycloak gives no verdict on it (with
  the Warning `IdentityCleanupWaiting`); past the bound, each is released with a Warning and no entry for the look. Otherwise it
  writes no entry: a guess with clients left is the Warning `IdentityLeftUntouched`, and a failure, a refusal, or a realm shown
  without its owner is the Warning `IdentityNotChecked`; the Suite is released. Every `fromSpec` entry is a look at deletion,
  whatever its `verified` flag or its kept clients: only a read of that very pass that shows the realm marked with the UID of the
  Suite makes it followed for the rest of the pass, and the record says so (`verified`); a refused revocation is then an entry,
  and a failure is retried.
  At deletion that flag is written at once; a write that fails holds the Suite, since the status is the only place that
  keeps it. An edit of the spec of a Suite that is being deleted (its realm, or whether it uses the managed identity)
  changes which realm is a guess for the passes after it, as on a live Suite. A Suite deleted in the very pass where the left path learnt the flag loses it (its status write conflicts), and
  the deletion learns it again only if Keycloak answers then: a narrow residual.
- A namespace that is no longer enrolled for the platform: nothing is done on the platform side, and the realms of the
  record that still hold clients go to `status.identityResiduals` (`NotEnrolled`). When only the right of the operator is
  gone (the namespace keeps its label, a RoleBinding was deleted), the Keycloak part still runs from the record: it needs
  no right in the namespace, and the client Secrets go with the Suite.

What Keycloak answers decides:

- a realm or a client that is gone is done. A 404 counts as gone only when Keycloak confirms it with the same client,
  in the same call: the list of the realms that the client may see answers `200`, and does not name a realm that the 404 said
  is gone. A 404 or a 403 of the login, a list that fails or is not a list of realms (a proxy or a WAF in front of Keycloak),
  or a list that names the realm, is another error: the operator retries. When Keycloak refuses that list (`403`, as it does
  for a client that may see no realm at all), the 404 is a refusal;
- a refusal (403), or a realm without its attributes: the Warning `IdentityLeftInKeycloak`, an entry in
  `status.identityResiduals` of the `SuitePlatform`, and the Suite is released;
- another error, or the HTTPS hold (`RealmDeleteWaiting`): the finalizer retries (user decision D);
- in a namespace that is being deleted, the retries last 30 minutes from the later of the deletion of the Suite and the
  one of its namespace, then the Suite is released with an entry `Unreachable` (user decision E): a namespace keeps
  nothing, and a Keycloak that does not come back would hold it for ever;
- a record of another Keycloak, or a platform that no longer manages the realms: an entry (`RecordMismatch`,
  `RealmsNotManaged`), and the Suite is released. A Suite that is still there and moves to another Keycloak gets its
  former realms in the residuals too, before its record is replaced. The realm that it still uses, under the same name,
  on the Keycloak of the new URL gets the entry `EndpointChanged` and the Warning `IdentityEndpointChanged` instead. The clients of
  this Suite in that realm of the former Keycloak are a residual for its owner, as in **The step of `v0.5` on a former Keycloak**:
  nothing through a former URL. On the Keycloak that the platform names now, give `lsn-operator-<platform>` a new secret when steps
  d and c of that section allow. Remove the entry once the residual is noted. Never revoke by hand the clients of a realm that a
  Suite still uses on the same Keycloak;
- a `SuitePlatform` that is gone: the Suite is released, and nothing is recorded.

`status.identityResiduals` keeps the newest 32 entries: the Suite, the realm, the reason and the time. When it is full, the
oldest go: the operator log has them, the Warning `IdentityResidualsFull` on the Suite and on the `SuitePlatform` says how
many, and `status.identityResidualsDropped` of the platform counts them. The event of the `SuitePlatform` is in the namespace
`default`, since the platform has none. The condition `IdentityLeftovers` of the platform stays `True` while that count is
above 0. Revoke those clients by hand ([below](#cleaning-up-by-hand)), then remove each entry that you handled. This needs a
cluster admin (the role `suiteplatform-admin` reads the status, and may not write it). Read the entries with their index and
their time:
`kubectl get suiteplatforms.lasuite.startx.fr <platform> -o json | jq -r '.status.identityResiduals | to_entries[] | "\(.key) \(.value.suite) \(.value.realm) \(.value.reason) \(.value.time)"'`.
Remove one entry by its index (`<i>`), with a `test` of that very entry, its time included, so that the patch fails if the
list moved in between (a new entry goes first, and shifts the others, and may name the same Suite and realm):
`kubectl patch suiteplatforms.lasuite.startx.fr <platform> --subresource=status --type=json -p '[{"op":"test","path":"/status/identityResiduals/<i>/suite","value":"<namespace>/<suite>"},{"op":"test","path":"/status/identityResiduals/<i>/realm","value":"<realm>"},{"op":"test","path":"/status/identityResiduals/<i>/reason","value":"<reason>"},{"op":"test","path":"/status/identityResiduals/<i>/time","value":"<time>"},{"op":"remove","path":"/status/identityResiduals/<i>"}]'`.
A patch that the server refuses for a `test` means that the list changed: read again. Remove several entries from the
highest index down, one patch each. Once you handled every dropped entry of the operator log, remove the count, with a `test`
of the value that you read, so that an entry dropped in between is not lost:
`kubectl patch suiteplatforms.lasuite.startx.fr <platform> --subresource=status --type=json -p '[{"op":"test","path":"/status/identityResidualsDropped","value":<n>},{"op":"remove","path":"/status/identityResidualsDropped"}]'`.

An entry `EndpointChanged` names a realm that a live Suite still uses on the Keycloak of the new URL; the former URL is not in
the entry: the operator log has it (`formerKey`, when the record was replaced; a URL longer than 2048 characters shows as
`sha256:` and its digest). A realm that answers 404 while Keycloak refuses the list of the realms to the operator (its client
sees no realm; an empty list counts as that refusal) is never taken as gone: a Suite that left it keeps it pending, and a
deleted Suite leaves an entry `Forbidden` with the Warning `IdentityRealmNotConfirmed`. This is also what a deleted Suite with
`Delete` gives when its realm was the last one that the client of the operator could see: the operator reads every realm
again after its delete, and a 404 that it cannot confirm is no proof. A realm that answers 404 while Keycloak lists it (a
proxy or a WAF in front of Keycloak answered) is there: the operator makes, records and ends nothing on it, and, for the realm
that a Suite uses, says so in `IdentityReady`. A 404 that the list of the realms neither confirms nor contradicts (the list
answered another status) holds as well, and the message names the status of the list. An empty list of all the clients of a
realm counts as a refusal too: Keycloak leaves out of it what its caller may not view, and a realm always has clients of its own
(`realm-management`, `broker`). The identity sync client of Messages is revoked for good only once that list no longer shows
it. After a realm delete, a read refused (403) holds the Suite for one pass, then counts as a refusal with an entry; a read with
no answer, a refused login, a 5xx or a listed 404 holds it until the bound of a namespace that goes away (in a namespace that
stays, until it can be read, or the cluster admin releases it as below): nothing is taken as gone on an answer that proves
nothing.

The operator confirms a 404 of a realm from the brief list of the realms that its client may see, read once per pass: up to
10000 realms, within 12 MiB (it reads their names only; a name over 255 characters is skipped, and the count is logged). Past that,
no 404 is confirmed and no new realm is made (a refused list still makes the first one), and the platform stays ready. The realms
that `Retain` keeps add up in that list without bound. A realm whose display names are very large (more than about 12 MiB in total
in the brief list) stops every 404 confirmation until an admin of Keycloak shortens them; no team can cause it, since no team user
holds `manage-realm` or `realm-admin` in a Suite realm (below). Each client of a Keycloak keeps its own list in a pass: the list
that the initial admin reads never confirms a 404 that the client of the operator got. A 404 of a client is confirmed by the read of its realm. The operator owns the HTML
display name of a realm empty, as its display name. Every answer of Keycloak is read through bounds: no compression, no cookie,
64 KiB of headers, a body in UTF-8, and, for most answers, 1.5 MiB of body and 20000 JSON values. A realm is read within 5000 values and 512
attributes; a list of clients within 4 MiB and 200000 values, at most 2000 clients, each within 256 KiB and 4000 values, with
ids of at most 255 characters, 256 redirect URIs or web origins, 256 attributes and 64 mappers of at most 64 settings; the role
mappings of a user within 10000 roles, 90000 values and 4 MiB, read once (the client of the operator `v0.5` holds 18 roles per realm
that it made: up to 555 realms, measured in Keycloak's shape). An answer over its bounds is one
that the operator cannot use: it acts on nothing on it, and says so. The manager sets `GOMEMLIMIT=400MiB` for its memory limit of
`512Mi`: an install that changes that limit changes `GOMEMLIMIT` with it.

Before it disables the initial admin of a managed Keycloak, and when it checks a client that it has just made, the operator needs
Keycloak's own answer to the read of a realm that is not there (a 404 whose JSON body is `{"error":"Realm not found."}`), or a 404
that the list of the realms confirms. A Keycloak that changes that text, or a proxy that rewrites the bodies of 404s, keeps the
initial admin enabled: fail closed, by design. A platform whose client made no realm yet sees none: it retires its initial admin
only on Keycloak's own JSON 403 to its list of the realms, or once a realm of its own makes that 404 confirmed by the list; an empty
list or a 403 page proves nothing. So does a list of the realms over the operator's bounds (count, bytes or values):
an admin of Keycloak shortens the display names or removes realms, and the message of `IdentityReady` says so. That 404 proves
the token, not its rights: before it disables the initial admin, or deletes the Secret of a given admin, the operator also reads,
with an admin that works, that Keycloak itself took the token of its client (the 404 above) and that this client holds `create-realm` as a
realm role of its own (its direct realm roles only: through a
group or a composite role, the admin stays, with a note).

The operator assumes that no team user holds `manage-realm` or `realm-admin` in a Suite realm: a Suite realm is administered by the
operator and by the admins of Keycloak only. An admin of Keycloak who grants those roles to a team user lets that user change what
the operator reads (attributes, display names), outside what the operator checks.

A deleted Suite held on a realm, in a namespace that stays, is held until that realm can be read. To release it after checking
the realm by hand, remove the entry of that realm from `/status/managedIdentity/realms` of the Suite (`kubectl patch
--subresource=status --type=json`, with a `test` of its name at that index, then a `remove`), and only once
`status.managedIdentity.identitySyncRevoked` is `true` or the realm is confirmed gone: otherwise the admin of that Keycloak first
deletes there the client `serviceaccount-messages` tagged with that Suite exactly, since the operator no longer asks a realm that
the record does not name, nor names it after the release; with `Delete`, marking it
`revoked: true` does not release a recorded realm. A client of the operator that sees only part of the clients of a realm (fine
grained admin permissions) gets a list that holds `realm-management` and not the clients of the Suite: the operator then counts
them revoked. Give it the view of every client of the realms that it manages. Check that a realm is gone with an admin of the master realm, since the client of the operator sees no realm:
the admin console, or `kcadm.sh get realms --fields realm --config <path>` (the `kcadm.sh` rules of **A refused client**). Once you checked that the realm is gone: for a live Suite, or a deleted
one with `Retain`, mark it revoked in the record of the Suite (`kubectl patch suite <suite> -n <namespace> --subresource=status
--type=json`, with a `test` of the name at that index of `/status/managedIdentity/realms`, then `add` its `revoked` with
`true`); for a deleted Suite with `Delete`, remove that entry, as above; then remove the entry of the platform.

A Suite made again under the same name, in the same namespace, does not take back the realm that a former Suite of that name
kept with `Retain`: the realm carries the UID of the former Suite (decision I), and only the entry of the cluster admin gives it,
users included. Once taken, the Suite records it again, so its own `Delete` deletes it.

A client Secret that `v0.11` released with `Retain` (no controller, the label of the Suite) is not the Suite's any more:
the operator revokes its client in a realm that is the Suite's, but does not delete it. It holds a dead credential once its client
is revoked (there, or by hand: below): delete it then.

### Cleaning up by hand

For what the operator leaves (an entry of `status.identityResiduals`, a Suite in `CannotVerify`, `RecordMismatch` or
`RealmsNotManaged`, a Suite deleted before `v0.12`), for a Suite `<suite>` in namespace `<namespace>`, on the Keycloak that the
platform names now only. A realm recorded for another Keycloak (`RecordMismatch`, `EndpointChanged`) is a residual for the owner of
that Keycloak (**The step of `v0.5` on a former Keycloak**): nothing through a former URL; once its residual is noted for the owner
of that other Keycloak, remove the entry `RecordMismatch` (as for `EndpointChanged`), nothing in Keycloak; and never the Secrets of
the namespace below, which serve the live Keycloak:

- the realm that the operator made: `spec.identity.realm`, or `<namespace>-<suite>` when it is empty. The realm and the
  clients that the operator made carry the attribute `lasuite.startx.fr/managed` with the value `<namespace>/<suite>`;
- in it, the clients with that attribute: `docs`, `drive`, `messages`, `grist` (while Grist was enabled with the flag on),
  `serviceaccount-messages` (made before `v0.12`; it can manage the users of the realm) and the extra clients;
- in the namespace, the Secrets `<suite>-<client>-oidc` of those clients and `<suite>-messages-identity-sync`.

**Before you delete a Suite whose identity you will clean up by hand, record what it says**, since a deleted Suite has no
spec:

```sh
kubectl -n <namespace> get suites.lasuite.startx.fr <suite> -o jsonpath='{.metadata.uid} {.spec.platformRef.name} {.spec.deletionPolicy} {.spec.identity.realm} {.spec.identity.clients}{"\n"}'
```

An empty `spec.identity.realm` means `<namespace>-<suite>`, which is then the realm; an empty `deletionPolicy`
means `Retain`. For a deleted Suite, once `kubectl -n <namespace> get suites.lasuite.startx.fr <suite>` answers NotFound,
run every read-only check of step 1, and stop if any of them matches:

1. **Nothing uses them** (read-only). Stop if one of these matches:
   - a Suite names the realm (its `REALM`, or `<NS>-<NAME>` when it has none) on any `SuitePlatform` that uses the same
     Keycloak: two platforms can share one Keycloak. List the platforms and their Keycloak, then the Suites:
     `kubectl get suiteplatforms.lasuite.startx.fr -o custom-columns='NAME:.metadata.name,MANAGED:.spec.identity.keycloak.managed,HOST:.spec.identity.keycloak.hostname,URL:.spec.identity.keycloak.external.url'`
     and
     `kubectl get suites.lasuite.startx.fr -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,PLATFORM:.spec.platformRef.name,REALM:.spec.identity.realm'`;
   - a Suite reaches it as an external issuer: an issuer that contains `/realms/<realm>`, with or without a trailing slash,
     on any host name of that Keycloak:
     `kubectl get suites.lasuite.startx.fr -A -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,ISSUER:.spec.identity.external.issuerURL'`;
   - a Secret that the record lists in `spec.identity.clients` still exists and its `clientId` names one of the clients
     below (a team may have copied the client id and the secret of `docs` into a Secret of its own): for each of them,
     `KUBERC=off command kubectl -n <namespace> get secret <name> --allow-missing-template-keys=true -o jsonpath='{.data.clientId}' | base64 -d | cat -vet; echo` (a client id,
     not a secret; `cat -vet` shows its control bytes, a tab as `^I`, and a trailing newline as `$`);
   - an app names one of the Secrets above as its oidc connection:
     `kubectl -n <namespace> get docs.lasuite.startx.fr,drives.lasuite.startx.fr,messages.lasuite.startx.fr,grists.lasuite.startx.fr -o custom-columns='NAME:.metadata.name,OIDC:.spec.connections.oidc.name' --ignore-not-found`;
   - a workload of the namespace mounts one of them or reads it in its environment (the use of an extra client); this
     prints the names that it finds, nothing else:
     `kubectl -n <namespace> get pods,deployments,statefulsets,daemonsets,jobs,cronjobs -o yaml | grep -oE '<suite>-[a-z0-9.-]+-(oidc|identity-sync)' | sort -u`.
2. **They are the operator's for this Suite** (read-only). In Keycloak, read the attribute on the realm and on each client
   from one partial export of the realm with its clients (the console of the Red Hat build of Keycloak 26: the realm, *Realm
   settings*, the *Action* menu, *Partial export*, clients included; this path is not verified on every version). A partial
   export masks the client secrets; do not export a single client instead, which may give its live secret. In the cluster,
   read the controller of each Secret:

   ```sh
   KUBERC=off command kubectl -n <namespace> get secret <suite>-docs-oidc <suite>-drive-oidc <suite>-messages-oidc <suite>-grist-oidc \
     <suite>-messages-identity-sync --allow-missing-template-keys=true -o custom-columns='NAME:.metadata.name,CONTROLLER:.metadata.ownerReferences[?(@.controller==true)].uid' \
     --ignore-not-found
   ```

   Keep only the clients with the attribute `<namespace>/<suite>`, in a realm whose `lasuite.startx.fr/managed` is
   `<namespace>/<suite>` and whose `lasuite.startx.fr/suite-uid` is absent or the uid that you recorded (else a later Suite of that
   name took the realm by the entry, and its clients are its own), and the Secrets of those names with no controller or the
   uid that you recorded (add the `<suite>-<client>-oidc` of each extra client; `<suite>-grist-oidc` is there when Grist ran with the flag on). Under `Delete` the Secrets went with the
   Suite; under `Retain` the ones that stay have no controller. A Secret with another controller belongs to someone else:
   keep it.
3. Delete those clients in the Keycloak console, one by one: `serviceaccount-messages` first.
4. Delete those Secrets one by one. Right before each delete, read its controller again (the command of step 2 with that one
   name), and go on only if it is still empty or the uid that you recorded: `kubectl delete` has no uid precondition, and
   the dry run proves only the name and the rights. Then a server dry run, and the delete:
   `KUBERC=off command kubectl -n <namespace> delete secret <name> --dry-run=server -o name`, then the same command without `--dry-run=server`.
5. The realm, only when the record says `Delete` (a Suite whose data you do not keep). **Deleting a realm deletes its users,
   their sessions, their links to ProConnect, and every client in it.** First:
   - run the checks of step 1 again: step 1 may be long past;
   - in a new partial export of the realm, stop if a client lacks the attribute `<namespace>/<suite>`, other than the
     clients that Keycloak makes in every realm (such as `account`, `account-console`, `admin-cli`, `broker`,
     `realm-management` and `security-admin-console`; the list is not verified on every version): a team made it, and the
     app behind it would break. Stop also on any identity provider in the realm: `v0.11` configures none, so someone added
     it by hand; its owner decides, and revokes its registration (such as ProConnect) after the delete;
   - check that no Suite `<namespace>/<suite>` exists now (`kubectl -n <namespace> get suites.lasuite.startx.fr <suite>`
     answers NotFound): a Suite of that name that exists may use the realm, and a realm of `v0.11` carries no UID, so until
     the marking of its platform is complete a Suite of that name made before the platform began it may still take it
     (decision I);
   - keep a copy of the users. A partial export keeps no users and masks the secrets: use a backup of the Keycloak
     database, or an export of the Keycloak CLI (`kc.sh export --realm <realm>`), which the Keycloak documentation runs with
     the server stopped (not verified on the Red Hat build of Keycloak 26). Either copy holds the client secrets and the
     password hashes of the users: treat it as a secret, keep it encrypted, and delete it when it is no longer needed.

   Then check the attribute of the realm once more, and its `lasuite.startx.fr/suite-uid`: absent or the uid that you recorded,
   else stop (a later Suite of that name took it by the entry). Then delete it in the console. Under `Retain`, keep the realm.

## Keycloak over HTTPS inside the cluster (OpenShift)

On OpenShift the operator and the apps reach a managed Keycloak over HTTPS, inside the cluster too
([ADR-0030](../adr/ADR-0030-keycloak-over-https-inside-the-cluster-on-openshift.md)). It needs the Red Hat build of Keycloak 26.6 or later
(the fields were checked against 26.6.9; see [compatibility](../compatibility.md)). On Kubernetes this is planned for `v0.12`: until
then the `SuitePlatform` shows the condition `KeycloakOverHTTP`. The real ProConnect provider will be refused for a Keycloak whose HTTP
port is open (the rule is for the ProConnect work, [WP-0008](../wp/WP-0008-proconnect.md): there is no code for it, and nothing connects it today).

What the operator makes, with no setting from you:

- A Service `<platform>-keycloak-serving` in the platform namespace, in front of the pods of Keycloak, whose annotation has OpenShift
  make and rotate its certificate (the Secret of the same name). It selects only the pods of that Keycloak.
- The Keycloak resource with that certificate and the hostname fixed to the public URL (`hostname-strict`), so that a forwarded
  `Host` or protocol does not change the issuer of the tokens. The Route re-encrypts to the Service, verified with the CA of the
  service certificates, and replaces the `X-Forwarded-For` header of the client.
- It tries HTTPS first, keeping HTTP open. When the operator's client works over HTTPS **and the Route answers for the public hostname
  through the router** (the operator asks `https://<hostname>/realms/master/.well-known/openid-configuration` and expects the issuer of
  Keycloak; if it does not, `IdentityReady` says what it waits for), the platform records `status.identityTransport: https` and gives
  the Suites the new URL and the CA bundle.
- **It closes the HTTP port once, and for good.** A Suite says `https` in its `status.identityTransport` only when every app of it
  that signs in is `Available` (rolled out, all its pods of the new revision), observed at its generation, and has read the oidc Secret as
  it is now: `status.oidcSecretVersion` of the app is the version of the Secret that the Suite wrote. It measures the running pods, not the
  Secret. It does not see an application that you installed by hand (see below).
  When no Suite that may still use the HTTP URL is left, the platform records `status.identityTransport: httpsOnly`, and only then closes the
  port. After that nothing is recomputed: a Suite that comes later, or one that never reports, never opens it again, and the API refuses
  to change or remove the field. (A platform that is deleted and made again, once no Suite is left or the finalizer was removed by hand, starts with HTTP open: that is a
  new installation. If Suites that run on HTTPS are left, they wait for it, it finds its transport from them, and it asks the Route to
  answer again before it closes HTTP, which the condition `KeycloakRouteAnswers` records. Do not delete a `SuitePlatform` to repair it.) A Suite blocks the closure when its status says `http`, or says nothing while it was reconciled
  by an operator before `v0.11`. While it does, `IdentityReady` stays `True` and the `SuitePlatform` has the condition `HTTPCloseBlocked`
  (a warning) that names the Suites, five at most. **There is no time limit and no force switch, and one Suite is enough**: a team that keeps an app of its Suite from rolling out keeps the port open for every
  Suite of the platform. Deleting that Suite unblocks it; withdrawing its enrolment does not. This is a known limit of `v0.11` (decision of 2026-12-18): HTTP stays
  open for every Suite, `KeycloakOverHTTP` stays, and the real ProConnect provider is not connected, until that Suite moves or is deleted. An
  override for the cluster admin is planned for `v0.12`. Look at the `IdentityReady` condition of
  the named Suite and fix it (a realm that exists and the operator did not make, an app that does not roll out, a CA that is refused), or
  delete the Suite if it is no longer used. `KeycloakOverHTTP` stays until the port is closed.
- **Apps that the operator cannot see.** A client of `extraClients`, the identity-sync Secret of Messages (before `v0.12`) and an application that you
  installed by hand get the HTTPS URL and the CA bundle (`ca.crt`) **as soon as the platform records `https`**, not at the closure: a
  consumer that reads the Secret must mount `ca.crt` (or use the public URL) before it restarts. A standalone app resource with an oidc
  Secret that you wrote keeps the HTTP URL (`http://<platform>-keycloak-service:8080`) and **stops working when the port is closed**. Move
  them to `https://<platform>-keycloak-serving.<namespace>.svc:8443`, with the CA of the service certificates and of the cluster, before the
  closure; `HTTPCloseBlocked` does not name them.
- **The condition `KeycloakOverHTTP` goes when the pods have rolled out**, not when the port is closed in the resource: the Keycloak operator may
  still report `Ready` for the generation before while old pods serve the port. The platform looks again every 30 seconds until the `Ready`
  condition is the one of the current generation **and** the StatefulSet that the Keycloak operator runs for it has rolled out pods
  with HTTP off (`KC_HTTP_ENABLED=false` in its template, every replica updated, ready and available, one revision): the Keycloak
  operator may report `Ready` for the new generation before its StatefulSet rolls. The StatefulSet must be owned by the
  Keycloak resource (its UID; the Keycloak operator does not mark itself as its controller), and no other object may claim to
  control it. A `Ready` condition that names no `observedGeneration`, a StatefulSet that cannot be read or that the Keycloak
  resource does not own, or a Keycloak operator that does not give HTTP to the container as `KC_HTTP_ENABLED` (the Red Hat
  build of Keycloak 26.6 does) keeps the condition, and its message says why. Known limits:
  - once `KeycloakOverHTTP` is gone it is not made again: a move of the platform away from a managed Keycloak and back, a
    restore or a write of the status removes it for good, and a later change of the template back to HTTP raises no warning;
  - it waits for ever when the StatefulSet uses `OnDelete` or a partition above 0, or when the `Ready` condition of the
    Keycloak resource names no `observedGeneration` (the Red Hat build of Keycloak 26.6.9 has neither);
  - it reads the variable, and only the exact value `false` closes. The Keycloak container must start as the Keycloak operator
    starts it: no command, or `/opt/keycloak/bin/kc.sh`, and only the arguments of the operator (`-Djgroups.bind.address=$(POD_IP)`,
    `--verbose`, `start`, `--optimized`), `start` included. Any other command (a shell such as `sh -c` or `bash -c`, `env`, `java`)
    or argument (`start-dev`, `--profile=dev`, `--http-enabled=true`, `--debug`, `--config-file`, a system property) keeps the
    condition. Its variables must be the ones that the Keycloak operator and lsn-operator write: the `KC_` and `KCKEY_` ones, the
    options of the JVM (`JAVA_OPTS*`, `JAVA_ADD_OPENS`, `JAVA_LOCALE`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`),
    `POD_IP`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and the three hashes that roll it (`LSN_TLS_HASH`, `LSN_DATABASE_HASH`, `LSN_INGRESS_TRUST_HASH`), each name once. Any other name
    (`CONFIG_ARGS`, which the launcher passes to its `eval`, `JAVA_HOME`, `PATH`, `LD_PRELOAD`, `SHELLOPTS`, `BASH_ENV`, `DEBUG`,
    `SMALLRYE_*`) keeps the condition, whatever its value, and so do `KC_DEBUG`, `KC_DEBUG_PORT` and `KC_DEBUG_SUSPEND`. So does,
    in the name of another variable or the value of any variable, in any case and spelling: `http-enabled` or the Quarkus option
    behind it (`insecure-requests`), the scheme of the management port (`http-management-scheme`), the profile (`KC_PROFILE`),
    a file or a location of configuration (`KC_CONFIG_FILE`; the cache file of `spec.cache` is not one), and the agents and
    remote ports of the JVM (`jdwp`, `-agentlib`, `-agentpath`, `-javaagent`, `jmxremote`). So do a `KCKEY_` or JVM variable from
    a reference, a `$(VAR)` that the kubelet expands in the arguments, a `KCKEY_` or a JVM variable (but `$(POD_IP)` when every
    `POD_IP` variable of the container is the address of the pod, as the Keycloak operator writes it), any `envFrom`, a lifecycle
    hook, an exec probe (the operator writes HTTP probes) and a working directory. The pods must also run the Keycloak container alone, with no init
    container (a native sidecar or any other), and that container must mount only what the Keycloak operator mounts:
    `/mnt/certificates`, `/opt/keycloak/conf/cache` and one `/opt/keycloak/conf/truststores/secret-<name>` or `configmap-<name>`
    per truststore. Any other mount (a `keycloak.conf`, `/opt/keycloak/providers`, `/etc/ld.so.preload`, the JVM) or a device
    keeps the condition (all of this from `v0.11.1`; `v0.11.0` checked fewer of these and no other container). Only a cluster
    admin can add these, through `spec.unsupported.podTemplate` or `spec.env` of the Keycloak resource, which is in the platform
    namespace. A variable of options of the JVM that loads options, a library, classes or a command that the operator does not read
    keeps the condition too (`-Xrun<lib>`, an `@argfile`, `-XX:VMOptionsFile`, `-XX:Flags`, `-XX:OnError`, `-XX:OnOutOfMemoryError`,
    `-Xbootclasspath`, `--patch-module`, `java.system.class.loader`, `java.library.path`, read after the quotes and backslashes that
    the launcher drops; the list is not exhaustive). This catches a mistake, not a cluster admin who means to hide the option, and the image
    is not read: a custom `spec.image` may carry its own `kc.sh` or `keycloak.conf`. The check is about HTTP: the transport of
    the cache between the pods of Keycloak (JGroups) is not read, so `KC_CACHE_EMBEDDED_MTLS_ENABLED=false` or
    `KC_CACHE_STACK=udp` give a cache in clear text inside the platform namespace with no condition.
- **A `Suite` that is created while the platform records `https` can write its first oidc Secrets with the HTTP URL** (its status is written
  at the end of its first pass, and the platform counts a `Suite` with no status as new): if the platform closes the port in that window, the
  apps of that `Suite` get a closed port until its next pass, which rewrites the Secrets and rolls the apps. It heals by itself, sends no
  credential in clear, and is a known limit of `v0.11` (a "pending" marker is planned for `v0.12`).
- The oidc Secret of each app gets a CA bundle (`ca.crt`): the trusted bundle that OpenShift injects (the system roots), the CA of the
  service certificates, and `network.tls.trustedCASecretRef`. They are read in the namespace of the platform only (the operator makes
  the ConfigMap `lsn-trusted-ca` there, which OpenShift fills), never in a namespace of a Suite, where whoever can edit ConfigMaps could add a
  CA. Docs, Drive and Messages mount it and set `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` in the pods of their backend (backend, workers,
  Jobs); the pods restart once. The service CA issues only for names of Services, and a namespace can get a certificate for its own Services. The operator itself trusts only that CA to reach Keycloak.
  From `v0.11.1` an app of a `Suite` whose identity the operator manages renders the CA only when the `ca.crt` of its Secret is, byte for
  byte, that bundle, and only with the issuers of the platform (`issuer`, `internalIssuer`). Otherwise it waits: `Progressing` is
  `True`, `Available` stays as it was (the app applies nothing, so its pods run as before), with
  the warning event `OIDCSecretWaiting`: while the issuers differ, while the bundle of the platform is not there, while the `Suite`
  holds its HTTPS Secrets, and over HTTPS while the Secret has no `ca.crt` or is not the one that the operator writes. A `ca.crt` that it
  does not use also gives the warning event `CANotTrusted`.
  **Known limit of `v0.11.1`, accepted (user decision of 2026-12-22):** the pods mount the oidc Secret itself, so a person or a
  controller that can update Secrets in the namespace of a `Suite` can change the CA that the running pods of its apps trust, until
  the `Suite` writes the bundle back; meanwhile the app is `Progressing` (with `Available` as it was) and says so. After an immutable edit, the `Suite` deletes and makes
  the Secret again, and the pods of its apps roll (the UID of the Secret is in the hash of their template), so that none keeps the
  copy that the kubelet cached. That writer is already trusted with every Secret of the namespace
  ([ADR-0022](../adr/ADR-0022-threat-model-and-delegation.md),
  [ADR-0028](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md)). The issuers are checked, so it cannot point the token and
  JWKS endpoints elsewhere. The full closure, a CA read from an object that the namespace cannot write (a ClusterTrustBundle, or the CA in the
  pod spec), is planned for `v0.12`.
- The management port of Keycloak is reachable from `openshift-monitoring` and `openshift-user-workload-monitoring` only.

**Trusted addresses.** Keycloak trusts `X-Forwarded-For` only from the addresses of the routers, which the operator reads from the cluster
unless you give them in `spec.identity.keycloak.trustedProxies` (CIDRs of 8 bits or more, the API refuses `0.0.0.0/0`):
- routers on the host network (the publishing strategy of the `default` ingress controller is `HostNetwork`): the machine network of the
  installation, or the subnets of the nodes. The pod network is not trusted;
- routers in pods: the pod network too, **and a pod of any tenant can then send a client address that Keycloak believes**. The client address
  in the logs and the brute-force detection is then not proof against a pod of the cluster, and `IdentityReady` says it. The URLs and the
  issuer do not depend on it;
- when the cluster does not say (no right to read the ingress controller, no address, more than 32 ranges), Keycloak trusts `127.0.0.1/32` alone
  (it never trusts everyone), only the client address is lost, and `IdentityReady` says to set the field. A cluster that serves Keycloak with a
  router shard of its own must set it.

**Upgrading an installation.** Keycloak restarts twice (once to serve HTTPS, once to close HTTP), so logins stop for a short time each
time; sessions that are open stay. The apps restart once when their oidc Secret changes. The second restart waits for every Suite to move
(see `HTTPCloseBlocked`), which can take as long as its apps need to roll out. The order is: every Suite has moved, the platform records
`httpsOnly` in its status and confirms the record, and only then the HTTP port is closed. It is never opened again.

**If the certificate breaks after the switch.** The operator never goes back to HTTP, so the platform waits, `IdentityReady` says what it waits
for, and the logins stop until the certificate is back (Keycloak does not start without it). To repair it, with the rights of the cluster admin:
1. Read `IdentityReady` and the events of the namespace of the platform.
2. Check the `service-ca` operator (`oc get co service-ca`) and the Service `<platform>-keycloak-serving`: its annotation
   `service.beta.openshift.io/serving-cert-secret-name` must be there.
3. Delete the Secret `<platform>-keycloak-serving`: OpenShift makes the certificate again, and the operator restarts Keycloak by itself (the
   hash of the certificate is in its environment).
4. If the CA of the service certificates was rotated, the Route and the apps follow once the ConfigMap `openshift-service-ca.crt` of the
   namespace of the platform has it.
Nothing here edits `status.identityTransport`, which the API does not let anyone lower, and the HTTP port is not opened again.

**After a restore.** A restore that strips the status makes the operator find HTTPS again from the Keycloak resource it closed, or from a
Suite that says `https`; until then a Suite that says `https` leaves its oidc Secrets as they are and asks nothing of Keycloak, and says so in
`IdentityReady` ("the platform does not say that HTTPS is recorded"). If you delete a `SuitePlatform` in that state, the realms of its Suites
are not deleted either, a Warning event on the Suite says that it waits, and the platform waits for its Suites: remove a finalizer by hand
only when you know that the Suites are gone. Restore the `SuitePlatform` before its Keycloak, or strip the `ownerReferences` of the
Keycloak resource that you restore, or the operator cannot apply it and waits.
Do not restore a `SuitePlatform` without its status while it is not detected as OpenShift (`spec.platform`) and its HTTP port is still
open: with no Suite that says `https` the operator applies Keycloak without its certificate again, and talks to it over HTTP, as it did
before `v0.11`. After a switch to an external Keycloak the Suites follow its URL, which may be HTTP, and the `ca.crt` of their oidc Secrets
is dropped. Downgrading the operator to `v0.10` opens the HTTP port again.

## The initial admin of a managed Keycloak

The Keycloak that the operator runs starts with a temporary admin of the master realm, in the Secret `<name>-keycloak-initial-admin`.
The operator uses it once, to make its own client, then **disables it** as soon as that client works
([ADR-0025](../adr/ADR-0025-transport-security-and-identity-hardening.md), D3). It never disables the admin of a Keycloak that
you run (external Keycloak, cases 4 and 5).

The order protects you from a lock-out: the operator records its client first, checks that the Admin API accepts it (a token is not
enough), deletes the shared client of `v0.5` if the platform still had it, and only then disables the initial admin and records that,
last. An error between two steps leaves a working client, and the next pass finishes the job; a client that Keycloak refuses as gone
or disabled (`invalid_client`), or that was made half way (the Admin API refuses its token with Keycloak's own 401), is recorded as
refused, never taken for a good one: the operator writes nothing to it until the way out (**A refused client**, below), and never
enables a disabled client. A client that Keycloak refuses with `unauthorized_client` is not made again either.
The initial admin is disabled when the first of these happens:

- the pass that makes the client of the operator;
- the first pass after an upgrade to `v0.11`, for a platform that was bootstrapped earlier;
- the pass that moves a platform from the shared client of `v0.5` to its own.

The client of `v0.5` is deleted with an admin of the master realm that works (the client of the platform has no right to delete a client
of the master realm), before the Secret of a given admin goes and before the initial admin is disabled. The operator takes over only
the roles that `v0.5` held for its work: the realm roles `create-realm` and `default-roles-master`, and the roles of the clients
`<realm>-realm` of master that the client of `v0.5` holds, never those of `master-realm`. The roles of the client of `v0.5`
outside that list do not hold the delete back: the message of `IdentityReady` counts them, in the pass that deletes it. It reads the roles of both clients
once, gives only what is missing (client by client), and checks, on two whole reads, that its own client holds them all, before the
move and again right before the delete: otherwise the client of `v0.5` is kept, and the message says how many roles are missing. A read
over its bounds, or one that fails, is no check, and nothing is deleted. Both steps find the client of `v0.5` by its `clientId`; an
empty answer counts only when the same lookup shows `master-realm`, which every master realm has, and the delete goes only to the
client read first. At the move, a client of `v0.5` that its `clientId` does not show while its credentials still log in is a note,
and the platform stays on it.

A mark on the Secret of the client (`lasuite.startx.fr/legacy-client-pending`) keeps this step to do until it is done, on a Keycloak
that you run too. The mark is not the only guard: before the Secret of a given admin goes, or the initial admin is disabled, the operator
asks Keycloak whether the client `lsn-operator` of `v0.5` is still there, and runs the step whatever the mark says (after a new
bootstrap, which deletes that Secret, for instance). When Keycloak cannot say (a lookup or a login that fails, a client of `v0.5` over
the bounds of the operator), no admin goes in that pass: the Secret of a given admin stays, and the message of `IdentityReady` says
why. While the check cannot conclude, an initial admin that is already disabled is recorded as retired only when no used given admin
waits to be deleted (a check that concludes records it in any case); once it is recorded that way, the operator does not check the
client of `v0.5` again by itself, until step c deletes the Secret of the client (**The step of `v0.5` on a former Keycloak**): check by hand
that the client `lsn-operator` is gone (master realm, Clients), and if it is there,
follow **The client of `v0.5` by hand**. The check runs at every pass where an admin is about to go (a used given Secret to delete, or the initial
admin to retire). It logs in with the given admin only once that admin was used, else with the initial admin; a given Secret that the
operator did not use is never tried by the check (a bootstrap and the step of the client of `v0.5` still try it first). The check
logs in once per pass, and the delete or the retire that waits logs in again: the delete of a used given Secret with that admin, the
retire with the initial admin. With no refused admin, a pass where one of them waits makes two logins, a pass where both wait makes
three; a refused given admin adds one refused login to each login that tries it first (the check, the delete, and in the pass of a
move the move and the step of the client of `v0.5`: two refused logins there). A given Secret that the check of the pass did not see
stays until the next pass, and one that is not the Secret that the pass read first (deleted and made again, or changed since) is not
deleted in that pass; the next pass checks it again. The message of an
unused given Secret says to delete it
only when the check of that pass asked Keycloak and found the client of `v0.5` gone; on a Keycloak that the operator runs, while
another platform may log in with a tagged `lsn-operator` there, or you cannot tell, it says to delete it now (step d of **The step
of `v0.5` on a former Keycloak**), and else asks you to check that client by hand first. On a Keycloak that another platform of the
cluster uses, the operator does not ask about the client of `v0.5`: an unused
given Secret gets the text that asks for the check by hand, and a pass where an admin is about to go says that the client of `v0.5`
is not checked, also when the step of the client of `v0.5` was the one that ran. Before the Secret of a given admin that was used goes,
the operator reads a realm that cannot exist with the own token of its client: only Keycloak's answer to that token (its 404) shows
that Keycloak itself took it. The check of the client of `v0.5` runs for a Keycloak that the operator runs, and for the Secret of a
given admin; on an
external Keycloak, check by hand that the client `lsn-operator` is gone (master realm, Clients; **The client of `v0.5` by hand**) before you
delete the Secret of its admin.

At the move, a client of `v0.5` whose lookup is empty counts as gone only when Keycloak refuses its login as it refuses a client that
is gone or disabled (`invalid_client`). Keycloak 26 answers `unauthorized_client` for a client that is there with another secret,
with its service accounts disabled, or made a public client: the platform stays on it. Any other refusal, or no answer, a 401 page of
a gateway included, keeps the platform on it too: `IdentityReady` is `False`, with the reason in its message.

While this step fails, the message of `IdentityReady` says why at every pass, and the platform keeps working: the operator keeps the
admins of the master realm that it holds (the Secret of a given admin, the initial admin of a Keycloak that it runs), since they are the
only ones that can delete that client; if the roles cannot be given before the move, the platform stays on the client of `v0.5`. A client
of `v0.5` that made more than 555 realms holds more roles than the operator copies, and a client of the platform that made more than
about 555 realms holds more than it reads: an admin of Keycloak gives the roles by hand (**The client of `v0.5` by hand**), or
checks that `lsn-operator-<platform>` holds them; then delete the client `lsn-operator` only once no other platform of this
Keycloak, of any cluster, may still log in with it; if one may, or you cannot tell, keep it, and tell the owners. The next pass sees
it gone (its lookup is empty and
`master-realm` is listed), clears the mark, then retires the initial admin.

Shared Keycloaks and the client of `v0.5`, until `v0.13`:

- Two clusters whose platforms use one Keycloak (an external one, or one that the operator of one cluster runs and the other reaches
  through its Route or Ingress) shared the client `lsn-operator` of `v0.5`. The operator sees only the platforms of its own cluster:
  the first cluster that moves takes over the roles of that client (the list above) and deletes it, and the other loses
  the admin roles of its `v0.5` realms. Move one cluster at a time, and give the client of each other platform, by hand first and
  after you tell its owner, the roles of the realms that the records of its Suites name only (**The client of `v0.5` by hand**).
- Two platforms of one cluster on one Keycloak: the move gives the own client of the first platform the admin roles of the `v0.5`
  realms of the other one as well, a grant wider than it needs.
- With fine-grained admin permissions, the admin may see a part of master only: the lookup of `master-realm` proves that one client,
  and the reads of the roles are what that admin may view. When you give the operator an admin for the move (on a Keycloak that the
  operator runs, only once step d allows), give one of the whole master realm.
- On a copy of another Keycloak, the copied `lsn-operator` holds the `<realm>-realm` roles of every realm of the copy, those of the
  platforms of the former server included: the step copies them all to `lsn-operator-<platform>`, `impersonation` included when the
  copied client holds it, a residual as the others of this list (on a Keycloak that the operator runs, step d of **The step of
  `v0.5` on a former Keycloak** gives the operator no admin while another platform may log in with that `lsn-operator`, or you
  cannot tell: no bootstrap-admin Secret, and the initial admin of `<name>-keycloak-initial-admin` disabled, since the check also
  runs with the initial admin alone; on an external one, the switch paragraph keeps a platform still on `v0.5` off a copy).

**The client of `v0.5` by hand**. In this order. If the client `lsn-operator` was regenerated or disabled and you did not do it,
ask who did first: it may be a stop (**To stop the operator**), which the new bootstrap undoes; if it may be a revocation (or a
stop), or you cannot tell, keep it as it is, tell the owner and stop there; a revocation is lifted only by whoever made it, or on
their word; if not, first the new bootstrap: once `IdentityReady` is `True` (after an `invalid_client`
the client of the platform is gone until then), an admin of Keycloak gives the client `lsn-operator-<platform>`, in the console of
the master realm, `create-realm`, `default-roles-master` and, for each `<realm>-realm` of the realms that the records of the
Suites of this platform name, checked by their tag as in step 2 of **A refused client**, and whose roles the client `lsn-operator`
holds (its role mapping: Clients, `lsn-operator`, Service accounts roles), only the 17 roles of **A refused client**: never
`impersonation`, never a role of `master-realm`; never the realms of another platform or cluster that `lsn-operator` also holds. The
client of each other platform still on this Keycloak, of this cluster or of another, gets, after you tell its owner, only the
`<realm>-realm` of the realms that the records of its Suites name, checked by their tag as in step 2 of **A refused client**, and
the same 17 roles only. Then delete the client `lsn-operator` only once no other platform of this Keycloak, of any cluster, may
still log in with it; if one may, or you cannot tell, keep it, and tell the owners (a platform still on `v0.5` logs in with it; this
platform, if it is still on `v0.5`, moves at its next pass once `lsn-operator` is gone and an admin
works).

**The step of `v0.5` on a former Keycloak**. The annotation `lasuite.startx.fr/legacy-client-pending` on the Secret
`<name>-keycloak-operator-client` holds the marker of the Keycloak where that step is still to do: `url:` and its URL for an
external Keycloak, the UID of the Keycloak resource for a managed one. The operator acts on it only for that same marker: after a
switch (a managed Keycloak to an external one, an external one to a managed one, a new URL, or a Keycloak resource made again),
`IdentityReady` says that the step was recorded for another Keycloak, at every pass where the client works and in the reason of a
client that does not work (refused as gone or disabled, `unauthorized_client`, `invalid_request`, or no answer; not while a new
bootstrap waits for an admin), and the operator keeps its admins: until step c below deletes the Secret of the client (which drops
the mark), the operator retires no admin (a used bootstrap-admin Secret stays, and the initial admin stays enabled), a residual
accepted for `v0.12`. A marker names
a URL or a
resource, not the data behind it, and whoever may write the Secret may write that annotation too, with a URL of their choice:
never take the former URL from the annotation or from a note of the operator. The same URL that now reaches a copy, a restore or
another server is a switch too, which the operator cannot see: follow this section all the same.

The operator acts only on the Keycloak that the platform names now. It never deletes or changes anything on a former Keycloak, and
this guide gives no step that does: no delete or change through a former URL, on a former server, in its database or in its
backups, whatever your records say. What a former Keycloak held stays there, as the residuals below, until its owner deals with
it.

Then, on the Keycloak that the platform names now, at its own URL, with an admin of that Keycloak, in this order:

- **a.** Note the mark: the names only, as in **A refused client**; a reminder, never an address.
- **d.** On a Keycloak that the operator runs, before b and c. The pass that follows runs the check of the client of `v0.5`: a
  tagged `lsn-operator` on this Keycloak has every `<realm>-realm` role that it holds copied to `lsn-operator-<platform>`, then is
  deleted, and the operator sees only the platforms of this cluster that name the same Admin URL. If a platform other than this one
  may log in with that `lsn-operator` (of any cluster, through any address), or you cannot tell, do not do c: keep the mark (if any;
  the operator then retires no admin by itself), give the operator no admin (below), tell the owners, and keep this as a residual;
  stop here: no b on a Secret, no c and no e until
  those owners have moved or you can tell. Otherwise, before any admin works for the operator: remove from that `lsn-operator` the
  `<realm>-realm` roles of the realms that the records of this platform's Suites do not name, checked by their tag as in step 2 of
  **A refused client** (no other platform logs in with it): the step of the operator then copies only those of this platform. The
  check runs at the first pass where an admin works and is about to go, with no delete of the Secret too, and with the initial admin
  alone when it logs in, with no admin given. A copy or a restore brings back the admins of its source as they were there, an
  initial admin enabled with the password of `<name>-keycloak-initial-admin` included, and the operator may use it at its first
  pass, before you can disable it: under the doubt of d, never point the platform, its URL or its Keycloak resource at such a copy
  or restore; keep it where it is, tell the owners and stop there. On a Keycloak that the operator runs: while a platform other than
  this one,
  of any
  cluster and through any address (its Route or Ingress, a gateway in front of them, or a copy of its data), may log in with a
  tagged `lsn-operator` there, or you cannot tell, give the operator no admin (**A new bootstrap**) and do not do c; keep the mark,
  and tell the owners. Giving the operator no admin means: no Secret `<name>-keycloak-bootstrap-admin` in the namespace of the
  platform (delete one that is there:
  `KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-bootstrap-admin --dry-run=server -o name`, then the same
  without `--dry-run=server`), and the initial admin of `<name>-keycloak-initial-admin` disabled there with an admin of your own on
  this Keycloak, through the console of an admin that works (**The console**). For that initial admin, read only its user name:
  `KUBERC=off command kubectl -n <namespace> get secret <name>-keycloak-initial-admin --allow-missing-template-keys=true -o jsonpath='{.data.username}' | base64 -d | cat -vet; echo`
  (never `-o yaml` or `-o json`), and find that user in the master realm. If that user carries the attribute
  `is_temporary_admin` (console, master, Users, the user, Attributes) and its user name is `temp-admin`, compared without case
  (the name that the Keycloak operator gives the initial admin; lsn-operator sets no bootstrapAdmin), it is the operator's
  temporary admin (ADR-0025 D3): disable it in any case, and tell whoever may use it. If not, or you cannot tell (no attribute
  shown, another name, an initial admin made before Keycloak 26): never disable that user; while its credentials log in, the
  operator uses them at its next pass and runs the step, and no step here prevents it: tell that user's owner now, who decides
  (a new password for that user stops it), and the owners of d; keep the mark and stop there (a residual, named for that owner). On a Keycloak that the
  operator
  runs, if no admin
  works, keep the mark, give no admin, tell the owners and stop. Do not switch a platform to that Keycloak. Stopping every node
  stops Keycloak for every platform that uses it: get their owners' word first; on a Keycloak that the operator runs, the operator
  keeps
  at least 1 instance, so this guide has no supported step to stop every node there: that route is a residual for v0.12. Where a pod
  of the Keycloak image runs `bootstrap-admin`, the password of the database comes from its Secret through `secretKeyRef`, never on
  a command line. The operator later records the
  disabled initial admin as retired; under this doubt, give no bootstrap-admin Secret (and never write the Secret
  `<name>-keycloak-initial-admin`), whatever `IdentityReady` asks; if you cannot make sure, do not switch the
  platform to that Keycloak. With no records, look in the console of this Keycloak (master realm, Clients): no client `lsn-operator`
  there, and d has nothing to decide; one there, and you cannot tell who logs in with it: keep the mark (if any) and give the
  operator no admin. While d keeps the mark,
  these stay, as residuals for their owner: `lsn-operator-<platform>` of this Keycloak may hold the secret that the former Keycloak
  also holds (the Secret survived the switch), until c; and the operator retires no admin until step c deletes the Secret of the
  client.
- **b.** If the admin that this platform's operator uses on this Keycloak may share its password with a former Keycloak (a copy of
  its data, or the same user and password there), change that password. On an external Keycloak: first put the new one in its
  `adminSecretRef` Secret (the stdin form of **A refused client**), then in Keycloak, then check a login with it
  (`kcadm.sh config credentials --server <url> --realm master --user <user> --config <path>`, which prompts: the rules of **A
  refused client**). On a Keycloak that the operator runs: give the operator no admin as in d (no bootstrap-admin Secret, and the
  initial admin of `<name>-keycloak-initial-admin` disabled), and change any other admin of this platform there in Keycloak only;
  give it an admin only at c, an admin that you made, in a bootstrap-admin Secret made in the same step as the delete of c (**A new
  bootstrap**), and only if d allows c. While d keeps the mark, every pass tries the admins that the operator knows and is refused,
  which counts against the brute-force detection of Keycloak (below). Never change an admin that another platform or a person uses
  or may use, or when you cannot tell: tell its owner.
- **c.** Give `lsn-operator-<platform>` a new secret: delete the Secret `<name>-keycloak-operator-client` with an admin that works
  (**A new bootstrap**), dry run first. That delete drops the mark. Never delete it while it names `lsn-operator` (a platform still
  on `v0.5`: its move would never happen; read the client id that it names first, with the jsonpath read of `.data.clientId` and
  `cat -vet` of **To stop the operator**, never with `-o yaml`, which prints its secret). A mark that is not this platform's (a
  Secret restored or copied from another platform, or written by someone who may write the Secret) goes the same way, under d.
  `KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-operator-client --dry-run=server -o name`, then the same
  without `--dry-run=server`.
- **e.** Only once c is done, never while d keeps the mark: on a Keycloak that the operator runs, its check runs the step of the
  client of `v0.5` at the pass where an admin is about to go (the event `LegacyClientStepRan` says it; it does not come while
  another platform of this cluster names the same Admin URL, since the check then asks nothing: check by hand then, **The client of
  `v0.5` by hand**); on an external Keycloak,
  **The client of `v0.5` by hand**, from its role grant on (c was its new bootstrap).

The residuals of a former Keycloak. Nothing in this guide removes them; their owner does, once that owner shows the server is not
the live one:

- On the former Keycloak: `lsn-operator-<platform>` and `lsn-operator`, with their secrets. The former secret of
  `lsn-operator-<platform>` stops working on this Keycloak once c is done.
- The former admin, whose password is in old backups of the `adminSecretRef` Secret.
- After a copy of the data: the admins of the master realm with their password hashes, the private keys of every realm, the
  sessions, and the confidential clients of master and of the realms of the Suites (the realms recorded for the former Keycloak are
  on this one too); so whoever holds the former copy, its database or its backups can sign tokens that the live realms accept, and
  log in as those clients, until they are rotated here. Offer this to its owner: on this Keycloak only, for the master realm and the
  realms of this platform only:
  - in master: on a Keycloak that other platforms also use or may use, or when you cannot tell, tell their owners and wait for their
    word before you rotate master; on an external Keycloak,
    master is its owner's: offer this to that owner, who decides. Add active `rsa-generated`, `rsa-enc-generated`, `hmac-generated`
    and `aes-generated` keys, then delete the copied providers, and sign out its sessions. This signs every admin out, every
    operator of this Keycloak logs in again (a pass may see one 401), the other clients of master log in again, and the offline
    tokens of master stop working. Change only this platform's own admin (b) and give a new secret only to this platform's own
    client (c), never to the admin or the client of another platform: tell their owners;
  - in the realms that the records of this platform's Suites name, checked by their tag as in step 2 of **A refused client**: tell
    the team, then add the same active keys, then delete the copied providers. This signs every user of that realm out, and its
    offline tokens stop
    working. For each client of a Suite whose Secret (`<suite>-<app>-oidc`, `<suite>-messages-identity-sync`) has this Suite as its
    controller (the uid of the Suite:
    `KUBERC=off command kubectl -n <namespace> get suites.lasuite.startx.fr <suite> -o jsonpath='{.metadata.uid}'`; the controller
    of the Secret: read it as in **Cleaning up by hand**, step 2, and again right before each delete), and that no team reuses (the
    condition `IdentityLeftover` `ClientsKept` of the Suite names the clients that a team reuses; if you cannot tell, keep it, and
    tell the team):
    Regenerate its secret, then `KUBERC=off command kubectl -n <namespace> delete secret <name> --dry-run=server -o name`, then the
    same without `--dry-run=server` (the operator keeps an existing Secret, and writes a new one once it is gone). A Secret with
    another controller, or with none (a team's own `<suite>-grist-oidc`, for instance), is not the Suite's: keep it. A client that
    another Suite uses: tell its owner, never regenerate or
    delete it yourself;
  - for every other admin, client or realm, tell its owner.
- After a copy of a Keycloak that this platform's operator ran, its former initial admin and the admins that your team gave it are
  admins of this Keycloak too: disable its former initial admin here (on a Keycloak that the operator runs, the user of
  `<name>-keycloak-initial-admin`; never a password changed in Keycloak only), unless another platform or a person uses it, or you
  cannot tell: tell its owner (on an external Keycloak, offer it to its owner); change or disable the admins that your team gave it,
  unless another platform or a person uses them, or you cannot tell: tell its owner.
- A former managed Keycloak after a switch to an external one: the Keycloak resource, its Route or Ingress and its database keep
  running, owned by this SuitePlatform: they are deleted with it. If another platform or another Keycloak instance may use them
  (through any address, or on that database), never delete this SuitePlatform until their owners have moved; this guide gives no
  other step for them. If the external URL that this platform names now may reach that Keycloak (its Route or Ingress, a second
  Route, or a proxy, a WAF or a gateway in front of them), or you cannot tell, it is the live Keycloak of this platform, not a
  residual: never delete this SuitePlatform while that may be so, for it or for any other reason (a re-creation included): that
  deletes the realms that `Retain` kept, and their users; this guide gives no step that detaches that Keycloak from it. Its initial
  admin, which the mark kept enabled, and a used bootstrap-admin Secret stay in the namespace with their passwords, and the operator
  no longer retires or deletes them: a residual for the owner of that Keycloak; when the external URL may reach it, they are admins
  of the live Keycloak: disable them, at the URL that this platform names now only, unless another platform or a person uses them,
  or you cannot tell: tell its owner.

These residuals come with no mark too, when the platform was still on `v0.5` at the switch (its Secret named `lsn-operator`): the
move on the new Keycloak, where `lsn-operator` is not found, copies nothing and leaves no mark, while the former Keycloak keeps
`lsn-operator` with `create-realm` and the admin roles of the realms of `v0.5`. The pass of that move says that `lsn-operator` is
not on this Keycloak (a Secret restored from before a move on this same Keycloak says it too, with nothing left).

When a pass of the step of the client of `v0.5` deletes `lsn-operator`, the operator says it in a `Normal` event
`LegacyClientStepRan` of the `SuitePlatform`, also when a later write of that pass fails, and in the message of `IdentityReady`,
except in the pass of a plain move from `lsn-operator` (its Secret named it), whose message has no note of it: only the event says
it. A `SuitePlatform` has no namespace, so the event is in the namespace `default`:
`KUBERC=off command kubectl get events -n default --field-selector reason=LegacyClientStepRan,involvedObject.kind=SuitePlatform`. A
delete that answers `404` (another writer deleted it first) sends no event: the note says that the roles were copied, and how many
were not taken over; if another `lsn-operator` is listed then, under another id, the note says so too, and the mark stays, and if
v0.5 tagged it, the next pass copies its roles and deletes it with the admins that the operator holds: on a Keycloak that the
operator runs, while another platform may log in with it, or you cannot tell, give the operator no admin now (step d of **The step
of `v0.5` on a former Keycloak**); on an external one, it acts there too, within minutes, with the admin of `adminSecretRef`: to
prevent it, delete this platform's Secret `<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step
cannot run without that admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script),
take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef>
-o name` answers NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A refused
client**) only once that owner decides that the step may run there (**Shared Keycloaks**, above). If the check after that `404`
fails, the note still says that the roles were copied, and the mark and the admins
stay. A delete that answered and whose check failed sends the
event: the note says that the check did not confirm it,
and the mark and the admins stay. A delete that answered while `lsn-operator` is still listed with the same id sends no event: the
note says that the operator cannot tell, and when a later pass finds it gone (a stale read), no event ever says that this pass
deleted it; listed under another id, another `lsn-operator` appeared since: the event comes, and the mark stays, and if v0.5 tagged
it, the next pass copies its roles and deletes it with the admins that the operator holds: on a Keycloak that the operator runs,
while another platform may log in with it, or you cannot tell, give the operator no admin now (step d of **The step of `v0.5` on a
former Keycloak**); on an external one, it acts there too, within minutes, with the admin of `adminSecretRef`: to prevent it, delete
this platform's Secret `<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step cannot run without that
admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there
first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers
NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A refused client**) only once that
owner decides that the step may run there (**Shared Keycloaks**, above). A delete with no verdict (a
`3xx`, a `5xx` such as a `504` of a gateway, or no answer) may have taken effect: the note says
so, and that the roles were copied; the mark and the admins stay, and no event ever
says it (a residual); with no event and `lsn-operator` gone, read the
role mapping of `lsn-operator-<platform>` (master realm, Clients, `lsn-operator-<platform>`, Service accounts roles) to see what was
copied. In every case where the mark stays (a `404` then a failed check, a failed check, the same id, no verdict, or another failure
of the step), the next pass runs the step again on any `lsn-operator` that v0.5 tagged, with the admins that the operator holds: on
a Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give the operator no admin now
(step d); on an external one, it acts there too, within minutes, with the admin of `adminSecretRef`: to prevent it, delete this
platform's Secret `<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step cannot run without that
admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there
first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers
NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A refused client**) only once that
owner decides that the step may run there.

An initial admin that Keycloak refuses (its password was changed) is tried at the check of the client of `v0.5` and again by the
retire: two refused logins per pass, which count twice against the brute-force detection of Keycloak. A given admin that was used and
whose password changed since is tried first by that check at every pass while the check cannot conclude (the message names its Secret
as refused), and twice per pass once the check concludes and the delete of that Secret waits (the check, then the delete): it
counts against the brute-force detection too. Fix or delete that Secret; never fix it while step d of **The step of `v0.5` on a
former Keycloak** gives the operator no admin: there, delete it (step d). A bootstrap, and the step of the client of
`v0.5` (an upgrade from `v0.5`), try the given admin first whether it was used or not: a given Secret with a stale password is one
more refused login at each of their passes.

Do not give a `SuitePlatform` a name that ends in `-realm`: Keycloak makes a client `<realm>-realm` in master for every realm, so the
realm `lsn-operator-<p>` of a Suite and the client `lsn-operator-<p>-realm` of a platform named `<p>-realm` would share a name.

What the operator cannot check is a note in the message of `IdentityReady`, at every pass until you act, and nothing is recorded:
the Secret of the initial admin is gone (never write it by hand; check in the master realm that the initial admin is disabled, and
check `lsn-operator` by hand; this note stays at every pass, a residual); the initial admin is refused for a reason other than being
disabled (its password was changed, or it is locked out: Keycloak answers `invalid_grant` for those too); the user is not found by
its name (it logs in by e-mail); the disable fails; the Admin API refuses the client. Only an account that Keycloak says is
disabled, or one that the operator has just disabled, is recorded as retired. A person who enables it again later does not get it
disabled again: the operator disables it once per bootstrap that it makes with the initial admin. An initial admin whose password
was changed is tried again at every pass, which Keycloak records as a failed login each time: at least every three minutes while the
platform is ready with a note (every 30 seconds while the move to HTTPS, the roll of the pods over HTTPS or the close of HTTP
waits), every 30 seconds while
`IdentityReady` is `False` with a reason. Disable the initial admin of this Keycloak: check in the master realm that it is that user
(the Secret `<name>-keycloak-initial-admin` names it, and whoever may write Secrets may change that name); if a person or another
platform may use it, or you cannot tell, keep it and tell its owner; otherwise disable it (with an admin that you made: **The
console**), and the operator then records it as retired; never delete the Secret `<name>-keycloak-initial-admin`, and never write it
by hand: it is the Keycloak
operator's. The record is on the Secret
`<name>-keycloak-operator-client` and is forgotten when the client is bootstrapped again with the initial admin, so a Keycloak with a
new database gets its new initial admin disabled too.

- **The console.** This is strict on purpose (user decision of 2026-12-13): there is no opt-out and no grace period, and the
  initial admin does not stay available for the console. Make an admin of your own before you rely on the console, with the Keycloak
  command `bootstrap-admin` in a pod of Keycloak (check its options on your Keycloak version,
  use a user name that is
  not the initial one, and let it prompt for the password: never on its command line); the user that it makes is temporary, so
  create a normal admin user in the console with it, then delete the temporary one. Its guide wants every node of Keycloak stopped
  first. Stopping every node stops Keycloak for every platform that uses it: get their owners' word first; on a Keycloak that the
  operator runs, the operator keeps at least 1 instance, so this guide has no supported step to stop every node there: that route is
  a residual for v0.12. Under the doubt of step d of **The step of `v0.5` on a former Keycloak**, on a Keycloak that the operator
  runs, if no admin works, keep the mark, give no admin, tell the owners and stop. Where a pod of the
  Keycloak image runs `bootstrap-admin`, the password of the database comes from its Secret through `secretKeyRef`, never on a
  command line.
- **A new bootstrap.** On a Keycloak that the operator runs: while a platform other than this one, of any cluster and through any
  address (its Route or Ingress, a gateway in front of them, or a copy of its data), may log in with a tagged `lsn-operator` there,
  or you cannot tell, give the operator no admin (no bootstrap-admin Secret, and the initial admin of
  `<name>-keycloak-initial-admin` disabled: step d of **The step of `v0.5` on a former Keycloak**) and do not delete the Secret
  `<name>-keycloak-operator-client` (its step c); keep the mark, and tell the owners. Otherwise, after the strip of step d on a
  Keycloak that the operator runs (on an external one, nothing is stripped), if the client of the operator is
  deleted or
  disabled in Keycloak, or the Keycloak has a new database, the operator cannot bootstrap it again with a
  disabled admin (a secret changed in
  Keycloak is **A refused client**, below): the
  platform says so in `IdentityReady`, naming the Secrets that it tried. A bootstrap puts a new random secret in the Secret
  `<name>-keycloak-operator-client` first, then makes the client with it: the former secret never reaches Keycloak again. While the
  client is recorded as refused (gone or disabled, or half made), the operator writes nothing to it, even with an admin that works:
  delete that Secret first (the way out), then give the admin below in the same step (the old secret stays valid in Keycloak until
  the bootstrap realigns the client). If you did not delete or disable the client, ask who did: if it may be a revocation or a stop,
  or you cannot tell, keep it as it is, tell the owner and stop there (the operator never enables a disabled client: only its owner
  does, in Keycloak). Deleting the Secret also loses the records above: the next bootstrap needs an
  admin too. On an external Keycloak (case 4), never make `<name>-keycloak-bootstrap-admin`: the operator neither reads nor deletes
  it there; restore the admin of its `adminSecretRef` instead (its stdin form is in **A refused client**). On a Keycloak that the
  operator runs, give an admin of the master realm in a Secret `<name>-keycloak-bootstrap-admin` of the platform namespace, with the
  keys `username` and `password`, its password from stdin and with no trailing newline (`bash` or `zsh`, never under `set -x` or
  `set -a`: xtrace prints the password, allexport exports it). The form runs in a subshell, so that the variable dies with it (`unset pw` first: a `pw` already exported keeps its export
  under `set +a`, and would reach the environment of `kubectl`),
  also on Ctrl-C during `kubectl`, and it keeps the exit status of `kubectl`. Delete a Secret of that name first if one is there
  (`KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-bootstrap-admin --dry-run=server -o name`, then the same
  without `--dry-run=server`): an AlreadyExists is never a reason for an apply or an
  edit. Then:
  `( set +xa; unset pw; printf 'Password: ' >&2 && IFS= read -rs pw && printf '\n' >&2 && printf '%s' "$pw" | KUBERC=off command kubectl create secret generic <name>-keycloak-bootstrap-admin -n <namespace> --save-config=false -o name --from-literal=username=<user> --from-file=password=/dev/stdin; rc=$?; unset pw; exit $rc )`.
  Never with the password in `--from-literal`, and never through Git or a GitOps tool (it would make the Secret again after the
  operator deletes it). Give an admin that you made for this (**The console**), with another user name than the initial one; once
  the operator deleted the Secret, delete that admin in Keycloak or change its password, and do the same for any admin that you gave
  that way: its password went through etcd and its backups. Make your normal admin first, so that the console is not lost. The operator tries it first, then the initial admin if it is refused (a typo in the password does not
  hide a working initial admin, and the note names the Secret that was refused), and **deletes the Secret** after use. It never
  disables that admin: it is yours. A Secret of that name that nothing used (the client works) is never tried by the check of the
  client of `v0.5`, and is a note at
  every pass: it says to delete it once the check of that pass asked Keycloak and found the client `lsn-operator` of `v0.5` gone; on
  a Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` there, or you cannot tell, it
  says to delete it now (step d of **The step of `v0.5` on a former Keycloak**), and else asks you to check that client by hand
  first. It holds a credential of the master realm. A client deleted in
  Keycloak comes back through this bootstrap with `create-realm` only: the manual step of **A refused client** gives back the admin
  roles of the realms of the Suites. While the step of the client of `v0.5` is still to do on an external Keycloak (the reason says
  so), the delete of the Secret of the client drops the mark of that step, and nothing checks that client again: check by hand that
  the client `lsn-operator` is gone; if it is there, once the new bootstrap works, follow **The client of `v0.5` by hand**. If the
  reason says instead that the step was recorded for another Keycloak, follow **The step of `v0.5` on a former Keycloak**. On a
  Keycloak that the operator runs, it checks that client again by itself after the new bootstrap, on that same Keycloak, unless
  another platform of this cluster names the same Admin URL; then check it by hand (**The client of `v0.5` by hand**).
- **A client of `v0.5` that waits.** A platform still on the client `lsn-operator` of `v0.5` moves to its own client only once
  the credentials of its Secret log in on this Keycloak, or once Keycloak refuses them as gone or disabled (`invalid_client`) and
  the lookup of the master realm does not find the client either. Otherwise `IdentityReady` is `False`, and the operator copies
  no role and deletes nothing (it makes no client, but in the case of a client found again within the pass, below, where
  `lsn-operator-<platform>` is made already):
  - Keycloak refuses those credentials with `unauthorized_client` (a secret that differs, service accounts disabled, a public or
    bearer-only client), answers `invalid_request` (its service-account user disabled), or refuses them as gone or disabled while
    the client is still there (refused as gone, not found, then found by the next lookup of the same pass: by then
    `lsn-operator-<platform>` is made, with a random secret that is not stored, and the next bootstrap writes another). A person
    decides which case it is:
    - a stop (**To stop the operator**, below), always the first guess for `invalid_request`: nothing to do; the platform waits as
      long as `lsn-operator` stays in place and refuses these credentials. Ask who did it, and never enable the service-account
      user of `lsn-operator`, nor give it back its secret, to unblock the move: that lifts the stop for every platform still on
      `v0.5` on that Keycloak, other clusters' included;
    - a switch of Keycloak: follow the switch of **To stop the operator** and **The step of `v0.5` on a former Keycloak**, and
      never touch the `lsn-operator` of the new Keycloak, which may be another cluster's;
    - a secret changed: ask who did first (it may be the stop of another cluster that shares this Keycloak); if it may be a
      revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a Keycloak that the operator runs,
      while another platform may log in with a tagged `lsn-operator` there, or you cannot tell, or while step d of
      **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and give the operator no admin (step d).
      Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way
      out of **A refused client** (delete the Secret
      `<name>-keycloak-operator-client`, give an admin), which
      makes
      `lsn-operator-<platform>`; then **The client of `v0.5` by hand**.
  - No verdict (a login or a lookup with no answer, another 401 than `invalid_request`): the next pass asks again by itself; if it lasts, check Keycloak
    and what stands in front of it.
- **A refused client.** Keycloak answers the login of the client `lsn-operator-<platform>` with `unauthorized_client` when its
  secret differs (changed or expired in Keycloak, a secret rotation policy, the Secret `<name>-keycloak-operator-client` changed in
  the cluster, or another platform of the same name uses this Keycloak), when its service accounts are disabled, or when it was
  made a public or bearer-only client (Keycloak then clears its secret). The operator does not make it again on that answer (two
  platforms of the same name would take the secret back from each other at every pass): `IdentityReady` is `False` and names the
  causes and the one way out. A client refused as gone or disabled, or half made, that stays refused gets the order to delete the
  Secret first from its second pass on: the operator marks it with the annotation `lasuite.startx.fr/client-refused` on the Secret
  of the client, and may find it again with a restore of the Secret. Keep that annotation: while the client is recorded as refused,
  the operator writes nothing to it (no update, no remake, no role), even with an admin that works; the way out ends it. The operator
  also writes nothing to a client of its own that is disabled, whose service accounts are off, that is public or bearer-only, or whose
  state Keycloak does not say, on every path. If you did not delete or disable that client, ask who did: if
  it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if it was disabled, the operator never
  enables it: only its owner does, in Keycloak (if the revocation was for a leaked secret: on a Keycloak that the operator runs,
  only after the strip of step d; on an external one whose step of v0.5 is still to do, first delete this platform's Secret
  `<adminSecretRef>` (dry run first; take out of there whatever makes it again; check that it stays gone) and give it back only once
  the owner of that Keycloak decides; then regenerate it in Keycloak before you enable the client, never a read of it, then the way
  out); if it was deleted, an admin that the operator holds makes it again, with a new secret,
  when Keycloak answers (to keep it out, disable it instead): take it out first (on a Keycloak that the operator runs: as in step d of **The step of
  `v0.5` on a former Keycloak**; on an external one: delete this platform's Secret `<adminSecretRef>`, dry run first; if
  anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first;
  then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers
  NotFound); if it cannot be taken out (an initial admin that you may not disable, step d), the next answered pass makes it
  again with that admin: tell
  the owner of the revocation and that user's owner, who decides (a new password for that user stops it).

  First rule out a platform of the same name on this Keycloak. With a platform of the same name on this Keycloak, or when you cannot
  tell, the way out moves
  the refusal to the other one: stop, and tell the owners of both; on a Keycloak that the operator runs, that platform is another
  cluster's: its owner renames or removes theirs; never delete or re-create this SuitePlatform for it (that deletes its Keycloak
  and, with a managed database, its realms and users), and never another platform's. Find the id of the client with
  `kcadm.sh get clients -r master -q clientId=lsn-operator-<platform> --fields id --config <path>`. To tell the cause, read the
  settings of the client without its secret:
  `kcadm.sh get clients/<id> -r master --fields bearerOnly,publicClient,serviceAccountsEnabled --config <path>` (keep `--fields`:
  a full read of a confidential client prints its secret).

  If you did not change the secret, ask who did first: it may be a stop (To stop the operator, below), which the way out undoes; if
  it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a Keycloak that the
  operator runs, while another platform may log in with a tagged `lsn-operator` there, or you cannot tell, or
  while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and give the operator no
  admin (step d). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is
  stripped), the way out: delete the Secret
  `<namespace>/<name>-keycloak-operator-client` and give an admin of the master realm in the same step (**A new bootstrap**; on an
  external Keycloak, the admin of `adminSecretRef`, never a bootstrap-admin Secret), and do not
  restore that Secret from a backup or from Git. The delete is no immediate revocation: the old secret stays valid in Keycloak
  until the bootstrap that realigns the client. The way out brings a new secret, and does not enable a disabled client: only the
  person who disabled it, or the owner of that Keycloak, enables it, in Keycloak. On an external Keycloak, restore
  the admin of `adminSecretRef` from stdin (`bash` or `zsh`, never under `set -x` or `set -a`): delete its Secret if it is there
  (`KUBERC=off command kubectl delete secret <adminSecretRef> -n <namespace>`), then
  `( set +xa; unset pw; printf 'Password: ' >&2 && IFS= read -rs pw && printf '\n' >&2 && printf '%s' "$pw" | KUBERC=off command kubectl create secret generic <adminSecretRef> -n <namespace> --save-config=false -o name --from-literal=username=<user> --from-file=password=/dev/stdin; rc=$?; unset pw; exit $rc )`.
  Never `kubectl apply` or `--save-config` (keep `--save-config=false` on the command, against a default of a kuberc, and `-o
  name`, against a default output such as `yaml`, which would print the password; `KUBERC=off` in front of `kubectl` turns every
  default of a kuberc off, and `command` skips a shell alias or function named `kubectl`, which may add a `-v` of 8 or more, which
  logs the request with the password; `KUBERC=off` also turns off a `credentialPluginPolicy` of the kuberc, so that every exec
  plugin of the kubeconfig runs: if you rely on one, put `KUBERC=<a file that holds only that policy>` in place of `KUBERC=off`, a valid kuberc with
  `apiVersion: kubectl.config.k8s.io/v1beta1` and `kind: Preference`: kubectl refuses to run when that path is missing or does not
  decode; an empty file, or a misspelled field (only a `kuberc:` warning), leaves the policy out: check that kubectl prints no
  `kuberc:` line, and that `KUBERC=<file> command kubectl kuberc view` shows the policy; before any command on a Secret, check the
  current context with `KUBERC=off command kubectl config current-context`, or name it with `--context`): each
  keeps a copy of the password in the metadata of the Secret, in the annotation
  `kubectl.kubernetes.io/last-applied-configuration` (`kubectl describe` does not show it, any read of the metadata does), and a
  failed apply prints it on stderr. The delete drops the other labels and annotations of that Secret, as a `kubectl replace` would:
  note those that your tools need before, and set them back after: its labels with
  `KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true -o jsonpath='{.metadata.labels}'`, the names of
  its annotations only (they also show whether a last-applied copy is there) with
  `KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true -o go-template='{{range $k, $v := .metadata.annotations}}{{println $k}}{{end}}'`,
  then the value of each annotation that your tools need, one key at a time, with
  `KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true -o go-template='{{with .metadata.annotations}}{{index . "<key>"}}{{end}}{{"\n"}}' | cat -v` (`with` keeps a Secret with no annotation from an error, on which kubectl prints the whole object; `cat -v` shows the control bytes of a value instead of sending them to the terminal):
  never the value of `kubectl.kubernetes.io/last-applied-configuration`, nor of another annotation that holds a copy of the whole
  object (some tools keep one, under a name of their own, such as `kapp.k14s.io/original` or `objectset.rio.cattle.io/applied`).
  Keep `--allow-missing-template-keys=true` on these reads: with `false` (on the command line or as a default of a kuberc), a
  missing key makes kubectl print the whole Secret to debug the template. A kuberc applies its defaults to every flag that is not
  on the command line, so `KUBERC=off` in front of a read of a Secret turns them all off at once, and `command` skips a shell alias or
  function named `kubectl` (one that adds a `-v` of 8 or more logs the answer: the whole Secret).
  Never `-o yaml` or `-o json` on a Secret, nor a jsonpath of its annotations: they print the values, the last-applied copy of the
  password included. The
  operator makes a new random secret and realigns a client that is enabled, with its service accounts on, and confidential (and
  gives it `create-realm` of master); it writes nothing to one that is disabled, whose service accounts are off, or that is public
  or bearer-only (**A refused client**). Before that:
  - for a bearer-only client: if you did not make that change, ask who did: it may be a revocation by an admin of Keycloak, after a
    leaked secret for instance; if it may be a revocation (or a stop), or you cannot tell, keep it as it is, tell the owner and stop
    there; a revocation is lifted only by whoever made it, or on their word; if not,
    `kcadm.sh update clients/<id> -r master -s bearerOnly=false --config <path>` (a merge, with no secret on the command line; the
    realign sends no `bearerOnly`, and Keycloak would clear the new secret otherwise). A
    bearer-only client that kept a secret answers 400 `invalid_client` instead (below);
  - under a secret rotation client policy, exclude `lsn-operator-<platform>` from it, or the refusal comes back (on an external
    Keycloak, that policy is the decision of its owner).

  The rules:
  - never copy a secret between Keycloak and the Secret, in either direction: either side may have been changed by someone else,
    and a platform of the same name would then share one client, with `create-realm` and the admin roles of the realms of both;
  - never send a partial client representation to Keycloak (a REST `PUT` of the client): Keycloak deletes its service-account user
    whenever `serviceAccountsEnabled` is not true in it. `kcadm.sh update -s` merges, and is safe;
  - `kcadm.sh` logs in without `--password` or `--secret` on its command line, with its configuration on a private temporary path
    that goes at the end. Open a child shell where `kcadm.sh` runs, so that the umask and the variable stay in it (`bash` on a
    workstation with `kcadm.sh`, or `kubectl exec -it <pod> -n <namespace> -- bash` in a pod of Keycloak; through a one-shot
    `kubectl exec ... -- kcadm.sh`, `"$d"` would expand on your workstation). In it, first
    `umask 077; d=$(mktemp -d) || exit 1; readonly d; trap 'rm -rf "$d"' EXIT; trap 'rm -rf "$d"; exit 130' INT TERM HUP` (`readonly`
    keeps a later `d=` from turning the `rm` elsewhere; these traps remove `"$d"` on exit, Ctrl-C at the prompt, a kill, a hang-up or
    a closed terminal; a `kill -9` leaves it: remove it by hand, under `/tmp` or `$TMPDIR`; a deleted pod takes its `/tmp` with it,
    unless a volume is mounted there; a `kcadm.config` left over holds a refresh token that removing the file does not revoke: sign
    that session out, in the console of the master realm, Sessions), then
    `kcadm.sh config credentials --server <url> --realm master --user <user> --config "$d/kcadm.config"`, which prompts (with
    `--user` and a confidential client, give `--secret` the value `-`, and it prompts for it too); every `kcadm.sh` command here
    takes that same `--config "$d/kcadm.config"` (written `--config <path>`), and at the end `exit` (the trap removes `"$d"`).
    Without it, `kcadm.sh`
    reads and writes `~/.keycloak/kcadm.config`. That file holds the tokens of an admin of the master realm, and the secret of a client if you log
    in with one. A bearer token of the REST API never goes on a command line either.

  Disabled service accounts, a public client made through the console, a public or bearer-only client made by a partial `PUT` (a
  `kcadm.sh` merge keeps the user), and a client deleted by a person remove the service-account user of the client, and with it the admin roles of the
  realms of the Suites that Keycloak gave it when it made them. The next login makes that user again with the default roles only,
  so `IdentityReady` can stay `True` without `create-realm`; the way out gives back `create-realm` only. Until an admin of Keycloak
  gives the other roles back, those Suites say `RealmConflict`. For a client that someone else deleted, ask who did first: if it may
  be a revocation (or a stop), or you cannot tell, keep it as it is, tell the owner and stop there; a revocation is lifted only by
  whoever made it, or on their word; if not, the way out (under its gate, above) comes before you give the roles. The manual step:
  1. take the realms from the record of each Suite of this platform: `status.managedIdentity.realms` where the record's
     `platformUID` is the UID of this platform (`kubectl get suiteplatform <name> -o jsonpath='{.metadata.uid}'`) and its
     `endpoint` names its Keycloak (`managed:<namespace>/<name>-keycloak` for the Keycloak that the operator runs; for an external
     one its URL without user information and with every trailing `/` removed, or `sha256:<hex>` of that URL when it is over 2048 bytes), without the
     entries marked `fromSpec` (`status.realm` is no record: the operator never writes it);
  2. check in Keycloak that each realm carries the attribute `lasuite.startx.fr/managed` with the value `<namespace>/<suite>` of
     that Suite (`kcadm.sh get realms/<realm> -r master --fields attributes --config <path>`): a realm whose attribute you cannot
     read, or that holds another value, is not taken; never take a realm that the record of another platform names, whether or not
     the operator says that this Keycloak is shared (it compares URLs);
  3. find the service-account user of the client (Clients, `lsn-operator-<platform>`, Service accounts tab, or
     `kcadm.sh get clients/<id>/service-account-user -r master --fields id --config <path>`);
  4. assign it, for each realm, only the 17 roles that Keycloak gives the creator of a realm, from the client `<realm>-realm` of
     master: `create-client`, `view-realm`, `view-users`, `view-clients`, `view-events`, `view-identity-providers`,
     `view-authorization`, `manage-realm`, `manage-users`, `manage-clients`, `manage-events`, `manage-identity-providers`,
     `manage-authorization`, `query-users`, `query-clients`, `query-realms`, `query-groups`, with
     `kcadm.sh add-roles -r master --uid <user-id> --cclientid <realm>-realm --rolename <role> ... --config <path>` (by `--uid`,
     with the id read in step 3). Never `impersonation`, and no other role
     found on that client.

  A 401 `invalid_request` comes from a client whose service-account user is disabled: find that user through the Service accounts
  tab of the client (the search of users hides service-account users). Ask who disabled it before you enable it: it may be a
  revocation that an admin of Keycloak made on purpose, after which the client would come back with the same secret. If it may be a
  revocation (or a stop), or you cannot tell, keep it disabled, tell the owner and stop there; a revocation is lifted only by
  whoever made it, or on their word, this way: on a Keycloak that the operator runs, while another platform may log in with a tagged
  `lsn-operator` there, or you
  cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and give the
  operator no admin (step d); otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing
  is stripped), first the way out (delete the Secret, give an admin;
  `IdentityReady` then says that the client was bootstrapped but
  cannot log in), and only then enable the user with `kcadm.sh update users/<user-id> -r master -s enabled=true --config <path>`.
  If it is neither a revocation nor a stop, enable it (never the user of the client `lsn-operator` of `v0.5`: **A client of `v0.5`
  that waits**) only once no admin of the operator logs in (step d with no residual); while one may, keep it as it is, tell the
  owners and stop there.

  A bearer-only client that kept a secret gets 400 `invalid_client` ("Bearer-only not allowed"), and the operator says that it
  cannot log in (one whose secret Keycloak cleared gets `unauthorized_client`: the bearer-only step above). If you did not make it
  bearer-only, ask who did: if it may be a revocation (or a stop), or you cannot tell, keep it as it is, tell the owner and stop
  there; a revocation is lifted only by whoever made it, or on their word; if not: on a Keycloak that the operator runs, while
  another platform may log in with a tagged `lsn-operator` there, or you cannot tell, or
  while step d of **The
  step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, give the operator no admin (step d), set `bearerOnly=false` only once no admin of the operator logs in
  (step d with no residual); while one may, keep it as it is, tell the owners and stop there. Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external
  one, nothing is
  stripped), after a revocation, whoever made it, or on their word, in this order, so that the client is never enabled,
  confidential and holding the kept secret at once (the operator writes nothing to a bearer-only client, so the way out alone clears
  nothing): disable the client, then set `bearerOnly=false` as above, then regenerate its secret in Keycloak (never a read of it),
  then enable it, then use the way out; with no revocation, set `bearerOnly=false`, then use the way out.

  To revoke a platform's access durably, disable its client `lsn-operator-<platform>` in Keycloak (the operator never enables it
  again: only its owner does). This holds for that client only: the clients of the apps in the realms of the Suites are set back to
  enabled (**What the operator owns in a realm**). A deleted client can be made again, with a new secret, after a switch, a restore or
  a re-made Keycloak, by an admin that the operator holds. The operator reads the client again after it stores the new secret, and
  writes nothing to it if it changed or stopped; a disable made between the second read and the write, in the same pass, is
  overwritten: Keycloak has no conditional update.

  First rule out a platform of the same name on this Keycloak (**A refused client**); with one, or when you cannot tell, do not
  rotate or stop that way: tell the owners of both and stop. To rotate the secret of the client, the operator running on: on a
  Keycloak that the operator runs, while another platform may log
  in with a tagged `lsn-operator` there, or you cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps
  the mark: never delete this Secret, and give the operator no admin (step d). Then do not rotate; to cut a secret that may have
  leaked, regenerate it in Keycloak and keep this Secret (**To stop the operator**). Otherwise, after the strip of step d on a
  Keycloak that the operator runs (on an external one, nothing is stripped), regenerate the secret in Keycloak,
  then delete the Secret (the way out); the operator makes a new random secret
  and realigns the
  client. A bootstrap never writes the former secret back: a new endpoint URL or Keycloak resource, a remake that stopped half way,
  or a client deleted while an admin works is a bootstrap, which stores a new random secret in the Secret first and sends that one.
  Under a secret rotation policy,
  also invalidate the rotated secret, which Keycloak keeps valid until its rotated expiration: Console, Credentials, Invalidate, or
  `kcadm.sh delete clients/<id>/client-secret/rotated -r master --config <path>`, never a read of it. Tokens already issued live until
  they expire.

  To stop the operator, in this order: first rule out a platform of the same name on this Keycloak (**A refused client**); with one,
  or when you
  cannot tell, do not rotate or stop that way: tell the owners of both and stop there: none of the steps below. Otherwise, in this
  order: first revoke every admin of
  the master realm that it can use (on an external Keycloak the admin of its `adminSecretRef`: disable it, or change its password in
  Keycloak, only when no other platform or person logs in with it; while one may, or you cannot tell, never touch that admin: tell
  the owner of that Keycloak, and delete this platform's Secret `<adminSecretRef>` instead (dry run first; if anything makes that
  Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays
  gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound); on a Keycloak that
  it runs:
  any bootstrap-admin Secret (delete that Secret; disable or delete that admin in Keycloak only if you made it for this platform
  (**A new bootstrap**); otherwise tell its owner), and the initial admin as in step d of **The step of `v0.5` on a former
  Keycloak** (read only its user name; disable it only if it carries `is_temporary_admin` and is named `temp-admin`; otherwise never disable
  it: tell that user's owner)); while an admin that you could not disable may log in (the residual of step d), or under the
  doubt of step d, never delete the Secret `<name>-keycloak-operator-client` (a pass would bootstrap with it and run the step):
  the stop then needs that user's owner (a new password for that user); then regenerate the secret of the client in Keycloak (under a secret rotation policy, also invalidate the
  rotated secret: Console, Credentials, Invalidate, or
  `kcadm.sh delete clients/<id>/client-secret/rotated -r master --config <path>`), or disable its service-account user
  (`invalid_request`, which no realign undoes), leaving the client enabled and in place; delete the Secret only after that, if at
  all. Check the effect. Keycloak saves login events only once someone turns them on for the master realm (off by default): turn
  them on first if they are off (Realm settings, Events, User events settings, Save events), or no `CLIENT_LOGIN` proves nothing;
  saved events keep IP addresses and user names, with no expiry by default, and turning the saving off keeps those already saved:
  set an expiration before you turn the saving on, or clear the user events after the check (`LOGIN_ERROR` keeps the user name as
  typed, which may be a password typed in the wrong field).
  The next pass comes at any moment (a change of a Suite or of the platform, or the poll: none on a healthy
  external Keycloak, about every 3 minutes on a healthy managed one; while the marking of decision I is not complete, every 3
  minutes on an external one and every 2 minutes on a managed one), so start one first with any harmless annotation of the platform,
  which the operator reconciles on, for example
  `kubectl annotate suiteplatform <name> lasuite.startx.fr/recheck="$(date +%s)" --overwrite`, wait for that pass (about a
  minute), then read `IdentityReady`: it is `False`, with `unauthorized_client` or `invalid_request`, or, once the Secret is
  deleted or on a platform still on `v0.5`, with the admins refused or the reason of the client of `v0.5`; if it stays `True`, the
  stop did not take (a move from `v0.5` may have landed in the middle of it: read the client id of the Secret again, below, and
  redo the stop on the client that it names); any other reason proves nothing, and a read right after the annotate may still show the previous pass. The
  operator writes `IdentityReady` itself: check Keycloak too, in the events of the master realm for the client that the Secret
  names (`lsn-operator` on a platform still on `v0.5`: read it below), in the console (Events, User events) or with
  `kcadm.sh get events -r master -q client=<clientId> --fields type,clientId,userId,time --config <path>`, and keep the events after the
  annotate (their `time` is in milliseconds, the value of the annotation in seconds): after the stop, `CLIENT_LOGIN_ERROR` and no
  `CLIENT_LOGIN` for that client; once the Secret is deleted, `LOGIN_ERROR` of the admins (client `admin-cli`:
  `kcadm.sh get events -r master -q client=admin-cli --fields type,clientId,userId,time --config <path>`) instead. Tokens already issued, which the operator reuses between
  passes, live until they expire. Once the Secret is deleted, the stop holds only while every admin stays revoked. Without the
  delete, the refusal holds even if an admin comes back only for a platform on its own client, while that client stays in place
  and its record holds (as in To rotate above: a new endpoint, Keycloak resource or database, or a client deleted while an admin
  works, is a bootstrap, which stores a new random secret in the Secret and sends it; a disabled client gets no write); a platform still on `v0.5` waits for a
  person as long as `lsn-operator` stays in place and refuses these credentials (its secret regenerated, its service-account user
  or the client disabled); a deleted `lsn-operator`, or a new endpoint on another Keycloak, lets it move once an admin works. A restore of the Keycloak database from before the stop brings the old secret
  back, and a recreated Keycloak resource is a new marker: redo the stop after either. In another order, the next pass (at any
  moment: a change of a Suite or of the platform, or the poll) realigns the client with a new random secret through the admin that
  still works, and the operator runs again.

  On an external Keycloak, the revoked admin of `adminSecretRef` is tried at every pass once the Secret
  `<name>-keycloak-operator-client` is deleted, and on a platform still on `v0.5` whose `lsn-operator` Keycloak refuses as gone or
  disabled (the operator then looks it up with that admin): each refused login counts against the brute-force detection of Keycloak,
  so delete the `adminSecretRef` Secret too once the stop is done (dry run first; if anything makes that Secret again (a GitOps
  tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone:
  `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; no tries at every pass, no credential at
  rest). A platform still on
  `v0.5` logs in with the client `lsn-operator`, not `lsn-operator-<platform>`: read which client the Secret names (a client id,
  not a secret) with
  `KUBERC=off command kubectl -n <namespace> get secret <name>-keycloak-operator-client --allow-missing-template-keys=true -o jsonpath='{.data.clientId}' | base64 -d | cat -vet; echo`
  (`cat -vet` shows the control bytes of the client id, a tab as `^I`, and a trailing newline as `$`: `lsn-operator$` is not
  `lsn-operator`). While the Secret of this platform names `lsn-operator`, the stop covers it too (regenerate its secret, and under
  a secret rotation policy invalidate its rotated secret, or disable its service-account user); while another platform may log in
  with it, or you cannot tell, get their owners' word before you touch it (it stops them too); a platform on its own client never
  regenerates, disables or deletes `lsn-operator` to stop: it may be another platform's. Never delete `lsn-operator` to stop: a
  platform still on `v0.5` moves once it is gone and an admin works. Never
  restore a Secret from before the move: while the client of `v0.5` logs in, the operator runs on it again. At a switch of Keycloak
  (a new URL, a managed Keycloak to an external one, an external one to a managed one, or the same URL that now reaches a copy, a
  restore or another server): first note whether the step of the client of `v0.5` is still to do, that is `IdentityReady` says that
  it was recorded for another Keycloak, or the
  Secret `<name>-keycloak-operator-client` carries the annotation `lasuite.startx.fr/legacy-client-pending` (read the names only,
  as in **A refused client**), or the Secret still names `lsn-operator` (read the client id as above). On a Keycloak that the
  operator runs: while a platform other than this one, of any cluster and through any address (its Route or Ingress, a gateway in
  front of them, or a copy of its data), may log in with a tagged `lsn-operator` there, or you cannot tell, give the operator no
  admin (no bootstrap-admin Secret, and the initial admin of `<name>-keycloak-initial-admin` disabled: step d of **The step of
  `v0.5` on a former Keycloak**) and do not do its step c; keep the mark, tell the owners and stop there. Otherwise, on a Keycloak
  that the operator runs, remove from that `lsn-operator`, on that Keycloak only, at its own address (never through an address that
  still reaches the Keycloak that the
  platform leaves), the `<realm>-realm` roles of the realms that the records of this platform's Suites do not name, as in step d:
  strip them before the switch, or give no admin until you have. On an external Keycloak, strip nothing from its `lsn-operator` (it
  may be another platform's): tell its owner. A copy or a restore brings back the admins of its source as they were
  there, an initial admin enabled with the password of `<name>-keycloak-initial-admin` included, and the operator may use it at its
  first pass, before you can disable it: under the doubt of d, never point the platform, its URL or its Keycloak resource at such a
  copy or restore; keep it where it is, tell the owners and stop there. A platform still on `v0.5` switched to a copy: its move logs
  in with
  the copied `lsn-operator`, copies every
  `<realm>-realm` role that it holds and deletes it, at the first pass where its credentials log in and an admin works, on an
  external Keycloak too; while a platform other than this one may log in with that `lsn-operator`, or you cannot tell, do not switch
  it, tell the owners and stop there. Otherwise, when none of the doubts above holds (another platform on a tagged `lsn-operator`, a
  copy or a restore, a platform still on `v0.5`), switch the platform, then follow **The step of
  `v0.5` on a former Keycloak** on the new Keycloak:
  its step c deletes the Secret `<name>-keycloak-operator-client` as soon as step d
  allows, for a new random secret (deleted before the switch, a pass in between makes the client again on the former Keycloak with
  the new secret, which the new Keycloak then uses too), never while it names `lsn-operator` (a platform still on `v0.5` keeps that
  Secret: its move, proven
  on the new Keycloak, writes a random secret anyway). Until then, `lsn-operator-<platform>` of the new Keycloak keeps the secret
  that the former Keycloak also holds: the residual of step d. What the former Keycloak holds stays there, as the residuals of that
  section, for its owner: nothing through a former URL.

  On an external Keycloak whose step of the client of `v0.5` is still to do, the way out also drops its mark, and nothing checks
  that client again: check by hand that the client `lsn-operator` is gone; if it is there, once the new bootstrap works, follow
  **The client of `v0.5` by hand**. If the reason says instead that the step was recorded for another Keycloak, follow **The step
  of `v0.5` on a former Keycloak**.

  Residual, a condition of the release: every bootstrap or realign that writes the client of the operator takes the `clientSecret`
  of the Secret `<namespace>/<name>-keycloak-operator-client`, and disabling or deleting the client in Keycloak is no revocation
  (above). Whoever may write Secrets in the platform namespace (create, update or patch) without reading them can choose the secret
  of a client that holds `create-realm` and, after a realign, the admin roles of the realms of the Suites. Such a writer can also set the annotation
  `lasuite.startx.fr/legacy-client-pending` to the marker of this Keycloak: the next pass where the client works runs the step of
  the client of `v0.5` with no proof (the roles of a tagged `lsn-operator` copied to `lsn-operator-<platform>`, then
  `lsn-operator` deleted). Give write on Secrets in the platform namespace only to those who may read them.

## Clients for other apps

An app that the Suite does not deploy, for example one that you install by hand, can join the realm of the Suite, with the
same single sign-on and global logout as the apps of the Suite. Declare it in
`spec.identity.extraClients`, when the operator manages the realms (cases 1 to 4):

```yaml
spec:
  identity:
    extraClients:
      - clientId: wiki
        displayName: Wiki
        rootUrl: https://wiki.example.com
        redirectUris: ["https://wiki.example.com/oidc/callback"]
        postLogoutRedirectUris: ["https://wiki.example.com/*"]   # the default: <rootUrl>/*
        backchannelLogoutUrl: https://wiki.example.com/oidc/backchannel-logout
```

The operator creates a confidential client with the standard flow, tagged with the Suite,
and writes its `oidc` connection Secret `<suite>-<clientId>-oidc`
([keys](connections.md#keys)). It sets the client back like the clients of the apps, and
creates it again with a new secret when it is deleted in Keycloak. Removing an entry
deletes the client and its Secret; so does disabling an app of the Suite, for the client
of that app. When the Suite then no longer signs users in through its realm (no other app
that signs users in, and no extra client), its remaining clients are revoked as
[when a Suite leaves its realm](#when-a-suite-leaves-its-realm-f20-f24), from `v0.12`. From
`v0.11.3` the client goes first, so that its secret stops working in Keycloak, then its
Secret, and from `v0.12` only once Keycloak deleted the client or answered that it is gone: a
client that Keycloak refuses to delete keeps its Secret. An oidc Secret that cannot be deleted
then is deleted by a later pass. While a Suite is refused (any refusal of its namespace, its
platform or its hosts) its identity is not reconciled: the client of an app that it disables and its Secret go only when
the refusal ends. The app itself goes at once only for a refused host (`DomainNotAllowed`) while the platform exists and
is not being deleted; for any other refusal it stays until the refusal ends. Each pass that
reconciles the clients (the operator manages the realm, and its Keycloak is ready) also
deletes, after it, a `<suite>-<clientId>-oidc` Secret that the Suite controls and that no
client it still wants names, such as the Secret of a client that was deleted in Keycloak
before its app was disabled. That list comes from the spec of the Suite, never from
Keycloak. A Secret that the Suite does not control (one that you wrote, one of another
Suite, one that a Suite of that name released with `Retain`) is never deleted, and a Suite
whose clients the operator does not manage (connection-only or external) prunes only once
the clients of the realm that it left are revoked. A failed prune is logged and reported by the
warning event `ClientSecretPruneFailed`, and holds nothing back. The client IDs `docs`, `drive`, `messages`, `filescanner`, `grist` and
`serviceaccount-*` are kept for the apps of the Suite. A Suite that was written before `grist` was kept and
that has an entry of that name is not refused again (the API server checks a stored object only when it changes): the
operator then ignores the entry, with a Warning event `ExtraClientIgnored`, and the client `grist` is the one of the app. With the flag off, or with Grist not enabled, the app has no client, so an entry named `grist` that the `Suite` still holds (the name is reserved for new entries) is not ignored: the `Suite` makes, or keeps, a client from the definition of the entry, and its Secret, until you remove the entry.

You can also create a client by hand in the realm, in the Keycloak console. The operator
never touches a client without its ownership attribute. For the global logout, set its
**Backchannel logout URL** to the logout URL of the app (for the apps of La Suite
numérique, `https://<host>/api/v1.0/backchannel-logout/`), turn **Backchannel logout
session required** on and **Front channel logout** off. For an app of La Suite numérique,
keep `OIDC_STORE_REFRESH_TOKEN` off: with it, the refresh of the access token drops the
stored ID token, and the next logout of the user stays local to that app. The
[values contract of the STARTX charts](https://github.com/startxfr/lsn-startx-context/blob/main/docs/guides/startx-charts-values-contract.md#single-sign-on-and-global-logout)
gives the values of each chart for single sign-on and global logout.

### Grist

A `Suite` that enables Grist (the flag `--enable-grist` of the operator is on) signs users in, so it has its realm and its client like the other apps when the platform manages the realms: the client `grist`, a confidential client
with the standard flow, whose only redirect URI is `https://<host>/oauth2/callback`, with PKCE (S256) required and a front-channel logout off. Grist has **no back-channel logout**: the client declares none, and one that is
added in the console is set back to empty at the next pass. The oidc Secret is `<suite>-grist-oidc`. With the flag off the `Suite` makes no client and no Secret for Grist, and removes the ones that it made.

`spec.identity.clients` has no field for Grist. A `Suite` that gives its own clients, or its own provider (or a platform whose realms the operator does not manage), writes the Secret `<suite>-grist-oidc` itself, with `issuer`,
`clientId` and `clientSecret`; `IdentityReady` says that it is needed (`ClientsRequired`) until it is there. The Secret that the operator made while it managed the realm is **not** taken for yours: `IdentityReady` says `ClientsRequired`, and the `Grist` waits, until you delete it and write your own, with `issuer` too. The operator
takes a Secret for its own, and not for yours, when it has the label `lasuite.startx.fr/suite` (with any value), the label `app.kubernetes.io/managed-by: lsn-operator`, an owner that is a `Suite` (of any name or UID) or an object of
the operator or of an operand (CloudNativePG, OpenSearch, Keycloak), or a deletion timestamp. A Secret that another controller owns, such as External Secrets or Sealed Secrets, is yours. This happens each time a `Suite` that managed the realm of
Grist stops doing so:
- it gives `spec.identity.external`;
- it gives `spec.identity.clients` to a platform that does not manage the realms (on a platform that manages them, the `Suite` is refused with `ClientsNotAllowed` and its apps wait, see [connections](connections.md));
- its platform stops managing the realms (`realmManagement: None`, or a Keycloak whose realms the operator does not manage);
- it is made again after `Retain`, while a Secret of the old one stays.

This is a status and a wait for the app, not a stop: nothing more is applied to the `Grist`, but **its pods keep the values that they have** until you replace the Secret and they roll. While the Secret is a leftover,
`IdentityReady` is `False`, and the apps that the `Suite` has not made yet are not made either. From `v0.12` the client `grist` that the operator made in the old realm is revoked once the `Grist` runs on your Secret ([when a Suite leaves its realm](#when-a-suite-leaves-its-realm-f20-f24)).

**Moving a Suite that runs Grist.** `spec.identity.clients` has no field for Grist, so the Secret of the team has the **fixed
name** `<suite>-grist-oidc`, the name of the one that the operator made. After the change of the `Suite`, the `Grist` waits, and then:

1. Read the Secret that the operator made: it is the operator's if its controller is the uid of this `Suite`, or if it has no controller and the label `lasuite.startx.fr/suite` is `<suite>`:
   `KUBERC=off command kubectl -n <namespace> get secret <suite>-grist-oidc --allow-missing-template-keys=true -o custom-columns='NAME:.metadata.name,CONTROLLER:.metadata.ownerReferences[?(@.controller==true)].uid,SUITE:.metadata.labels.lasuite\.startx\.fr/suite,MANAGEDBY:.metadata.labels.app\.kubernetes\.io/managed-by'`.
   Go on only if it is so; a Secret that someone else controls is theirs. (From `v0.12` the operator may have deleted it
   already: the client `grist` is revoked once `Grist` is not `Available` on its spec, and its Secret then goes.)
2. A server dry run, then the delete: `KUBERC=off command kubectl -n <namespace> delete secret <suite>-grist-oidc --dry-run=server -o name`, then the same command without `--dry-run=server`.
3. Write your own Secret under the **same name**, with `issuer`, `clientId` and `clientSecret` (the keys of an oidc Secret, [connections](connections.md)): no label `lasuite.startx.fr/suite`, no label `app.kubernetes.io/managed-by: lsn-operator`, no owner of the operator.
4. Check the object, not the intent (read-only): `KUBERC=off command kubectl -n <namespace> get secret <suite>-grist-oidc --allow-missing-template-keys=true -o jsonpath='{.metadata.labels}{" "}{.metadata.ownerReferences}{" "}{.metadata.deletionTimestamp}{"\n"}'` must show none of the three
   markers above, and no deletion timestamp. Then the `Grist` stops waiting (its condition), and its pods roll.

The operator revokes the client `grist` of the old realm, unless your Secret reuses it with its very secret
([when a Suite leaves its realm](#when-a-suite-leaves-its-realm-f20-f24)).

Two objects made by hand before the flag is turned on can stop the `Suite` or surprise you, and you remove them first:
- a Secret that you planted under the name `<suite>-grist-oidc` makes the `Suite` `Degraded` with the reason `SecretNotControlled` (Grist waits, which is safe) when it has no label of the Suite: delete it, and the `Suite` writes its own. A Secret with the label `lasuite.startx.fr/suite: <suite>` and no controller looks, to the `Suite`, like one that a `Suite` of that name released with `Retain`: it takes it back, and **replaces its content** without a refusal. A Secret with that label and another controller is refused (`SecretNotControlled`), and so is one that is immutable or that is not of type `Opaque`;
- a client `grist` that you made in the Keycloak console of the realm is never adopted: the `Suite` says `RealmConflict`, and the client loop stops, which keeps the clients of Docs, Drive and Messages of that `Suite` from being
  reconciled too. In the console, open the realm of the `Suite`, **Clients**, and delete the client `grist`; the operator makes its own.

## Known limitations

- **A lost back-channel logout leaves the session of the user in that app valid until the app session expires**: 12 hours for
  Docs (`SESSION_COOKIE_AGE`, `60*60*12` by default, which an environment variable can change), Drive and Messages (`60*60*12` in
  their settings); neither the operator nor the charts set it. By default Keycloak does not retry a back-channel call that fails or
  times out (no retry; the read timeout is 5 seconds), so a slow or unavailable app misses the logout. Logging out from one app ends
  its own session, but the other apps still depend on the back-channel call. Keycloak sends no back-channel logout when the SSO
  session expires (only when it ends by a logout). This is a residual of the protocol upstream, not a fault of the operator: a logout
  at Keycloak is best effort for an app that is slow to answer.
- **TLS verification of the OIDC calls, through the values of the apps**: from `v0.11` the lists of allowed values (ADR-0029) leave no
  app value that turns it off: such a value is off the list, so it is dropped (`ValueNotAllowed`) or refuses the app (`PolicyRefused`),
  for the apps of a `Suite` and for a standalone app (which needs a suite release with a list). This holds while the cluster admin
  controls the release repositories and their signatures (`--allowed-release-repositories`, and `--release-signature=enforce`, the
  default). It is about the values only; it does not cover:
  - an oidc Secret that a team writes (a standalone app, or a `Suite` with `spec.identity.clients`): it chooses `issuer` and
    `internalIssuer`, and an `http://` URL is accepted;
  - the apps that reach a managed Keycloak over HTTP: on Kubernetes, and on OpenShift until the platform records `https` (see
    [Keycloak over HTTPS inside the cluster](#keycloak-over-https-inside-the-cluster-openshift));
  - a namespace admin who edits the workloads of the apps.

  Before `v0.11` a team could also turn it off for its own apps through their values.
- A logout started at ProConnect does not reach Keycloak, so the apps keep their
  sessions; the operator does not configure ProConnect yet.
- The Keycloak of a managed platform exposes its admin console (`/admin`) and the master
  realm on its public hostname. Restrict them at your router or ingress until the operator
  separates the admin hostname.
- On Kubernetes the operator calls the Admin API of a managed Keycloak over HTTP, inside the cluster,
  on the port 8080 of the Keycloak Service. Limit who can reach that port with a
  NetworkPolicy until the operator uses TLS for it (`v0.12`). On OpenShift it uses HTTPS (see above).

## Case 1: managed Keycloak with a managed CNPG database

The default, and the setup of the STARTX single-node OpenShift lab.

**Prerequisites**

- A Keycloak operator that serves `keycloaks.k8s.keycloak.org` and watches the platform
  namespace: Red Hat build of Keycloak (one Subscription per namespace on OpenShift), or
  the community operator. Run the Red Hat build of Keycloak **26.6.10 or later**
  (`rhbk-operator.v26.6.10-opr.1`) or community Keycloak **26.8.3 or later**, for every
  Keycloak: the earlier releases carry CVE-2026-114461 (an account takeover through the
  WebAuthn passwordless authenticator) and, for a realm that brokers an identity provider
  (ProConnect, or one that you add), CVE-2026-127227 (Critical: log in as any local user); see the
  [compatibility matrix](../compatibility.md). Cases 2 and 3 have the same prerequisite.
- CloudNativePG, watching the platform namespace.
- For backups, from `v0.10`: an S3 bucket and a Secret in the platform namespace with
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and the CloudNativePG Barman Cloud
  plugin installed in the cluster (the operator checks it and never installs it).
- In public-sector mode: a ProConnect client, in a Secret with `clientId` and
  `clientSecret`, in the Suite namespace. The API asks for it, but `v0.11` does not read it:
  the operator does not configure ProConnect yet.

> On Kubernetes, the operator exposes Keycloak through an Ingress. With
> `network.tls.issuerRef` on the `SuitePlatform` (from `v0.6`), the Ingress has a TLS block
> for `hostname` and the annotation of that cert-manager `ClusterIssuer` or `Issuer`, so
> cert-manager writes its certificate in the Secret `<platform>-keycloak-tls`; the platform
> reports in `ProviderAvailable` when cert-manager is missing or the issuer is absent or
> not ready. Without `issuerRef`, terminate TLS for that host in front of the ingress
> controller, since Keycloak announces `https://<hostname>`. On OpenShift the Route uses
> the router certificate.

Sample: [`1-managed-keycloak-managed-cnpg.yaml`](../../config/samples/identity/1-managed-keycloak-managed-cnpg.yaml).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: idp-managed-cnpg
spec:
  namespace: lasuite-idp-managed-cnpg
  identity:
    keycloak:
      managed: true
      hostname: auth.apps.example.com
      instances: 1
      database:
        managed: true
        provider: cnpg
        instances: 1
        storage:
          size: 10Gi
        backup:
          destinationPath: s3://lasuite-keycloak-backups
          credentialsSecretRef: {name: keycloak-backup-s3}
          retentionPolicy: 30d
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
spec:
  platformRef: {name: idp-managed-cnpg}
  version: "2027.1.0"
  domain: acme.example.com
  identity:
    mode: public-sector
    # v0.11 does not configure ProConnect yet: the realm runs as private, and the Secret is not read.
    proconnect:
      environment: integration
      clientSecretRef: {name: proconnect-client}
  apps:
    docs: {enabled: true}
```

**Backups of the Keycloak database** (`v0.10`). With `database.backup`, the operator archives the WAL of the
managed cluster to the bucket through the Barman Cloud plugin of CloudNativePG, which the cluster must provide
(with cert-manager); the operator never installs it. The Secret `credentialsSecretRef` is in the platform
namespace, with the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. `destinationPath` names a bucket of its own,
with no path, that no other backup uses (from `v0.11`; a platform that backs up under a prefix keeps it, with the condition
`BackupBucketShared`: see [Upgrading a Suite](upgrading.md#backups-of-the-databases)). Without the plugin, `IdentityReady` says `ProviderMissing`; without the
Secret, it says `DatabaseUnavailable`; the database cluster is applied in neither case, so that it never runs
without the backups you asked for. Taking `backup` away removes the object store and the plugin. The operator
takes no backup of its own before an upgrade here, and does not restore. See
[Upgrading a Suite](upgrading.md#backups-of-the-databases).

`database` can be left out: it defaults to a managed CNPG cluster with one instance.

**What the operator does**

- Creates a CNPG cluster for Keycloak in the platform namespace, with the instances and
  storage given, and deletes it with the `SuitePlatform`. The `backup` field is accepted
  but not acted on before `v0.10`.
- Creates the `Keycloak` resource and its route or ingress at `hostname`.
- Bootstraps its admin client `lsn-operator-<platform>` in the `master` realm, then
  manages one realm per Suite (named
  `<namespace>-<name>` unless `realm` is set), one client per enabled app and the mappers
  (not the ProConnect identity provider of public-sector mode, which `v0.11` does not
  configure).
- Writes each app's OIDC connection Secret in the Suite namespace, and repairs a client
  deleted by hand.

**Unavailable**: nothing.

**Verify**: SuitePlatform `IdentityReady=True`; Suite `IdentityReady=True`, reason
`Reconciled`; `kubectl get clusters.postgresql.cnpg.io -n <platform namespace>` shows the
Keycloak cluster in a healthy state.

## Case 2: managed Keycloak with an existing CNPG cluster

Keycloak gets a role and a database in a CNPG cluster that you already run, in any
namespace. No superuser is used.

**Prerequisites**

- Case 1 prerequisites, except that the cluster already exists.
- The cluster is ready. Its namespace defaults to the platform namespace.

Sample: [`2-managed-keycloak-existing-cnpg.yaml`](../../config/samples/identity/2-managed-keycloak-existing-cnpg.yaml).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: idp-existing-cnpg
spec:
  namespace: lasuite-idp-existing-cnpg
  identity:
    keycloak:
      managed: true
      hostname: auth.apps.example.com
      database:
        managed: false
        cnpgClusterRef:
          name: shared-pg
          namespace: databases
          roleManagement: Operator
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
spec:
  platformRef: {name: idp-existing-cnpg}
  version: "2027.1.0"
  domain: acme.example.com
  identity:
    mode: private
  apps:
    docs: {enabled: true}
```

**What the operator does**

- Generates the password of the Keycloak role in a Secret in the cluster namespace.
- With `roleManagement: Operator` (default), adds its own entry to the cluster
  `spec.managed.roles` with a JSON Patch, and never changes the other roles or the rest of
  the cluster spec.
- With `roleManagement: Customer`, never changes the cluster. The SuitePlatform status
  gives the role entry to add; until then it reports `DatabaseRoleMissing`. Use it when a
  GitOps tool owns the cluster manifest. The entry looks like this (take the names from
  the status message):

  ```yaml
  # Add to your Cluster manifest, spec.managed.roles:
  - name: idp_existing_cnpg_keycloak
    ensure: present
    login: true
    passwordSecret: {name: idp-existing-cnpg-keycloak-db-role}
  ```

- Creates a CNPG `Database` owned by that role, in the cluster namespace, and copies the
  credentials that Keycloak needs into the platform namespace
  (`<platform>-keycloak-db-credentials`). The role and the database are named
  `<platform>_keycloak`, with `-` turned into `_`.
- Copies only the `ca.crt` of the cluster CA (`<cluster>-ca`) for Keycloak, which
  connects with `verify-full` to `<cluster>-rw.<namespace>.svc`.
- Then works as in case 1, once the role is applied and the database is ready.
- Keeps the role and the database when the SuitePlatform is deleted: they live in your
  cluster, and the operator never deletes data there. To remove them by hand once the
  SuitePlatform is gone (replace the names; the role is `<platform>_keycloak`):

  ```sh
  # 1. Let CloudNativePG drop the database, then delete its Database object.
  kubectl patch databases.postgresql.cnpg.io <platform>-keycloak -n <cluster namespace> \
    --type merge -p '{"spec":{"databaseReclaimPolicy":"delete"}}'
  kubectl delete databases.postgresql.cnpg.io <platform>-keycloak -n <cluster namespace>
  # 2. Once the Database object is gone, set the role entry of spec.managed.roles to
  #    ensure: absent, wait until CloudNativePG drops the role, then remove the entry
  #    (with roleManagement: Customer, in your own manifest).
  # 3. Delete the password Secret.
  KUBERC=off command kubectl delete secret <platform>-keycloak-db-role -n <cluster namespace>
  ```

**Unavailable**: nothing. With `roleManagement: Operator`, a GitOps tool that applies its
own `roles` list removes the Keycloak role from the cluster spec on every sync. Keycloak
keeps working, but CNPG stops managing its password and its deletion: declare the role in
that manifest, or switch to `Customer`. The operator looks at the cluster at least every
3 minutes and puts the entry back once; if it is removed again within 10 minutes it stops
and reports `IdentityReady=True` with the reason `DatabaseRoleConflict`. `Degraded` stays
`False`: the platform does not turn unavailable for it.

**Rights**: the operator may patch CNPG clusters and manage CNPG `Database` objects in
every namespace. It only touches its own role entry and its own `Database`.

**Verify**: SuitePlatform and Suite `IdentityReady=True`; `kubectl get databases.postgresql.cnpg.io -n
<cluster namespace>` shows the Keycloak database as applied.

## Case 3: managed Keycloak with an external PostgreSQL

Keycloak uses any PostgreSQL server, such as a cloud database service.

**Prerequisites**

- Case 1 prerequisites, without CloudNativePG.
- A database and a user that owns it, created by you.
- In the platform namespace: a Secret with `username` and `password`.
- In the platform namespace, a Secret with the CA of the server in `ca.crt`, named by
  `caSecretRef`. `sslMode` defaults to `verify-full`, which needs it, even when the server
  certificate comes from a public CA: put the CA bundle of your provider in `ca.crt` (for
  AWS RDS, the regional bundle of the RDS certificate authorities). Only `sslMode:
  require` or `disable` works without it, and they do not check the server identity.

Sample: [`3-managed-keycloak-external-postgresql.yaml`](../../config/samples/identity/3-managed-keycloak-external-postgresql.yaml).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: idp-external-pg
spec:
  namespace: lasuite-idp-external-pg
  identity:
    keycloak:
      managed: true
      hostname: auth.apps.example.com
      database:
        managed: false
        external:
          host: keycloak-db.abcdefgh.eu-west-3.rds.amazonaws.com
          port: 5432
          database: keycloak
          credentialsSecretRef: {name: keycloak-db}
          sslMode: verify-full
          caSecretRef: {name: keycloak-db-ca}
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
spec:
  platformRef: {name: idp-external-pg}
  version: "2027.1.0"
  domain: acme.example.com
  identity:
    mode: private
  apps:
    docs: {enabled: true}
```

**What the operator does**:

- Tests the connection itself, with the host, the credentials, the `sslMode` and the CA
  that Keycloak will use, before it creates the `Keycloak` resource and each time one of
  them changes. Until the test passes, the SuitePlatform reports `IdentityReady=False`,
  reason `DatabaseUnavailable`, with the error, and the `Keycloak` resource is left as it
  is: a wrong setting never reaches a running Keycloak.
- Copies only the `ca.crt` of `caSecretRef` into a Secret of its own for Keycloak, which
  connects with `verify-ca` or `verify-full`. With `verify-full`, `host` must be a name of
  the server certificate, not an IP address.
- Restarts Keycloak when the credentials Secret, the CA or the connection change: Keycloak
  reads them only at start.
- Then works as in case 1. It never creates or deletes the database.

**Unavailable**: database backups by the operator; they are yours.

**Verify**: Suite `IdentityReady=True`. A connection problem shows on the `Keycloak`
resource and as SuitePlatform `IdentityReady=False`, reason `DatabaseUnavailable`.

## Case 4: external Keycloak through the Admin API

You run Keycloak and give the operator admin credentials to manage the realms of the
Suites.

**Prerequisites**

- A Keycloak reachable from the cluster: the Red Hat build of Keycloak **26.6.10 or later**
  (`rhbk-operator.v26.6.10-opr.1`) or community Keycloak **26.8.3 or later**, for every
  Keycloak: the earlier releases carry CVE-2026-114461 (an account takeover through the
  WebAuthn passwordless authenticator) and, for a realm that brokers an identity provider
  (ProConnect, or one that you add), CVE-2026-127227 (Critical: log in as any local user); see the
  [compatibility matrix](../compatibility.md).
- In the platform namespace: a Secret with the credentials of an admin of the master realm (`adminSecretRef`), used to
  create the `lsn-operator-<platform>` client and at every later bootstrap or realign; while it works, disabling or deleting
  that client in Keycloak is no revocation (**A refused client**). Make it, the first time too, with the stdin form of
  **A refused client** (`kubectl create`, the password from stdin): never `kubectl apply` or `--save-config`, never the password in
  `--from-literal`. For a private CA, a Secret with `ca.crt`.
- In public-sector mode: a ProConnect client Secret in the Suite namespace (not read by
  `v0.11`, which does not configure ProConnect).

Sample: [`4-external-keycloak-admin-api.yaml`](../../config/samples/identity/4-external-keycloak-admin-api.yaml).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: idp-external-managed
spec:
  namespace: lasuite-idp-external-managed
  identity:
    keycloak:
      managed: false
      external:
        url: https://sso.example.com
        realmManagement: Managed
        adminSecretRef: {name: keycloak-admin}
        caSecretRef: {name: keycloak-ca}
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
spec:
  platformRef: {name: idp-external-managed}
  version: "2027.1.0"
  domain: acme.example.com
  identity:
    mode: public-sector
    # v0.11 does not configure ProConnect yet: the realm runs as private, and the Secret is not read.
    proconnect:
      environment: internet
      clientSecretRef: {name: proconnect-client}
  apps:
    docs: {enabled: true}
    messages:
      enabled: true
      mailDomains: [acme.fr]
```

**What the operator does**: with the admin of `adminSecretRef`, and the CA of
`caSecretRef` when your Keycloak has a private certificate, it creates its confidential
`lsn-operator-<platform>` client in the `master` realm, then uses only that client to
manage realms, clients and mappers as in case 1. It only changes objects that
it created and tagged; it never touches users, groups or objects created by your
administrators. The
SuitePlatform reports `IdentityReady=True` once its client works; the client Secrets of
the apps hold the issuer `<url>/realms/<realm>`, which the pods reach by your URL.

**Unavailable**: nothing on the identity side. The Keycloak instance and its database are
yours to run.

**Verify**: Suite `IdentityReady=True`, reason `Reconciled`; the realm appears in your
Keycloak with the attribute `lasuite.startx.fr/managed`.

## Case 5: external Keycloak in connection-only mode

You run Keycloak and keep its administration. The operator only connects the apps.

**Prerequisites**

- A realm per Suite, created by you.
- One confidential client per enabled app that signs users in (Docs, Drive, Messages),
  with the redirect URIs of the app hostnames.
- In the Suite namespace, one Secret per app with `issuer`, `clientId` and `clientSecret` (the keys of an oidc Secret,
  [connections](connections.md)); the apps refuse a Secret without `issuer`.
- In public-sector mode, ProConnect configured by you as an identity provider of the realm.
  That realm brokers, the case where CVE-2026-127227 bites: run the minimum Keycloak of
  case 4 (Red Hat build of Keycloak 26.6.10, community 26.8.3, or later). The `Suite` shows
  `ProConnectNotConfigured`, whose message says that ProConnect is configured in your realm
  or provider; nothing is refused.

The step-by-step checklist, with the clients, redirect URIs, roles and checks to run
before you give the Secrets to the operator, is the
[Keycloak connection-only checklist](https://github.com/startxfr/lsn-startx-context/blob/main/docs/analysis/openshift-readiness/keycloak-connection-only-checklist.md).

Sample: [`5-external-keycloak-connection-only.yaml`](../../config/samples/identity/5-external-keycloak-connection-only.yaml).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: idp-external-connect
spec:
  namespace: lasuite-idp-external-connect
  identity:
    keycloak:
      managed: false
      external:
        url: https://sso.example.com
        realmManagement: None
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
spec:
  platformRef: {name: idp-external-connect}
  version: "2027.1.0"
  domain: acme.example.com
  identity:
    mode: public-sector
    realm: acme
    clients:
      docs: {name: acme-docs-oidc}
      drive: {name: acme-drive-oidc}
  apps:
    docs: {enabled: true}
    drive: {enabled: true}
---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: globex
spec:
  platformRef: {name: idp-external-connect}
  version: "2027.1.0"
  domain: globex.example.com
  identity:
    mode: private
    external:
      issuerURL: https://login.globex.example.com/oauth2
    clients:
      docs: {name: globex-docs-oidc}
  apps:
    docs: {enabled: true}
```

The Secret names of this sample (`acme-docs-oidc`) suit a new Suite. For a Suite that moves from managed identity,
whose operator Secret already has that name, use another one ([F24](#when-a-suite-leaves-its-realm-f20-f24)).

The second Suite of this sample (`globex`) uses an OIDC provider other than Keycloak:
`identity.external.issuerURL` names it, and `clients` lists the same Secrets. It works on
any platform.

**What the operator does**: passes the issuer and the client Secrets to the apps. It never
calls the Keycloak Admin API. The SuitePlatform reports `IdentityReady=True`, reason
`ConnectionOnly`; each Suite too, once it gives a Secret with `clientId` and
`clientSecret` for each enabled app that signs users in (`ClientsRequired` until then).

**Unavailable**:

- ProConnect brokering by the operator: configure it in your realm.
- The Messages `identity_sync` service account.
- Repair of a client deleted by hand, and secret rotation.

**Verify**: Suite `IdentityReady=True`, reason `ConnectionOnly`, with a message that lists
the unavailable features.
