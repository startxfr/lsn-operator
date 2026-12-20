# Deploying an app

An app resource (`Docs`, `Drive`, `Messages`, `FileScanner`) deploys one app from the
chart of a suite release, on the [connection Secrets](connections.md) that it names.
This guide describes the resource, what the operator does with it, and how to change it.
[Getting started](getting-started.md) shows the first deployment.

> Status, `v0.10`: the operator deploys **`Docs`** (since `v0.3`), **`Drive`** and
> **`Messages`**, and a `Suite` creates the resources of its enabled apps
> ([below](#created-by-a-suite)). `FileScanner` is in `v0.8` ([file scanning](file-scanning.md)), and the inbound mail of
> Messages in `v0.9` ([Messages mail](#messages-mail)).

## What the operator does

For an app resource, the operator:

1. fetches the **suite release** named in `spec.version` from OCI, then the chart that the
   release pins, by digest;
2. renders the chart in the operator, with the values of the release, your `spec.values`,
   and the values it owns (host name, connections, platform);
3. applies the result with server-side apply, in the phases of the release: the
   Jobs of the `pre` phase (such as a database migration) run to completion before the main
   objects are applied, and the `post` Jobs after;
4. keeps it that way: an object changed by hand is put back, and an object that the chart
   no longer renders is deleted. It only deletes objects that carry its label
   `lasuite.startx.fr/app`.

It also creates objects of its own: the Secret `<name>-generated`, with the Django secret
key and the other keys of the app (in Messages the salt key, which must never change),
written once and never rotated; the Secret `<name>-values` with the
[effective values](#effective-values); and, for Docs when a connection Secret carries a
CA, the ConfigMap `<name>-database-ca` (Drive and Messages mount the CA from the database
Secret). A change of a connection Secret renders the app again, and rolls the pods that
read it.

## Created by a Suite

A `Suite` creates one resource per enabled app, named after the app (`docs`, `drive`,
`messages`) in its namespace, once its infrastructure and identity are ready
([ADR-0017](../adr/ADR-0017-suite-composition.md)). It sets, and sets back when they are
changed, the fields it owns: `version`, `release`, `connections`, `openshift`, `hostname`
(by default `<app>.<domain>`), `chart`, `placement`, `components`, `suiteValues` (from
`Suite.spec.apps.<app>.values`) and, for Messages, the mail settings. It never writes
`spec.values`: that field is yours, on the resource that the `Suite` created.

**The inputs of an app of a `Suite` come from the `Suite` only** (`v0.11`). Every field of the
spec of the resource is owned by the `Suite`, except `spec.values`. The `Suite` records the
UID of the resource that it manages in `Suite.status.createdApps`, which only the operator
writes, and the app reconciler renders such an app from what the `Suite` computes, never from
the owned fields of the resource. An owned field that differs on the resource (a hostname, a
chart, a connection, `spec.release`, the mail settings, a field that the `Suite` leaves
empty) stops the app: `Supported=False` and `Degraded`, reason `PolicyRefused`, with the
names of the fields, and nothing is applied until the `Suite` writes them back, on its next
pass. The `Suite` reports it in `AppsReady`, with the name of the app and its reason.

- A resource of the same name that the `Suite` did not create is never taken: the
  `Suite` creates its apps (it never applies over a name that it has not seen yet), reports
  `AppsReady=False`, reason `AppConflict`, and stays Degraded until you delete it.
- A resource that the `Suite` controls and has not recorded (made by an operator before
  `v0.11`, or restored from a backup) is recorded when every owned field is what the `Suite`
  computes. If one differs, the `Suite` reports `AppConflict` with the names of the fields
  and records and applies nothing: put the fields back, or delete the resource with
  `--cascade=orphan` ([deleting](#deleting)), and the `Suite` creates its own.
- **Replicas.** On an app of a `Suite`, a `replicas` or `replicaCount` key in `spec.values`
  is not applied, and `Supported` names it: set the replicas in the `Suite`, in
  `spec.apps.<app>.values` (the list of the suite release applies there too) or in
  `components`.
- **A map of the `Suite` cannot be erased.** On an app of a `Suite`, `spec.values` that sets
  `null`, a scalar or a list where `spec.apps.<app>.values` holds a map (`backend: null`)
  stops the app (`PolicyRefused`, with the paths): set the keys under it instead.
- **The values of Messages: the list of the operator** (user decision of 2026-12-20). The
  suite releases carry no list for Messages, so the operator holds one, for the values of the
  `Suite` and for `spec.values` alike: the replicas (`frontend`, `backend`, `workers.pools.*`
  from 0 to 20; `pymta` and `mpa` from 1 to 20), the concurrency of the workers (1 to 64),
  `resources.limits` and `resources.requests` (`cpu` up to 64, `memory` up to 256Gi) of each
  part, `<part>.pdb.enabled`, `config.maxIncomingEmailSize`, `pymta.maxConcurrentData`,
  `jobs.ttlSecondsAfterFinished` and `jobs.backoffLimit`. The operator checks each kind
  itself (a string is not a number). Any other value (an image, a variable, a volume, a
  Secret, the mail settings, a parent set to `null`) stops Messages (`PolicyRefused`, the paths
  named), and nothing is applied. The one exception, in the values of the `Suite` only:
  `pymta.tls.enabled` and `pymta.tls.existingSecret`, a Secret of type `kubernetes.io/tls`
  with `tls.crt` and `tls.key` only, which the operator did not make. Known limits: the check
  is made at each pass, and a Secret of that name deleted and made again between two passes
  reaches pymta through the kubelet before the next check; a serving certificate that
  OpenShift makes for a Service is not "made by the operator", and may be named. The relay, inbound mail,
  the mail domains and the technical domain (`technicalDomain`) are fields of
  `spec.apps.messages`.
- **Docs, Drive and the file scanner on a release without a list** (before
  `2027.1.0-alpha.13`, user decision of 2026-12-20): the operator holds the lists of
  `alpha.13` and applies them, to the values of the `Suite` and to `spec.values`, for the
  charts that `alpha.1` to `alpha.12` pin only (a release without a list that pins another
  chart is refused); a value off the list stops the app (`PolicyRefused`, the paths named). From `alpha.13` the list of the
  release applies to both, and drops what it does not allow.
- Disabling an app deletes its resource, the objects of its chart, and the `spec.values`
  you set on it: put the values meant to last on the `Suite`. For Messages, back up the
  Secret of its keys first ([deleting](#deleting)).
- `Suite.status.apps` gives the URL, chart version and readiness of each app;
  `AppsReady` is `True` when all are Available, and the `Suite` is Available only then.

To change a field that the `Suite` owns, change the `Suite`. An edit of that field on the
app resource stops the app until the `Suite` sets it back; a server-side apply of it fails
with a field conflict.

**An app that no `Suite` manages runs only from a release that lists its allowed values**
(`v0.11`, user decision of 2026-12-20). A standalone app whose suite release has no
`allowedValues` for it (every release before `2027.1.0-alpha.13`, and Messages in every
release so far) is refused, reason `PolicyRefused`, and nothing is applied: without the list,
its `spec.values` could mount or name any Secret of the namespace. A standalone Docs, Drive or
file scanner needs `2027.1.0-alpha.13` or later; **no standalone Messages runs** until Messages
has a list: run it in a `Suite`. A release that cannot be read, or that does not list the app,
refuses as well.

**An app that no `Suite` manages names no Secret of the operator in its fields** (`v0.11`).
A standalone `Docs`, `Drive`, `Messages` or `FileScanner` whose connections, relay or pymta
certificate name a Secret that the operator made (its labels, or an owner reference to a
resource of the operator, of CloudNativePG, of OpenSearch or of Keycloak) is refused, reason
`PolicyRefused`, with the field: the connections of a `Suite`, its client Secrets
(`extraClients` included) and its keys are for the apps of that `Suite`. Give a standalone app
Secrets that you wrote. A connection Secret that does not exist stops it too
(`ConnectionMissing`). This check reads those fields only, not `spec.values`.

- **Its name.** A standalone app cannot take the name of an app that a `Suite` of the
  namespace enables (`docs`, `drive`, `messages`, `filescanner`), whatever its kind: it is
  refused (`PolicyRefused`).
- **Its Secret of generated keys.** An app takes an existing `<name>-generated` Secret only
  when it controls it. Docs, Drive and the file scanner never take another one: delete it, and
  new keys are generated (the users log in again; no data is lost). A Messages takes one only on
  the two halves of a restore: `lasuite.startx.fr/generated-for` on the Secret set to the UID of
  the Messages, and `lasuite.startx.fr/adopt-generated` on the Messages set to the UID of the
  Secret, on a Secret that no other object controls
  ([backups of the databases](upgrading.md#backups-of-the-databases)). Only a namespace admin
  who may write Secrets and the Messages sets both: the roles of the teams grant no verb on
  Secrets. A Secret that another object controls (an app of another kind with that name) is
  refused with the name of that object: delete it.

## The resource

A standalone app needs a suite release that lists its allowed values: `2027.1.0-alpha.13` or later.

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: Docs
metadata:
  name: docs
  namespace: acme
spec:
  version: "2027.1.0-alpha.15"
  hostname: docs.example.com
  connections:
    database: {name: acme-docs-database}
    collaborationDatabase: {name: acme-docs-collaboration-database}
    cache: {name: acme-docs-cache}
    durableCache: {name: acme-docs-durable-cache}
    objectStorage: {name: acme-docs-object-storage}
    oidc: {name: docs-oidc}
```

| Field | Meaning |
|---|---|
| `version` | The suite release, such as `2027.1.0-alpha.15`. Required. It pins the chart and the images; an app that no `Suite` manages needs a release that lists its allowed values. |
| `hostname` | The public host name. Required on its own resource; a `Suite` sets `<app>.<domain>` unless `Suite.spec.apps.<app>.hostname` gives one. |
| `connections` | The Secrets of the app. `database`, `cache`, `objectStorage` and `oidc` are needed for Docs; a missing one gives `ConnectionMissing`. `collaborationDatabase` and `durableCache` are optional, with the defaults of [connection Secrets](connections.md#keys). |
| `openshift` | `true` renders Routes, `false` Ingresses. Left out, it follows the platform that the operator detects. |
| `release` | Where suite releases come from, `repository` (default `oci://quay.io/startx_lsn/releases/suite`) and `plainHTTP` for a registry without TLS. For a mirror, or the kind registry. `plainHTTP` is refused unless the operator runs with `--allow-plain-http-registries` (under OLM, with the variable `LSN_ALLOW_PLAIN_HTTP_REGISTRIES=true` in the `spec.config.env` of the `Subscription`). An app that a `Suite` owns ignores this field (`Supported` says so): the `Suite` writes the release source of its `SuitePlatform`, so a user of the namespace cannot make the operator apply the charts of another registry. |
| `values` | Helm values merged over the defaults of the release. See [Tuning](#tuning). |
| `placement`, `components` | Where the pods run. See [Tuning](#tuning). |
| `chart` | Replaces the chart of the release. Not applied yet: the resource reports `Supported=False`, reason `ChartOverride`, and uses the chart of the release. |

The CRD descriptions say the same and more: `kubectl explain docs.spec`.

### Exposure

The operator creates the `Ingress` (Kubernetes) or the `Route` (OpenShift) of the app, for
the app, its collaboration WebSocket and its media proxy, on `hostname`. It does not
create the DNS record, and it does not provide a certificate: on OpenShift the router
certificate or the one of your Route policy applies, on Kubernetes the one of your
ingress controller or of cert-manager.

## Pod Security of the namespace

Once its platform is detected, and unless that is OpenShift, the operator labels the namespace of a `Suite`
(ADR-0023): `pod-security.kubernetes.io/enforce=baseline`, so that the API server refuses a pod that is root on
the node (privileged, host namespaces, `hostPath`, added capabilities) even if a chart or the operator has a
bug, and `warn=restricted` and `audit=restricted`, which tell you what the charts do not set yet to meet the
`restricted` standard (a pod of the Drive or Messages chart makes `kubectl` warn on Kubernetes). It also adds
the annotation `lsn.startx.fr/pod-security-set-by=lsn-operator`, which says the labels are the operator's: a
later release will raise them to `restricted` once the charts comply, and puts them back if they are changed. Once it sets `enforce`, the operator owns all three labels: a `warn` or `audit` label that you had set is replaced.

To choose another level, set the `pod-security.kubernetes.io/enforce` label on the namespace **before you
create the `Suite`**: a namespace that has one and no annotation is yours, and the operator never touches it.
To take over a namespace that the operator labelled, remove the annotation and then change the labels. On
OpenShift the operator sets nothing: the security context constraints do that job. The operator itself runs with
a read-only root file system and logs in JSON (`--zap-devel` gives the readable development format, for a local
run).

## Choosing the suite release

A suite release is a file in [releases/](../../releases/README.md), published as an OCI
artifact. Each operator release lists the ones it was tested with in
[compatibility](../compatibility.md). A published release never changes.

To upgrade an app, change `spec.version` to a newer release:

```sh
kubectl -n acme patch docs docs --type merge -p '{"spec":{"version":"<newer release>"}}'
```

The operator pulls the new chart, renders it, and runs the `pre` Jobs of the release (the
database migration and the collaboration database setup) before it applies the new
Deployments. The condition `ReleaseResolved` tells which
release and chart are in use. The `Progressing` state lasts until the Jobs end.

> There is no upgrade gate yet. The check of `minOperatorVersion` and `upgradeFrom`, the
> refusal of a downgrade and the backup before an upgrade come with `v0.10`
> ([releases/README.md](../../releases/README.md)). Until then, upgrade one release at a
> time, and take a PostgreSQL backup yourself first.

## Tuning

Values take any value of the chart, on two levels: `Suite.spec.apps.<app>.values`, which
the `Suite` copies into the app's `spec.suiteValues`, and the app resource's own
`spec.values`. From lowest to highest, each overriding the one below key by key: the
defaults of the chart, the operator defaults below, the values of the suite release, the
values of the `Suite`, the `spec.values` of the app, and the values that the operator owns
(host names, connections, platform, placement). A value of yours at a key that the
operator owns is ignored, and the resource reports `Supported=False`, reason
`ValuesConflict`, listing the keys. Typical use: replicas and resources.

A suite release can also list the keys that a user may set (`allowedValues`, [ADR-0029](../adr/ADR-0029-allowlist-of-user-values-in-the-suite-release.md)). A key that it does not list is ignored, and the resource reports `Supported=False`, reason `ValueNotAllowed`, listing the keys. The condition `ValuesRestricted` says which list applies. From `v0.11` no app runs without one: an app that no `Suite` manages needs a release with a list (from `2027.1.0-alpha.13`); an app of a `Suite` on a release without one takes the list of `alpha.13` that the operator holds (for the charts that `alpha.1` to `alpha.12` pin only; a release without a list that pins another chart is refused), and a key off it stops the app (`PolicyRefused`) instead of being ignored; Messages takes the list of the operator.

The operator also sets defaults that your values and the suite release override. For Docs,
from the suite release that pins a Docs chart with these values: `oidc.silentLogin: true`
(a user signed in to another app of the Suite gets in without a click) and
`oidc.sessionEngine: django.contrib.sessions.backends.cached_db` (database sessions, which
the global logout needs; the Docs backend reads it from suite release `2027.1.0-alpha.4`,
see the [identity guide](identity.md)). From `v0.11` no list of allowed values holds `oidc.*`, so
the silent login cannot be turned off through the values of an app of a `Suite`, nor of an app on a
release with a list.

```yaml
# On the Suite: kept as long as the app is enabled.
spec:
  apps:
    docs:
      enabled: true
      values:
        backend: {replicas: 2}
        frontend: {replicas: 2}
```

### Effective values

After each render, the operator writes the values given to the chart in the Secret named
in `status.valuesSecret`, `<app>-values`, key `values.yaml` (a Secret, since your values
may hold credentials). When `spec.values` overrides a value of the `Suite`, the app
records the event `ValuesOverridden`, which lists the keys.

```sh
kubectl -n acme get secret docs-values -o jsonpath='{.data.values\.yaml}' | base64 -d
```

`placement` applies to every pod of the app. `components` applies to one component of the
chart, by the name that the suite release gives it (for Docs: `backend`, `frontend`,
`yProvider`, `yhub`, `docSpec`, `mediaProxy`, `jwtKeys`). Both take `nodeSelector`,
`tolerations` and `priorityClassName`; the other placement fields come from the `Suite` and
the `SuitePlatform`.

```yaml
spec:
  placement:
    nodeSelector: {node-role.kubernetes.io/lasuite: ""}
    tolerations:
      - {key: lasuite, operator: Equal, value: "true", effect: NoSchedule}
  components:
    yhub:
      placement:
        priorityClassName: lasuite-collaboration
```

Grist (behind `--enable-grist`) has no placement in this version: a `Grist` whose `placement`, or the
`placement` of one of its `components`, sets a `nodeSelector`, `tolerations` or a `priorityClassName` is refused (`PolicyRefused`), and a `Suite` does not apply its placement, or the
platform's, to its Grist, whose pods go where the scheduler puts them. Placement for Grist comes
in v0.12 ([ADR-0031](../adr/ADR-0031-grist-as-an-app-of-the-suite.md)). The operator compares the
running Grist pods with what it renders: a `LimitRange` of the namespace that adds requests or
limits to them makes them differ, and they are refused (`PolicyRefused`). Set the resources of
Grist in its values instead (`home.resources`, `docWorkers.resources`).

## Status

```sh
kubectl -n acme get docs
```

The columns are the version, the URL, `Available` and the age. The details are in
`status`:

| Field or condition | Meaning |
|---|---|
| `Available` | `True` when every object of the release is applied and its Jobs have completed. |
| `Progressing` | The operator is working: fetching the release, waiting for a Job, applying a phase. The message names the phase and what it waits for. |
| `Degraded` | Something blocks it. The reason says what, see [troubleshooting](troubleshooting.md). |
| `ReleaseResolved` | The suite release and its chart were fetched and checked. The message gives the release digest and the chart version. |
| `Supported` | `False` when you use a chart override, a conflicting value, or a chart that renders an object the operator does not apply (`UnsupportedKind`) or a pod that is root on the node (`PolicyRefused`: privileged, `host*`, `hostPath`, added capabilities, privilege escalation, user 0). |
| `status.url` | `https://<hostname>`. |
| `status.chartVersion` | The chart version in use. |
| `status.inventory` | The objects applied for the app. The operator prunes from this list. |

## Deleting

```sh
kubectl -n acme delete docs docs
```

The objects of the app, its generated Secret and its CA ConfigMap are owned by the
resource and go with it. The connection Secrets, the database and the bucket belong to the
`Suite` or to you, and stay.

> **Warning: never delete a `Messages` resource with the default cascade.** Its Secret
> `<name>-generated` goes with it, and that Secret holds the salt key that encrypts fields of
> the database of Messages (the DKIM private keys, the settings of the channels): the database
> stays, but a new `Messages` makes a new key and cannot read these fields. Delete it with
>
> ```sh
> kubectl -n acme delete messages messages --cascade=orphan
> ```
>
> The objects of the app and the Secret stay, without an owner, and the pods keep running. A
> `Messages` of the same name, created again by you or by its `Suite`, takes over the objects
> that it renders (the operator applies them again), and waits (`PolicyRefused`) until a
> namespace admin hands it the Secret and its key with the two annotations of the restore
> ([backups of the databases](upgrading.md#backups-of-the-databases)). To remove Messages for good, first
> back up the Secret with the database
> ([backups of the databases](upgrading.md#backups-of-the-databases)). Deleting a `Suite` that
> runs Messages, or disabling Messages in it, deletes the `Messages` resource with the default
> cascade, whatever the `deletionPolicy`: back the Secret up before.

## App notes

The charts follow one contract of values for OpenShift, the OIDC providers,
`existingSecret` and placement:
[values contract of the STARTX charts](https://github.com/startxfr/lsn-startx-context/blob/main/docs/guides/startx-charts-values-contract.md).

- **Grist.** This operator does not run Grist yet: a `Suite` that enables `spec.apps.grist` makes nothing for it, refuses
  nothing else, and shows the warning condition `GristNotAvailable` (`True`, reason `FeatureDisabled`) from `v0.11.1`
  (`v0.11.0` ignored it in silence). Grist comes in a later release, behind the operator flag `--enable-grist`. A `Grist`
  resource on its own gets no status.
- **Drive.** The chart names its CronJobs `<name>-backend-<job>`, and a CronJob name has
  at most 52 characters: the longest job fits with the name `drive`, the one a `Suite`
  gives, and not with a longer name. The malware-check CronJobs run without effect until
  FileScanner (`v0.8`).
- **Messages.** When the `Suite` also runs Drive, Messages gets its URL for attachments
  ([connections](connections.md#keys)). Messages creates a user at the first sign-in but no
  mailbox: create the mailbox in its admin. Its mail is described [below](#messages-mail).
- **Messages attaches Drive files as public links.** When a user picks a Drive file in
  Messages, Drive sets the link of that file to **public, without any warning**: anyone who
  has the link can open the file without an account. The message carries that link, so
  every recipient, and anyone the message is forwarded to, can open it. This is the
  behaviour of the upstream apps, and the operator does not change it.
  - The link role does not change: read only by default, but a file whose link was set to
    *editor* becomes editable by anyone with the link.
  - A link password set on the file still applies.
  - The owner can set the link back to restricted in the share dialog of Drive. The link in
    the messages already sent then stops working for every recipient; copies already
    downloaded stay with them.
  - Before you attach a sensitive file, set a link expiry or a link password on it in Drive.
- **Mail that cannot leave.** A message that cannot be delivered (no relay, or a remote
  server that does not answer) is retried for about 6 days, then marked as failed. Nothing
  needs to be done; the user can also delete it.

### Messages mail

From `v0.9`. Both directions are off until you set them, so that no `Suite` gets a paid
LoadBalancer or an open port 25 by surprise.

**Inbound** (`spec.apps.messages.inbound` on the `Suite`, `spec.inbound` on a `Messages`).
Set it, even to `{}`, and the operator turns on the SMTP server (`pymta`) and the spam filter
(`mpa`, rspamd with its own Valkey and resolver). `pymta` sits behind a Service
`<messages>-pymta` of type **LoadBalancer**, port 25, with `externalTrafficPolicy: Local`,
and gets the annotations of `SuitePlatform.spec.network.loadBalancer.annotations`, or those of
`inbound.loadBalancer` when the `Suite` sets its own. The NetworkPolicy
`<suite>-loadbalancer-<messages>-pymta` lets every source in on that port only
([NetworkPolicies](network-policies.md)).

```yaml
spec:
  apps:
    messages:
      enabled: true
      inbound: {}
      relay:
        host: email-smtp.eu-north-1.amazonaws.com   # your relay
        port: 587                                   # the default
        secretRef: {name: messages-relay}           # keys username and password
      technicalDomain: mail.example.com
      values:
        pymta:
          tls: {enabled: true, existingSecret: messages-pymta-tls}   # a kubernetes.io/tls Secret, tls.crt and tls.key only
```

From `v0.11` the name of pymta in the SMTP greeting (`pymta.hostname`) is not in the list of
the values of Messages: pymta uses the default of its chart. A field for it is an open item.

- **The address.** The `Messages` resource stays `Progressing` with *inbound SMTP: no
  LoadBalancer address yet* until the LoadBalancer gives the Service an address, then
  `status.inbound.address` holds it, a host name or an IP: the target of your MX record. It
  says where the Service is published, not that port 25 is open: firewalls and security
  groups are yours to check. A cluster without a LoadBalancer implementation never gives an
  address, and Messages never becomes `Available` with inbound mail.
- **The address of the sender.** The spam filter checks the address of the server that
  sends (SPF, DNS block lists, rate limits). `externalTrafficPolicy: Local` keeps it only if
  the LoadBalancer passes it on. On AWS, a **Classic ELB**, the default for a Service of type
  LoadBalancer, **hides it**: every message seems to come from the ELB. A **Network Load
  Balancer** keeps it; ask for one on the platform:

  ```yaml
  spec:
    network:
      loadBalancer:
        annotations:
          service.beta.kubernetes.io/aws-load-balancer-type: nlb
  ```

- **The MX record.** An MX record must name a host that has an address (an A or AAAA
  record), not a CNAME. A Classic ELB has only a host name, whose addresses change; give an
  NLB fixed addresses (on AWS, Elastic IPs with the annotation
  `service.beta.kubernetes.io/aws-load-balancer-eip-allocations`) and point the A record of
  the MX host to them.
- **The certificate of STARTTLS.** Give `pymta` a Secret of type `kubernetes.io/tls`, for
  example one that a cert-manager `Certificate` of yours writes, with `pymta.tls.enabled`
  and `pymta.tls.existingSecret`. The operator puts a hash of its certificate on the `pymta`
  pods, so that a renewal rolls them (pymta reads it at start). Until the Secret exists,
  Messages is `Degraded` with the reason `ConnectionMissing`. The operator creates no
  `Certificate`.
- **Not applied yet.** The chart has no value for `inbound.loadBalancerIP` nor for the
  LoadBalancer class: setting either makes `Supported` False with the reason `NotApplied`.

**Outbound** (`relay`). Messages sends through an authenticated SMTP relay, STARTTLS on its
port (587 by default): many clouds block outbound port 25, and direct delivery needs
addresses with a good reputation. The Secret holds `username` and `password`; a change of
it rolls the pods of the backend. Without `relay`, Messages keeps the outbound mode of its
chart. Any authenticated submission relay works, such as Amazon SES (its SMTP endpoint, or
a Mail Manager ingress point of type AUTH).

- **The certificate of the relay is checked when the relay has credentials.** With a
  `secretRef`, the operator sets `smtp.tlsSecurityLevel: secure` as a default: STARTTLS is
  mandatory, and the certificate chain and the host name are checked before the credentials
  are sent. The chart default, `may`, uses STARTTLS without checking the certificate, and
  sends the credentials in clear when the relay offers no STARTTLS. From `v0.11` the values
  of Messages may not set `smtp.tlsSecurityLevel` (the list of the operator): a relay with a
  self-signed certificate cannot be used with credentials. Without a `secretRef`, the chart
  default applies.
- **Accepted is not delivered.** Messages marks a message sent once the relay accepts it.
  What the relay does next is not seen: a relay that drops a message it cannot send loses
  it silently. Amazon SES Mail Manager does so when the failure policy of the rule is
  `DROP`. Check deliveries on the side of the relay (its logs, metrics or archive), and
  prefer a failure policy that keeps a trace.
