# Troubleshooting

When something does not come up, the operator says why in the **conditions** of the
resource. Read them first, then follow the reason in the tables below.

## First, read the conditions

```sh
# One line per condition: type, status, reason and message.
kubectl get suiteplatform <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl -n <namespace> get suite <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl -n <namespace> get docs <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

The three resources depend on each other, so read them in that order: an app resource
needs its Secrets from the `Suite`, which needs its `SuitePlatform`. Every resource
reports three standard conditions, `Available`, `Progressing` and `Degraded`, and its own:

| Condition | On | Meaning |
|---|---|---|
| `Available` | all | The resource does what it should. |
| `Progressing` | all | The operator is working towards it. The message says on what. |
| `Degraded` | all | Something blocks it. The reason says what. |
| `ProviderAvailable` | `SuitePlatform`, `Suite` | The providers of the managed components are served (CloudNativePG). |
| `InfrastructureReady` | `Suite` | Every component is ready and the connection Secrets are written, OpenSearch apart. |
| `SearchReady` | `Suite` with Messages | OpenSearch is ready and the `search` Secret is written; it does not change `Available`, since Messages runs without search. See [OpenSearch](infrastructure.md#opensearch). |
| `IdentityReady` | `SuitePlatform`, `Suite` | The identity setup is consistent. See the [identity guide](identity.md#common-checks). |
| `ReleaseResolved` | app | The suite release and its chart were fetched and checked. |
| `Supported` | app | `False` when you use something that the operator cannot vouch for. |

The reasons are part of the API: you can match on them in scripts and alerts. The message
of a failed check of an external component never contains a credential.

When the conditions do not explain it, look at the events and the operator log:

```sh
kubectl -n <namespace> get events --sort-by=.lastTimestamp | tail -20
kubectl -n lasuite-operator logs deploy/lsn-operator-controller-manager   # lsn-operator-system without OLM
```

## Reasons

### SuitePlatform

| Reason | What it means | What to do |
|---|---|---|
| `NamespaceConflict` | The namespace of `spec.namespace` is labelled for another `SuitePlatform`, or its label is empty. From `v0.11.4` the operator reads and writes nothing in it for that platform and its `Suite`s (except the read of the CA bundles that the upgrade guide names), and the `Suite`s of the platform stop with the same reason. | Give the platform a namespace of its own: `spec.namespace` is immutable, so delete the platform (its `Suite`s first, which are released at once) and create it again. Do not label the namespace by hand. If an earlier operator ran with the conflict, read **If a platform was ever in `NamespaceConflict`** in the [upgrade guide](upgrading.md#upgrading-the-operator-to-v0114). |
| `NamespaceTerminating` | That namespace is being deleted. | Wait for the deletion to end, then create and enrol the namespace again: the operator does not create it ([Onboard a team](onboarding.md)). |
| `DetectionFailed` | The operator tells OpenShift from Kubernetes by asking the API server whether it serves `route.openshift.io/v1`, and that call failed (the API is unreachable or restarting). | It tries again. To skip the detection, set `spec.platform` to `openshift` or `kubernetes`. |
| `InUse` | You deleted the platform, and Suites still refer to it. | Delete or move the `Suite`s first (`kubectl get suite -A`). The deletion goes on by itself afterwards. |

### Suite

| Reason | What it means | What to do |
|---|---|---|
| `PlatformNotFound` | `platformRef` names a `SuitePlatform` that does not exist. | Create it, or fix the name. `platformRef` cannot be changed afterwards: recreate the `Suite`. |
| `PlatformNotReady` | The platform exists but is not `Available`. | Read its conditions first. |
| `ProviderMissing` | A managed component needs a provider that the cluster does not serve, or that the operator does not implement yet. The message names it. | Install CloudNativePG, or make the component external. Managed object storage is not available yet: use [an external S3](infrastructure.md#external-s3). |
| `SignatureMissing`, `SignatureInvalid` | The suite release has no signature, or none from the signer that the operator accepts (the release workflow on `main`). The message names the problem of each bundle. | Move the `Suite` to a release signed from `main` (`2027.1.0-alpha.12` or later); see [The signature of the releases](upgrading.md#the-signature-of-the-releases). `warn` or `off` of `--release-signature` is for a trial, not for production. |
| `DigestMismatch` | `spec.version` pins a digest that differs from the one the `Suite` recorded for the same release (`ReleaseResolved`). | A published release never changes. Pin the recorded digest (`kubectl get suite <name> -o jsonpath='{.status.releaseDigests}'`), or use a new version. If the recorded digest is the wrong one (a tag that moved before the first start), the cluster admin removes the entry, `kubectl patch suite <name> --subresource=status --type=json -p '[{"op":"remove","path":"/status/releaseDigests/<version>"}]'`, and pins the right digest in `spec.version`. Never write a digest into the status: the operator reads the release by the digest it finds there and holds the Suite when it is not the release of that version. See [Upgrading](upgrading.md#pin-a-release-by-its-digest). |
| `ReleaseDigestGone` | The digest that the `Suite` recorded for a release (`status.releaseDigests`) is no longer in the registry. The `Suite` keeps what it runs and does not read the tag, because a manifest removed and a tag moved is what a swap looks like. | Find out why the registry lost it (a retention rule, a move of the repository, someone with write access). If it is expected and the release in the registry now is the one you want, the cluster admin removes the entry, `kubectl patch suite <name> --subresource=status --type=json -p '[{"op":"remove","path":"/status/releaseDigests/<version>"}]'`, and the `Suite` records what the tag gives. |
| `RecordedDigestInvalid` | The digest that the `Suite` recorded for a release (`status.releaseDigests`) is the manifest of another release: the entry was written by hand, or is wrong. The `Suite` keeps what it runs and does not read the tag. | The cluster admin removes the entry (command under `ReleaseDigestGone`) and the `Suite` records what the tag gives. Never write a digest into the status. |
| `ComponentNotReady` | A managed component is being created. | Normal for the first minutes. If it lasts, look at the component, see [Infrastructure is not ready](#infrastructure-is-not-ready). |
| `ComponentCheckFailed` | An external component failed its check: connection, login, missing bucket or missing CORS rule. The message names the component and the check. | See [External S3](#external-s3-check-failed) and [External PostgreSQL or Valkey](#external-postgresql-or-valkey-check-failed). |
| `ClientsRequired`, `ClientsNotAllowed`, `ConnectionOnly`, `DatabaseUnavailable`, `DatabaseRoleMissing`, `DatabaseRoleConflict` | Identity. | The table of the [identity guide](identity.md#common-checks). |
| `NamespaceGoing` (event) | The namespace of a deleted `Suite` with `deletionPolicy: Retain` is being deleted: its infrastructure cannot be kept in a namespace that goes away, and the `Suite` is released. The API server may drop an event in a namespace that is being deleted: the operator log says it too. | Nothing to do. Back up first if you wanted the data. |
| `PlatformCleanupSkipped` (event) | A `Suite` was deleted and the operator did nothing on the platform side, and released it. Since `v0.11.4` this happens when the namespace of its platform carries the label of another platform or an empty value, when its platform reports `NamespaceConflict`, when that namespace does not exist, when it has no label while its platform is being deleted, or when the platform itself no longer exists. It also happens when the namespace of the `Suite` is no longer enrolled for its platform. The operator cleaned up only in the namespace of the `Suite`, as its `deletionPolicy` says (with `Retain` it keeps the data there). Each Warning names what is left in its own case, not everything: for another platform's label, an empty value or `NamespaceConflict`, the clients of that `Suite` in Keycloak, whose secrets stay valid until someone removes them, and its realm; for a namespace of the `Suite` that is no longer enrolled, its realm, its OpenSearch user and its clients; for a platform namespace that does not exist, there is nothing to read. | The owner of the platform namespace and the admin of the platform decide what to remove, in Keycloak and in that namespace. In a conflict, the cluster admin decides about the platform: see [Upgrading to v0.11.4](upgrading.md#upgrading-the-operator-to-v0114). Never label the platform namespace by hand. |
| `PlatformCleanupHeld` (event) | A deleted `Suite` waits, with its finalizer kept. Either the operator may not read the namespace of its platform, or that read fails, so the operator cannot tell whose namespace it is (the operator needs `get` on namespaces). Or that namespace has no label yet while its platform lives, and the platform's next pass labels it. A forbidden or failed read of the platform namespace holds the delete even when the namespace of the `Suite` itself is being deleted. The operator retries, and does nothing on either side meanwhile. | Give the operator back `get` on namespaces, from its ClusterRole of the bundle. Or fix the platform, whose own conditions say why it cannot label its namespace. Or, when the cause is the missing label, delete the platform, which releases the `Suite` (see [Upgrading to v0.11.4](upgrading.md#upgrading-the-operator-to-v0114)). Never label the platform namespace by hand. |
| `SecretNotControlled` (`Degraded`, `v0.11`) | A Secret that the `Suite` writes or reads (a connection Secret, the keys of the file scanner, a client Secret) exists under its name and the `Suite` does not control it: someone else made it. The `Suite` neither uses nor takes it over, stops the pass there, and does not record its generation as observed, so its apps wait for a change of its spec; the apps that it no longer enables are still deleted. Known limit: it measures the intent, not the pods: an app that already runs for the current generation of the `Suite` keeps rendering, and reads its connection Secrets by name, the planted one included, until that Secret is deleted. The message names the Secret, never its data. | Find who made it; delete it, and the `Suite` writes its own on its next pass. |
| `AppConflict` (`AppsReady`) | An app resource of the name of an app of the `Suite` was not created by it, or one that it controls and has not recorded in `status.createdApps` differs from what it computes (the message names the fields, never their values). Nothing is applied to it and it is not recorded. | Put the fields back, or delete the resource with `--cascade=orphan` and the `Suite` creates its own; never delete a `Messages` with the default cascade ([deleting](deploying-apps.md#deleting)). For a Grist the exit is not the generic one: delete it with the default cascade, then its claims left (see "A Grist of a Suite is an `AppConflict`"). |
| `PolicyRefused` (`AppsReady`) | An app of the `Suite` refuses to apply: an owned field of its resource differs from what the `Suite` writes, or its chart renders a pod that breaks the policy. The message names the app. | Read the conditions of the app; the `Suite` writes its owned fields back on its next pass. |
| `MessagesDeleted` (event) | Messages was disabled in the `Suite`: its resource is deleted, and its Secret `<name>-generated` with it, the salt key of its database included. | Restore that Secret from its backup before Messages is enabled again ([backups of the databases](upgrading.md#backups-of-the-databases)). |
| `ReleaseInfraForbidden` (event, `NamespaceNotManaged`) | A `Suite` with `deletionPolicy: Retain` is deleted, its namespace stays, and the operator has no right left there to release the infrastructure it keeps. The `Suite` stays in deletion, on purpose: the garbage collector would delete what you asked to keep. | The cluster admin binds the tenant role again in the namespace ([Onboard a team](onboarding.md)), or the infrastructure is deleted with the `Suite`. |

A `Suite` is `Available` only when its platform is and its infrastructure is ready. While a
component is being created it is `Progressing`; with a missing provider or a failed check
it is `Degraded`, with the reason of `InfrastructureReady`.

### App (`Docs`)

| Reason | What it means | What to do |
|---|---|---|
| `InvalidSpec` | The spec cannot be applied: a missing `hostname`, a value the chart refuses, a component the release does not declare. | Read the message; it names the field. |
| `ConnectionMissing` | A Secret named in `spec.connections`, or a key in it, is missing. | `kubectl -n <namespace> get secret <name>`. The keys are in [connection Secrets](connections.md#keys). The Secrets of a `Suite` exist once `InfrastructureReady` is `True`. |
| `ReleaseUnavailable` | The suite release, or the chart it pins, cannot be fetched, or does not list the app. | Check `spec.version` against [compatibility](../compatibility.md), and that the operator reaches `quay.io` (or your `spec.release.repository`). A proxy or a private CA in between can block it. |
| `JobFailed` | A Job of the release failed, such as the database migration. The apply stops at its phase. | `kubectl -n <namespace> get jobs`, then `kubectl -n <namespace> logs job/<name>`. A wrong database host or password is the usual cause. |
| `ApplyFailed` | The API server refused an object of the render. | The message says which, for example an admission policy of the cluster that refuses it. |
| `ApplyFailedStale` | On the condition `EgressPolicyApplied` of a `Suite` or a `SuitePlatform`: the egress policy of the operator could not be updated (or read), and a previous version is still enforced. The status does not name the refusing policy: it holds the reason and the HTTP code of the API answer. | Read the Warning event `EgressPolicyNotApplied` (about an hour) or the operator log for the cause; see [Network policies](network-policies.md#in-a-suite-namespace). |
| `UnsupportedKind` | The chart renders objects that the operator does not apply (`Supported=False`). | Use the chart of a tested suite release. |
| `PlatformDefaultServiceRefused` | On `GristInfrastructureReady` of a `Suite`, and on a `Grist` that the `Suite` made: the effective PostgreSQL or object storage is an external service that the `SuitePlatform` gives to every `Suite`, and Grist does not run on it until the isolation per `Suite` is done (D5 slice 2). Nothing is made for Grist; the other apps are not affected. | Give the `Suite` its own component of that kind in `spec.components` (an external one with its own endpoint and credentials; a managed PostgreSQL also works). |
| `PolicyRefused` | The chart, with your `spec.values`, renders a pod that is root on the node: a privileged container, `hostNetwork`, `hostPID` or `hostIPC`, a `hostPath` volume, an added capability, privilege escalation, or the user 0 (`Supported=False`, ADR-0023). Nothing of the app is applied. | Remove what the message names from `spec.values` (a sidecar, `extraVolumes`, `securityContext`). |
| `PolicyRefused` (the inputs, `v0.11`) | On an app of a `Suite`: an owned field differs from what the `Suite` writes (the message names the fields), `spec.values` replaces a map of the values of the `Suite` with `null`, a scalar or a list, or `spec.values` of a Messages sets `pymta.tls`, `smtp.relay`, `smtp.tlsSecurityLevel` or a variable `MTA_OUT_*` in `envVars`. On an app that no `Suite` manages: a connection, the relay or the pymta certificate names a Secret that the operator made, or its name is the name of an app that a `Suite` of the namespace enables. A value off the list of the operator in the values of a Messages (the `Suite`'s or `spec.values`), the certificate of pymta in a Secret that is not a certificate only, or, on a Docs, Drive or file scanner whose release has no list, a value off the list of `2027.1.0-alpha.13` that the operator holds, in the values of the `Suite` or in `spec.values` (that list serves the charts of `alpha.1` to `alpha.12` only: a release without a list that pins another chart is refused). On an app that no `Suite` manages: its suite release has no list of allowed values for it (before `2027.1.0-alpha.13`, and Messages always). On any app: its `<name>-generated` Secret exists and the app does not control it. Nothing is applied. | On an app of a `Suite`, change the `Suite`, not the app; move the mail settings to `spec.apps.messages`; set the keys under a map, not the map. On a standalone app, use Secrets that you wrote, another name, and `2027.1.0-alpha.13` or later (run Messages in a `Suite`). For the generated Secret: delete it on a Docs, Drive or file scanner (new keys are generated); on a Messages, hand it over with the two annotations of the restore (never delete it) ([created by a Suite](deploying-apps.md#created-by-a-suite)). |
| `ValuesConflict` | Your `spec.values` set keys that the operator owns. They are ignored (`Supported=False`). | Remove those keys from `spec.values`; the message lists them. |
| `ValueNotAllowed` | Your values set keys that the suite release does not allow (`Supported=False`). They are ignored and the app keeps running. | Remove those keys, or ask for a release that allows them; the message lists them. An app that no `Suite` manages needs a release with a list (from `2027.1.0-alpha.13`). An app of a `Suite` on a release without one takes the list of `alpha.13` that the operator holds, and a key off it stops the app (`PolicyRefused`), it is not ignored; Messages takes the list of the operator. |
| `ChartOverride` | `spec.chart` is set. It is not applied yet; the chart of the release runs. | Remove it. |
| `DetectionFailed` | Same as for the platform, when `spec.openshift` is not set. | Wait for the API server, or set `spec.openshift`. |

## Symptoms

### Infrastructure is not ready

`InfrastructureReady=False`, reason `ComponentNotReady`, for more than a few minutes.

```sh
kubectl -n <namespace> get cluster.postgresql.cnpg.io        # the managed PostgreSQL
kubectl -n <namespace> get statefulset,pod                  # Valkey: <suite>-valkey-durable and -cache
kubectl -n <namespace> get pvc
```

- The CloudNativePG cluster `<suite>-postgresql` is created by the operator and run by
  CloudNativePG: `kubectl -n <namespace> describe cluster.postgresql.cnpg.io <suite>-postgresql`
  shows its own events. A `Pending` pod with an unbound claim means no storage class
  serves the request: set `storage.storageClassName`, see
  [sizes](infrastructure.md#sizes).
- On a single-node cluster, every revision of the `kube-apiserver` makes the API
  unreachable for up to a few minutes, and the controllers restart. It is expected; they
  recover by themselves.
- Placement: a `Pending` pod with the event `didn't match Pod's node affinity/selector`
  means the `nodeSelector` or the tolerations of the platform fit no node.

### External S3 check failed

`ComponentCheckFailed`, with a message that names the bucket.

| Message says | Cause | Fix |
|---|---|---|
| the bucket is missing, or `HeadBucket` fails | The bucket does not exist, or the endpoint, region or credentials are wrong. The apps address the bucket **path-style** on `endpoint`. | Create the bucket. On AWS give the **regional** endpoint, such as `https://s3.eu-west-3.amazonaws.com`. |
| a CORS rule is missing; the message gives the expected rule | Drive and Messages upload from the browser. | Add the rule of [External S3](infrastructure.md#external-s3). Docs needs none. |
| the credentials cannot read the CORS rules | The IAM user lacks `s3:GetBucketCORS`. | Add the right. The operator does not skip the check. |

The app still gets its Secret while its CORS rule is missing or unreadable, and the
uploads from the browser fail until the rule is there. The operator checks the external
components again every ten minutes.

### External PostgreSQL or Valkey check failed

`ComponentCheckFailed` naming the database or the server.

- PostgreSQL: the operator logs in to each database with the same TLS as the apps. Check
  that the database of each app exists (`database.docs`, and `docs_yhub` for Docs), that the
  Secret has `username` and `password`, and that the server certificate is signed by
  `caSecretRef` and names the host: the default `sslMode` is `verify-full`.
  See [PostgreSQL](infrastructure.md#postgresql).
- Valkey: the operator authenticates and sends `PING`. TLS to an external Valkey is not
  supported yet.

### Docs is `Progressing` for a long time

The message names the phase and what it waits for, in the form `pre phase: waiting for
<what>`.

```sh
kubectl -n <namespace> get jobs
kubectl -n <namespace> logs job/<job>
```

The first start runs the database migration and the setup of the collaboration database,
which takes a little time. A Job that keeps failing gives `Degraded`, reason `JobFailed`.

### Docs is `Available` but sign-in fails

The operator checks that the app is applied, not that your identity provider agrees.

When the operator manages the realms (a managed Keycloak, or an external one with
`realmManagement: Managed`), read the `IdentityReady` condition of the `Suite` first:

```sh
kubectl -n <namespace> get suite <suite> -o jsonpath='{range .status.conditions[?(@.type=="IdentityReady")]}{.status} {.reason}: {.message}{"\n"}{end}'
```

- `False`: the realm or the client is not there yet; its reason is in the
  [Reasons](#reasons) above, and the platform's `IdentityReady` comes first.
- `True`: the operator wrote the Secret `<suite>-docs-oidc`. The `Docs` resource must name
  it in `connections.oidc`, and its `hostname` must be the one of the `Suite`
  (`spec.apps.docs.hostname`, by default `docs.<domain>`): the client accepts only the
  redirect URIs of that host.
- The operator creates no user: add your users to the realm, or broker another provider.
- A client deleted in the console comes back within a few minutes with a new secret, and
  the Docs pods roll on it; a sign-in during that time fails.

When you bring the client (path A of [getting started](getting-started.md), case 5 of
[identity](identity.md)):

- The client of Docs in your realm must accept the redirect URI
  `https://<hostname>/api/v1.0/callback/` and the post-logout URI `https://<hostname>/*`.
- `issuer` in the `oidc` Secret is the realm URL **as the browser sees it**. If the pods
  reach Keycloak by another URL (an in-cluster Service), add `internalIssuer`.
- `kubectl -n <namespace> logs deploy/<docs>-backend` shows the error that Django raised
  when it called the provider.

### The `Suite` or the platform cannot be deleted

- A `SuitePlatform` stays while a `Suite` refers to it: reason `InUse`. Delete the
  `Suite`s first.
- A `Suite` with `deletionPolicy: Retain` (the default) leaves its CloudNativePG cluster,
  volumes and password Secrets behind. Delete them by hand, or set `deletionPolicy: Delete`
  before deleting the `Suite`. See [deletion](infrastructure.md#deletion).
- Delete the app resources before the `Suite` that provides their Secrets.
- A `Suite` that runs Messages: back up the Secret `messages-generated` first
  ([backups of the databases](upgrading.md#backups-of-the-databases)). Deleting the `Suite`
  deletes its `Messages` resource, and that Secret with it, even with `deletionPolicy: Retain`:
  a database that is kept needs that key to read its encrypted fields.

### Messages lost its salt key

A `Messages` resource deleted with the default cascade takes its Secret `<name>-generated`
with it, and the `Messages` made again (by you or by its `Suite`) has a new salt key: the
fields that the old key encrypted in the database (the DKIM private keys of the domains, the
settings of the channels) cannot be read. The operator cannot get the old key back.

- With a copy of the Secret: put it back with the two annotations of the restore and restart
  the pods of Messages, as [backups of the databases](upgrading.md#backups-of-the-databases)
  says. What was encrypted with the new key in between is lost.
- Without a copy: the encrypted fields are lost. Make the DKIM keys of the domains again (and
  publish the new public keys in the DNS), and set the settings of the channels again.

To create a `Messages` again without this, delete it with `--cascade=orphan`
([deleting](deploying-apps.md#deleting)).

### The apply is refused at creation

The API server refuses the object with a message from the validation rules, for example
`external is required when managed is false`, or `the Suite name must be at most 63
characters`. The message names the rule; fix the manifest. The rules are part of the CRD:
`kubectl explain suite.spec.components`.

### A `VerdictNotStored`, `StaleVerdictKept` or `VerdictWithdrawn` event

The operator could not write the status of an app (after a refusal of its pods, a pass
that stopped early, or a change that could not be recorded), or stopped checking it. It
sends a Warning event on the app, and the operator log records the failed write:

- `VerdictNotStored`, "the stored status no longer says that the pods are the render": the
  operator withdrew the last verdict: the app has no `Available`, `Progressing` or
  `Degraded` condition (read it as not available; the Available column of `kubectl get` is
  empty) and no live state. The details of a refusal are only in the `PodsDrifted`
  events.
- `VerdictNotStored`, "the status that is stored does not say that the pods are the
  render": the stored status already said not available; the new refusal is only in the
  events.
- `StaleVerdictKept`: the withdrawal could not be written, or the status could not be read
  again (then nothing was withdrawn). The status may still say `Available=True`. **This
  event is then the only signal** that something is wrong; do not trust the status of the
  app until it goes away.
- `VerdictWithdrawn`: the app is being deleted: its pods are no longer checked, and its
  status no longer says that they are the render. A Normal event for a foreground deletion,
  which ends by itself; a Warning when another finalizer keeps the app. Find who holds
  the finalizer (`kubectl -n acme get <kind> <app> -o jsonpath='{.metadata.finalizers}'`).

The usual cause is an object padded up to the size limit of the API server (large
`spec.values`, annotations). Watch these events across the cluster:

```sh
kubectl get events -A --field-selector reason=VerdictNotStored
kubectl get events -A --field-selector reason=StaleVerdictKept
kubectl get events -A --field-selector reason=VerdictWithdrawn
kubectl get events -A --field-selector reason=PodsDrifted
```

Then, in the namespace of the app: remove the padding (the values or annotations that
nobody needs), check the pods of the app against what the operator renders
(`kubectl -n acme get pods -l app.kubernetes.io/instance=<app> -o yaml`, and the
`PodsDrifted` events for the names of the refused pods), and delete a pod that the
operator did not make. The next pass writes the status again. See ADR-0031, residual 15.

### A Grist of a Suite is an `AppConflict` (restored, or made again by hand)

A Suite records only the Grist that it creates itself (ADR-0031, fifth amendment). A Grist resource restored from a backup, made again by
hand, or left by a crash of the operator between its create and its record, is not recorded: the `AppsReady` condition of the Suite is
`AppConflict`, with the message "Grist grist is not the one that the Suite created ... delete it, and the Suite creates its own", and the
Grist applies nothing. The exit:

```sh
kubectl -n acme delete grist grist
kubectl -n acme delete $(kubectl -n acme get pvc -o name | grep -E '^persistentvolumeclaim/persist-grist-doc-[0-9]+$')
```

In that order. The first command deletes the Grist resource and the objects of its chart (its pods, its Services and routes, and the
claims that its own StatefulSet made). The second deletes the claims of that name that are left, for instance from a Grist of an
earlier operator version, which kept them: a new Grist refuses a claim older than itself. The claims hold the local copies of the
documents that the workers had open; the documents themselves are in the bucket and the database of the Suite, which are not deleted.
At its next pass the Suite creates its own Grist, records it, and that Grist reads the same bucket and database.

### A Grist is an `AppConflict` over claims that are older than it

The message names claims `persist-<name>-doc-<i>` that a Grist of the same name left, or that someone made. The Grist applies nothing,
and the Suite does not create its Grist while they exist. Delete them (the second command above, with the name of the Grist), and the
next pass goes on. A restore that makes the claims before their Grist, or a clock skew between API servers, gives the same refusal for
claims that a Grist uses: they may then hold edits that a worker has not pushed to the object storage yet, so delete them only once no
pod of that Grist runs.

## Still stuck

Collect the conditions of the three resources, the events of the namespace and the
operator log, remove any secret from them, and open an issue on
[startxfr/lsn-operator](https://github.com/startxfr/lsn-operator/issues).
