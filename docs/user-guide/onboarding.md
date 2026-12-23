# Onboard a team and delegate an app

How a cluster admin lets the operator work in a namespace, and how a team gets the right to manage
its own `Suite` or app. It describes operator `v0.11`
([ADR-0028](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md)).

## The rule

The operator writes only in a namespace that the cluster admin **enrolled**. Two things enrol a
namespace, and only a cluster admin can make both:

1. the label `lasuite.startx.fr/tenant-of=<platform>` on the namespace of a `Suite` (the name of its
   `SuitePlatform`);
2. a RoleBinding named `lsn-operator-tenant` in the namespace, which binds the ClusterRole
   `lsn-operator-tenant` to the ServiceAccount of the operator.

The operator checks the right with a `SelfSubjectAccessReview`, not the name of the binding. It does
not create the platform namespace any more: the cluster admin creates it, with the same binding and
no label of enrolment. The namespaces of the cluster (`default`, `kube-*`, `openshift-*`) are
refused whatever their labels say.

| Condition reason | Meaning | What to do |
|---|---|---|
| `NamespaceNotEnrolled` | the namespace of a `Suite` lacks the label for its platform | label it, or run the script below |
| `NamespaceNotManaged` | the label is there, the RoleBinding is not (or the platform namespace does not exist) | create the RoleBinding |
| `NamespaceRefused` | a namespace of the cluster | use another namespace |
| `NamespaceNotAllowed`, `DomainNotAllowed` | the platform guardrails below refuse it, or (`DomainNotAllowed`, from `v0.11.3`) a hostname is not a valid DNS name | change the namespace, the domain or the hostname, or the guardrails |

Nothing that runs is touched: a refused `Suite` applies nothing, and what runs keeps running.

A `Suite` is never in the namespace of a `SuitePlatform` (it holds the admin credentials of the external components), and a
platform namespace is never one that holds `Suite`s. A `v0.10` installation that put a `Suite` in its platform namespace has to move it before the upgrade: the `Suite` stops with
`NamespaceRefused` otherwise. The operator offers no automatic move: back up its databases (the backup of
[Upgrading](upgrading.md#the-backup-before-an-upgrade)), create a namespace for the `Suite`, enrol it, and restore the
Suite there.

## Enrol a namespace

`hack/onboard-namespace.sh` prints the manifests (to review, or to keep in a GitOps repository: apply them
server-side) and applies them with `--apply`. **You name the namespace of the operator** with
`--operator-namespace`, always: the RoleBinding gives the tenant role to the ServiceAccount of that namespace in
every namespace you enrol, so the script never looks for it, and prints the subject first. Check that it is the
operator.

```sh
# A platform namespace (the cluster admin's: no team gets a role there)
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --apply --platform-namespace lasuite-platform
# The namespace of a team, for the platform "main"
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --apply --platform main team-a
```

```sh
# A namespace where the operator writes but that names no platform: an app without a Suite, or the namespace of the
# CloudNativePG cluster that a platform references (spec.identity.keycloak.database.cnpgClusterRef.namespace)
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --apply --bind-only customer-db
```

The operator also writes in the namespace of a referenced CloudNativePG cluster (the role password Secret, the roles of the
Cluster, the Database), so that namespace needs the RoleBinding too: without it the platform shows `IdentityReady=False`,
reason `NamespaceNotManaged`, and writes nothing there. A namespace of the cluster (`kube-*`, `openshift-*`, `default`) is
refused for that, too.

With `--apply` it creates a missing namespace, adds the label alone and applies the RoleBinding server-side, so the
other labels of an existing namespace stay. It refuses to move a namespace from one platform to another unless you
give `--reassign`, and it refuses the namespaces of the cluster, the namespace of the operator, a namespace of Suites that is
the namespace of a platform, and a platform namespace that holds Suites.

It never binds a role to a person.

## Limit what a platform accepts

A `SuitePlatform` can restrict who may use it (in addition to the enrolment):

| Field | Effect |
|---|---|
| `spec.allowedNamespaces` | exact names of the namespaces a `Suite` may use |
| `spec.namespaceSelector` | labels that the namespace of a `Suite` must carry |
| `spec.allowedDomains` | every host that a `Suite` names: its `domain`, the `hostname` of each enabled app (`<app>.<domain>` when it sets none), and the mail domains and the technical domain (`technicalDomain`) of Messages; and the `hostname` (and mail domains) of an app without a `Suite` in a namespace enrolled for the platform. `example.com` (that name only) or `*.example.com` (its subdomains, not `example.com` itself: a mail domain `acme.fr` needs its own entry next to `*.acme.fr`) |

The hosts of the platform itself (the Keycloak) are not checked; B2 of `v0.12` extends the check to every host the operator
creates. An app without a `Suite` in a namespace that has the RoleBinding but no label has no platform to ask: its hostname is
not checked against any list, and the app shows the condition `DomainGuarded=False`, reason `DomainNotGuarded`.

From `v0.11.3`, every hostname is also checked on every platform, with or without `allowedDomains`: the `hostname` of each
enabled app of a `Suite` (or `<app>.<domain>`), and the `hostname` of an app without a `Suite`, must be public DNS names
(DNS-1123 in lower case: at most 253 characters, labels of 1 to 63 characters of `a-z`, `0-9` and `-` that start and end with
a letter or a digit, no trailing dot; and at least two labels, the last of two letters or more and letters only, so no address
and no single label).
The operator makes a Route or an Ingress of them and puts them, as written, into URLs (the Keycloak clients, the SDK origin of
Drive, the Drive URL of Messages, the CORS rule it expects on a bucket). Some of the hosts that are now refused worked before:
an address (`10.0.0.1`), a single label (`docs`) or a last label that is not letters only (an internationalized top-level
domain written `xn--…`) make a valid Route; a Kubernetes Ingress also accepts a wildcard host such as `*.example.com`, which
`allowedDomains` let through. The [upgrade guide](upgrading.md) has a read-only check of the hosts in use. A `Suite` that names such a host stops with `DomainNotAllowed` (the message names the rule) before
its finalizer, its infrastructure and its Keycloak clients, and still deletes the apps that it disables (for this refusal,
`DomainNotAllowed`, while its platform exists and is not being deleted); its other apps apply
nothing while it does (or while it names a host that `allowedDomains` refuses), since some of their values come from the
`Suite`; an app without a `Suite` stops the same way. The `domain` itself, the hostname of a
disabled app, the mail domains and the technical domain of Messages are not checked this way (the `domain` and the technical
domain have a pattern in the CRD).

With none of them, the platform is open to every enrolled namespace and the `PlatformOpen` condition
warns about it: set at least `allowedDomains` on a platform that serves several teams.

## Delegate to a team

The bundle holds ClusterRoles to bind **by RoleBinding in the namespace of the team, never by a
ClusterRoleBinding** (which would give the right in every namespace):

| ClusterRole | Gives |
|---|---|
| `lsn-operator-suite-admin` | create, change and delete the `Suite` and the apps of the namespace |
| `lsn-operator-docs-admin`, `-drive-admin`, `-messages-admin`, `-filescanner-admin` | the same on one app |
| `lsn-operator-viewer` | read the `Suite` and the apps |

None grants the `status` (the operator's record), nor Secrets, pods or logs. Give the team its own
right on those with the Kubernetes `admin` or `view` role if you want it.

The roles that may change a `Suite` (`lsn-operator-suite-admin`) do let the team change its
`metadata.finalizers`, which is part of the object. A team that removes `lasuite.startx.fr/finalizer`
from a `Suite` that is being deleted skips its whole cleanup, and nothing records it: only the audit
log of the API server shows that change. What stays:

- its Keycloak clients, with no entry of `status.identityResiduals`
  ([identity.md](identity.md#when-a-suite-is-deleted-f20)); with `Delete`, its realm and its users too;
- its OpenSearch user, role, role binding and their password Secret in the platform namespace: a live
  credential on a shared service;
- with `Retain`, the infrastructure is not released: the garbage collector deletes it with the `Suite`.

A guard that only the operator and an admin group may pass is a later change: check the notes of the
release that you run. Without it, treat a `Suite` whose deletion ended without its cleanup as a Suite
deleted before `v0.12`, and [clean up by hand](identity.md#cleaning-up-by-hand).

```sh
kubectl -n team-a create rolebinding suite-admins --clusterrole=lsn-operator-suite-admin --group=team-a-admins
```

Do not bind these roles in a platform namespace: it holds the admin credentials of the external
components.

If you take the binding away from a platform namespace, or delete it, before a `Suite` is deleted, the OpenSearch
user and Secret of that `Suite` stay there: the operator emits a Warning Event `OpenSearchAccessLeft` on the
`SuitePlatform` that names them, and you remove them.

## Apps without a Suite

An app that no `Suite` owns (a `Docs` created alone) has no platform to say where its release comes
from. It may name `spec.release.repository` only if that is the default repository or one that the
cluster admin lists for the operator, with the argument `--allowed-release-repositories` (several,
separated by commas) or the variable `LSN_ALLOWED_RELEASE_REPOSITORIES`. Otherwise the app is
`Degraded` with `ReleaseRepositoryRefused`. A repository listed this way still has to pass the
signature check. The app of a `Suite` always uses the repository of the platform.

## Upgrading from `v0.10`

Enrol before you upgrade the operator, or every `Suite` reports `NamespaceNotEnrolled`
(nothing is changed or deleted). `--all` takes the platform of a namespace from the `Suite`s that the teams wrote
there, so **check each namespace-to-platform pair that it prints before `--apply`**; it refuses a namespace whose
`Suite`s name two platforms. It runs on the `v0.10` cluster: an app kind whose CRD the cluster does not have yet
(`Grist` comes with the `v0.11` bundle) is skipped and named in the output, and any other error of `kubectl`, a failed
discovery included, stops it. It reads the namespaces from names that the API server checks, never from a field that a
team writes, and refuses any namespace that is not a DNS-1123 label, and any platform that a `Suite` names that is not a
DNS-1123 subdomain (correct that `Suite`, then run it again). The comments on the apps (without a `Suite`, of a `Suite`
that is not listed) are hints; every namespace that holds an app is bound. **Check every line of the plan**, the
namespaces without a platform included:

```sh
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --all           # review the manifests: Suites,
                                                                                    # platforms, referenced CNPG clusters,
                                                                                    # apps without a Suite
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --all --apply
```

Also:

- a `Suite` that is deleted while the operator has no right in its namespace (the RoleBinding is gone) stays in deletion until
  you bind the role again: the operator cannot remove its own finalizer without the right, and it never touches what the `Suite` made on the platform side
  (its realm, its OpenSearch user) in the meantime. Enrol before you delete;
- the roles that `operator-sdk` generated for each kind (`<kind>-admin`, `-editor`, `-viewer`) are
  gone. A binding to one of them stops working: bind a role of the table above;
- the operator reads Secrets and ConfigMaps in every namespace (it needs them to check the
  connections) but writes only in the enrolled ones. This read right goes in `v0.12`
  ([ADR-0028](../adr/ADR-0028-access-model-rbac-enrolment-and-delegation.md));
- an external standalone app that names another release repository needs the argument above.
