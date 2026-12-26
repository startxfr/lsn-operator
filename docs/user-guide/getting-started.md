# Getting started

This guide takes you from an empty cluster to a running Docs, with the operator
providing PostgreSQL, Valkey and, if you want, Keycloak. It follows what works in operator
`v0.10`.

> Status, `v0.10`: the `SuitePlatform` runs a managed Keycloak or connects to yours. A
> `Suite` provides PostgreSQL and Valkey, checks your S3 buckets, gets its realm and the
> client of each app when the operator manages the realms, writes the
> [connection Secrets](connections.md), and creates the resource of each enabled app:
> Docs here, and Drive and Messages the same way.
> [What exists today](../architecture.md#what-exists-today) lists the releases.

The steps:

1. [Check the prerequisites](#prerequisites)
2. [Install the operator](#1-install-the-operator)
3. [Install CloudNativePG](#2-install-cloudnativepg)
4. [Declare the platform](#3-declare-the-platform)
5. [Write the Secrets you bring](#4-write-the-secrets-you-bring)
6. [Create the Suite](#5-create-the-suite)
7. [Docs](#6-docs)
8. [Check and clean up](#7-check-it-and-clean-up)

## Prerequisites

| You need | Why |
|---|---|
| Kubernetes 1.33 or later, or OpenShift 4.22 | Tested versions: [compatibility](../compatibility.md). |
| `kubectl` (or `oc`) with cluster-admin rights | The operator installs CRDs and a cluster role. |
| An ingress controller (Kubernetes only) | The operator renders `Ingress` objects on Kubernetes and `Route` objects on OpenShift. |
| One S3 bucket for Docs, and an access key for it | The operator checks the bucket; it does not create it. [External S3](infrastructure.md#external-s3). |
| A Keycloak, managed or yours | Managed (path B of step 3): a Keycloak operator, the Red Hat build of Keycloak or the community one, that watches the platform namespace; the operator creates Keycloak, its realms and clients. Yours (path A): Keycloak or another OIDC provider, with a client for Docs that you create. |
| DNS and a certificate for the Docs host name | For example `docs.example.com`. |

The examples use the namespace `acme`, the domain `example.com` and the platform `dev`.
Replace them with yours.

## 1. Install the operator

The operator is installed once per cluster, in `AllNamespaces` mode only.

With Argo CD, manage only the operator install and the `SuitePlatform` and `Suite` CRs.
Use annotation tracking, and never name an Application after an app resource (such as
`docs` or `filescanner`): the operator creates everything below the CRs, and the app
charts set `app.kubernetes.io/instance` to the app name, the default tracking label of
Argo CD.

**With OLM (OpenShift, or Kubernetes with OLM).** The STARTX catalog carries the channel
`candidate-v0`:

```yaml
apiVersion: v1
kind: Namespace
metadata: {name: lasuite-operator}
---
apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata:
  name: lsn-operator
  namespace: openshift-marketplace   # olm on Kubernetes
spec:
  sourceType: grpc
  image: quay.io/startx_lsn/lsn-operator-catalog:v0.11.3
  displayName: La Suite numérique (STARTX)
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: lasuite-operator
  namespace: lasuite-operator
spec: {}                             # no targetNamespaces: AllNamespaces
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: lsn-operator
  namespace: lasuite-operator
spec:
  name: lsn-operator
  channel: candidate-v0
  source: lsn-operator
  sourceNamespace: openshift-marketplace
  installPlanApproval: Manual        # you approve each upgrade
```

The image tag follows the release. To pin the catalog by digest, take it from the
[GitHub release](https://github.com/startxfr/lsn-operator/releases). The images are signed
with cosign: see [Releases](../../README.md#releases) in the README.

**Without OLM.** Apply the manifests of the release, which create the namespace
`lsn-operator-system`:

```sh
kubectl apply --server-side -f \
  https://github.com/startxfr/lsn-operator/releases/download/v0.11.3/install.yaml
```

Check that the CRDs and the operator are there:

```sh
kubectl get crd | grep lasuite.startx.fr
kubectl get deployment -A | grep lsn-operator
```

## 2. Install CloudNativePG

A managed PostgreSQL is a CloudNativePG cluster. The operator never installs a provider:
install CloudNativePG first, from OperatorHub or from its own manifests (`v0.8` is tested
with 1.30.2, see [compatibility](../compatibility.md)). Without it, the `Suite` reports `ProviderAvailable=False`, reason
`ProviderMissing`, naming `clusters.postgresql.cnpg.io`. Valkey is built in, and needs no
provider.

## 3. Declare the platform

A `SuitePlatform` is one environment. It owns a namespace and what its `Suite`s share,
first of all the Keycloak. The operator writes only in the namespaces that the cluster admin
enrolled, and it does not create the namespace of a platform: create and enrol it first
(`<operator-namespace>` is the namespace where the operator runs; with OLM, the namespace of
its Subscription, here `lasuite-operator`; see [Onboard a team](onboarding.md)):

```sh
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --apply --platform-namespace lasuite-dev
```

Take path A if you already run a Keycloak, path B to let the operator run one.

**Path A: your Keycloak.** Declare it as external, connection only: you create the realm
and the clients, and give their Secrets to the `Suite` (step 4).

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: dev
spec:
  namespace: lasuite-dev
  identity:
    keycloak:
      managed: false
      external:
        url: https://auth.example.com
        realmManagement: None
```

```sh
kubectl get suiteplatform dev
kubectl get suiteplatform dev -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}{"\n"}{end}'
```

**Path B: a managed Keycloak.** Install a Keycloak operator that watches the platform
namespace first: on OpenShift, a Subscription to `rhbk-operator` with an OperatorGroup that
targets `lasuite-dev` (the namespace you enrolled above), `installPlanApproval: Manual` and
`startingCSV: rhbk-operator.v26.6.10-opr.1` or later; on Kubernetes, the community Keycloak
operator 26.8.3 or later, from `kubernetes/` of its `keycloak-k8s-resources` release at its
tag: the four CRDs (`keycloaks`, `keycloakrealmimports`, and from 26.8 `keycloakoidcclients`
and `keycloaksamlclients`, without which the operator stops) and `kubernetes.yml`, each
checked against its SHA-256 (the e2e test of this repository lists them for 26.8.4,
`test/e2e/identity_test.go`), with the operator and Keycloak images pinned by digest. Older
releases carry CVE-2026-114461 and CVE-2026-127227 ([compatibility](../compatibility.md)).
Without it, the platform reports `IdentityReady=False`, reason
`ProviderMissing`, naming the Subscription to create. Then:

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata:
  name: dev
spec:
  namespace: lasuite-dev
  identity:
    keycloak:
      managed: true
      hostname: auth.example.com
```

The operator creates a CloudNativePG cluster for the Keycloak database, the `Keycloak`
resource and its Route or Ingress, then its own admin client. `database` chooses another
mode: a database in your CloudNativePG cluster, or your PostgreSQL. This is case 1 of the
[identity guide](identity.md#case-1-managed-keycloak-with-a-managed-cnpg-database), sample
[`1-managed-keycloak-managed-cnpg.yaml`](../../config/samples/identity/1-managed-keycloak-managed-cnpg.yaml).
On Kubernetes, give the platform a cert-manager issuer, `network: {tls: {issuerRef:
{name: <ClusterIssuer>}}}`, and the Ingress of Keycloak gets its certificate; without it,
terminate TLS for its host in front of the ingress controller.

`Available=True` means the platform is detected (OpenShift or Kubernetes) and its
namespace exists; on path B, `IdentityReady=True` means Keycloak runs and the operator's
admin client works, which takes a few minutes. The other Keycloak setups are in the
[identity guide](identity.md).

## 4. Write the Secrets you bring

The `Suite` namespace holds the Secrets that you write: the S3 credentials and, on
path A, the OIDC client of Docs. Create and enrol the namespace first, for the platform
`dev` (the cluster admin does this; the operator writes nowhere else):

```sh
hack/onboard-namespace.sh --operator-namespace <operator-namespace> --apply --platform dev acme
```

The S3 credentials, for the bucket you created:

```sh
kubectl -n acme create secret generic acme-s3 \
  --from-literal=AWS_ACCESS_KEY_ID=... \
  --from-literal=AWS_SECRET_ACCESS_KEY=...
```

On path A, the OIDC client of Docs. Create a confidential client `docs` in your realm first, with the
redirect URI `https://docs.example.com/api/v1.0/callback/` and the post-logout URI
`https://docs.example.com/*`. Then:

```sh
kubectl -n acme create secret generic docs-oidc \
  --from-literal=clientId=docs \
  --from-literal=clientSecret=... \
  --from-literal=issuer=https://auth.example.com/realms/acme
```

Add `internalIssuer` when the pods reach Keycloak by another URL than the browser does.
The keys are listed in [connection Secrets](connections.md#keys). On path B, skip it: the
operator creates the client and writes its Secret.

## 5. Create the Suite

A `Suite` is one tenant: a suite release, a domain, and the apps it serves. It provides
PostgreSQL and Valkey, and checks the S3 bucket. On path B, leave out `identity.clients`:
the operator creates the realm `acme`, the client of Docs, and the Secret `acme-docs-oidc`.

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
  namespace: acme
spec:
  platformRef: {name: dev}
  version: "2027.1.0-alpha.15"
  domain: example.com
  identity:
    mode: private
    realm: acme
    clients:                          # path A only
      docs: {name: docs-oidc}
  components:
    - kind: objectStorage
      managed: false
      external:
        endpoint: https://s3.eu-west-3.amazonaws.com
        settings:
          region: eu-west-3
          bucket.docs: acme-docs
        credentialsSecretRef: {name: acme-s3}
  apps:
    docs:
      enabled: true
      values:                         # optional: any value of the Docs chart
        backend: {replicas: 1}
```

`version` is a [suite release](../../releases/README.md): it pins the chart and the images
of every app. The latest published releases are listed in [compatibility](../compatibility.md).

The Suite takes a few minutes to become `Available`: CloudNativePG creates the cluster,
then Valkey starts. Follow it with:

```sh
kubectl -n acme get suite acme -w
kubectl -n acme get suite acme -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

When `InfrastructureReady` is `True`, the connection Secrets exist:

```sh
kubectl -n acme get secret -l app.kubernetes.io/managed-by=lsn-operator
```

You should see `acme-docs-database`, `acme-docs-collaboration-database`,
`acme-docs-cache`, `acme-docs-durable-cache` and `acme-docs-object-storage`, and on path B
`acme-docs-oidc` once `IdentityReady` is `True`. If a condition stays `False`, the
[troubleshooting guide](troubleshooting.md) says what to do.

## 6. Docs

Once the infrastructure and the identity are ready, the `Suite` creates the `Docs`
resource `docs`, at `docs.example.com` (`docs.<domain>`), on the Secrets it wrote and the
OIDC Secret: yours on path A, `acme-docs-oidc` on path B. The operator fetches the suite
release, renders the chart and applies it; `openshift` follows the detected platform.
The `Suite` is `Available` once Docs is. More about this resource, its fields, its values
and its upgrades: [Deploying an app](deploying-apps.md).

## 7. Check it and clean up

```sh
kubectl -n acme get docs docs
kubectl -n acme get pods
```

`Available` is `True` when every object of the release is applied and its Jobs, such as
the database migration, have completed. While they run, the resource is `Progressing`.
Open `https://docs.example.com`, sign in through your realm, create a document, and
attach an image: it is served through the media proxy of Docs. On path B the operator
creates no user: add one to the realm `acme` in the Keycloak console first. The initial admin of
the Secret `dev-keycloak-initial-admin` in `lasuite-dev` is disabled by the operator as soon as its own
client works (see [Identity](identity.md#the-initial-admin-of-a-managed-keycloak)): make a permanent admin
for the console before you rely on it, as **The console** of that section says. The Keycloak command
`bootstrap-admin` wants every node of Keycloak stopped first. Stopping every node stops Keycloak for every
platform that uses it: get their owners' word first; on a Keycloak that the operator runs, the operator keeps
at least 1 instance, so this guide has no supported step to stop every node there: that route is a
residual for v0.12.

To remove everything, delete the `Suite`: its app resources go with it.

```sh
kubectl -n acme delete suite acme
```

With the default `deletionPolicy: Retain` the PostgreSQL cluster, the volumes and the
password Secrets stay. Set `deletionPolicy: Delete` on the `Suite` before deleting it to
remove them too ([deletion](infrastructure.md#deletion)). The S3 bucket is never touched.

## Where to go next

- [Deploying an app](deploying-apps.md): fields of an app resource, upgrades, values.
- [Infrastructure components](infrastructure.md): sizes, external PostgreSQL or Valkey, S3 checks.
- [Identity](identity.md): the five ways to provide Keycloak, from the managed one to a provider the operator only connects to.
- [Troubleshooting](troubleshooting.md): conditions and reasons, with the command to run.
