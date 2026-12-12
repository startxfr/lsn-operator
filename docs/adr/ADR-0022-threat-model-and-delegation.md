# ADR-0022: Threat model, trust boundaries and delegation

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (decisions of 2026-12-12, on the security audit of lsn-security), lsn-main
- Related: [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md),
  [ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md),
  [ADR-0023](ADR-0023-policy-for-rendered-workloads.md),
  [ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md),
  [ADR-0025](ADR-0025-transport-security-and-identity-hardening.md),
  [WP-0012](../wp/WP-0012-security-review-follow-ups.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)

## Context and problem

The operator is installed once per cluster and holds more rights than any of its users. The security
audit of 2026-12-12 found that a namespace user could reach those rights: a privileged pod through
Helm values, the data of another `Suite` through shared credentials, and writes in every namespace
through the operator's ClusterRole. No document said who is trusted for what, so each feature drew
the line in its own place. The operator must be a security boundary between the people who use it,
on OpenShift and on standard Kubernetes, and meet the expectations of SecNumCloud and the ANSSI.

## Considered options

1. One operator for the cluster (OLM `AllNamespaces`), its writes granted per managed namespace by
   RoleBindings created at onboarding.
2. One operator per team of La Suite admins (OLM `OwnNamespace`), each with Roles only.
3. Keep the cluster-wide rights and rely on review.

For the `SuitePlatform`, which is cluster-scoped:

1. Created by the cluster admin at onboarding, with the guardrails of the team.
2. Made namespaced in a new API version, created by the La Suite admin.
3. Kept cluster-scoped, with a ClusterRole limited by `resourceNames` for each La Suite admin.

## Decision

Chosen: option 1 for both questions (the user, 2026-12-12).

**Actors and what they are trusted with:**

| Actor | Rights | Trusted for |
|---|---|---|
| Cluster admin | cluster-admin | The cluster. Creates the `SuitePlatform` and onboards each team. |
| La Suite admin | admin of the namespaces of its team, never cluster-admin | Its namespaces: `Suite`, apps, their Secrets. Nothing outside them. |
| App admin | one app of one namespace, delegated by a RoleBinding (for example to the group `lasuite-prod-docs-admins`) | That app's settings. Never more than what the app itself runs with. |
| End user | none in Kubernetes | Nothing. |
| Release publisher | the signing identity of `suite-releases.yml` on `main` (WP-0012) | The charts, images and defaults of a suite release. |

**The rule the operator enforces:** nothing that a namespace actor writes makes the operator act
outside that namespace, or with more rights than the admin of that namespace has. On standard
Kubernetes it cannot rely on SCCs, so the checks of [ADR-0023](ADR-0023-policy-for-rendered-workloads.md)
live in the operator and in admission policies.

**Installation:** one operator through OLM in `AllNamespaces`.
- Its ClusterRole keeps the cluster-wide reads, its CRDs and its own namespace.
- Every write in a managed namespace comes from a ClusterRole `lsn-operator-tenant`, bound by a
  RoleBinding in that namespace.
- The cluster admin creates that RoleBinding at onboarding, with the namespace and the `SuitePlatform`.
- A namespace without that RoleBinding is not managed: the `Suite` reports it.

**`SuitePlatform`:**
- It stays cluster-scoped and is created by the cluster admin.
- It carries the guardrails of the team:
  - `allowedNamespaces` or a namespace selector: which namespaces may hold its `Suite`s;
  - `allowedDomains`: the hostnames its apps may claim;
  - `allowedReleaseRepositories`: where suite releases may come from.
- It never adopts `kube-system`, `kube-*`, `openshift-*` or `default`.

**Delegation roles:**
- The operator ships ClusterRoles meant to be bound by RoleBinding only:
  - `lsn-suite-admin`: the `Suite` and every app resource of the namespace;
  - `lsn-docs-admin`, `lsn-drive-admin`, `lsn-messages-admin`, `lsn-filescanner-admin`: one kind of
    app;
  - `lsn-viewer`: read only.
- They replace the generated `<kind>-admin|editor|viewer` roles.
- No role grants a write on the status of any resource of the operator. The records of the upgrade
  gate (ADR-0021) are safe only because the operator alone writes them.
- An app admin gets no access to Secrets, pods or logs of the namespace. Kubernetes RBAC cannot limit
  those to one app in a shared namespace.

**Reference framework:** SecNumCloud and the ANSSI recommendations for Kubernetes. Each later security
ADR says which of their requirements it covers.

## Consequences

- Good: one written trust model, which every review and feature checks against.
- Good: a compromised or misused namespace no longer reaches the cluster through the operator.
- Bad: onboarding becomes a cluster admin task: the namespace, the RoleBinding of the operator, and
  the `SuitePlatform`. The user guide gets an onboarding page.
- Bad: the RBAC change of the operator is a breaking change for existing installations. Their
  namespaces need the new RoleBinding before the upgrade.
- Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (tasks A1 to A4);
  the RBAC decision of [WP-0012](../wp/WP-0012-security-review-follow-ups.md) (task C1a) is taken by
  this ADR; its change is WP-0013 task A1.
