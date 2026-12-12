# ADR-0023: Policy for rendered workloads and user values

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (decisions of 2026-12-12, on the security audit of lsn-security), lsn-main
- Related: [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0008](ADR-0008-platforms-and-exposure.md),
  [ADR-0013](ADR-0013-chart-engine-implementation.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)

## Context and problem

`spec.values` of an app, and `Suite.spec.apps.<app>.values`, are merged over the chart values. Only
the paths the operator owns are protected. After rendering, the operator checks only the kind of
each object, its namespace and the type of a Secret.

Docs and Drive accept `*.sidecars`; the three charts accept `*.extraVolumes` (hostPath included),
`*.securityContext`, `*.serviceAccountName` and `*.image`. So an app admin who may not create a pod
can still have the operator create a privileged one. On standard Kubernetes, without Pod Security
labels, that means root on the node.

The same values reach the exposure: extra hostnames, the Django admin Ingress, the TLS settings of a
Route, annotations. And the rules of a rendered Role are never read.

## Considered options

1. Free values, plus a check after rendering.
2. An allowlist of value paths, plus a check after rendering, plus admission policies and Pod Security
   labels as a second line.
3. Free values; app admins are trusted.

## Decision

Chosen option 2 (the user, 2026-12-12). Option 3 would make delegating an app the same as giving
root on the nodes. Option 1 leaves the exposure open.

1. **Allowlist of user value paths.**
   - Each suite release lists, per app, the value paths a user may set: application settings,
     replicas, resources, placement within the limits of the platform.
   - A user value outside the list is not applied, and the app reports `Supported=False`, reason
     `ValueNotAllowed`.
   - The exposure paths are owned by the operator: `*.hosts`, `route.tls`, annotations, and
     `ingressAdmin` and `ingressMetrics` (Docs and Drive charts).
2. **Check after rendering**, in `render.add`, before any apply. The operator refuses:
   - `privileged`, `hostNetwork`, `hostPID`, `hostIPC` and `hostPath` volumes;
   - added capabilities, `allowPrivilegeEscalation: true` and `runAsUser: 0`;
   - a ServiceAccount that the chart does not create;
   - an image that the suite release does not name (by digest);
   - a Role rule outside the allowlist of the release;
   - a RoleBinding subject outside the app namespace;
   - a host outside `SuitePlatform.spec.allowedDomains`.

   A refused object fails the app (`Supported=False`, reason `PolicyRefused`, naming the object and
   the rule). Nothing of that app is applied.
3. **Second line, enforced by the API server even if the operator has a bug:**
   - a ValidatingAdmissionPolicy, shipped with the operator, on the objects that carry
     `app.kubernetes.io/managed-by=lsn-operator`, with the same pod rules;
   - a second ValidatingAdmissionPolicy that lets only the operator's ServiceAccount write
     `spec.suiteValues` and `spec.openshift` of the app resources;
   - the label `pod-security.kubernetes.io/enforce=restricted` on every `Suite` namespace, set at
     onboarding.
4. **No takeover.** Before the first apply of an object, the operator reads it. It refuses
   (`AppConflict`) an existing object that lacks the label of the app and its controller reference.
   The same rule applies before deleting a Job.
5. **Exposure.**
   - Every host is under `allowedDomains`.
   - Routes are edge or reencrypt, with `insecureEdgeTerminationPolicy: Redirect`.
   - An HSTS header is set: the Route annotation, or the Ingress equivalent.
   - Annotations come from an allowlist.
6. **CRD validation.** Patterns and length limits on the fields that become names, hosts, endpoints
   or URLs. CEL limits on the size of `values`. No `*` in the host of a redirect URI.

**Order:** the minimal check of point 2 (pods and volumes) and the Pod Security labels come in
`v0.10.0`, because they close the only path to root on a node. The rest comes in `v0.11`.

## Consequences

- Good: delegating an app gives no more than the app runs with, on OpenShift and on Kubernetes.
- Good: a second line that does not depend on the operator's code.
- Bad: every suite release must carry its value allowlist and its Role allowlist. A chart that needs
  a new value or rule needs a new release.
- Bad: some current `spec.values` stop being applied. The upgrade guide lists them, and `Supported`
  names each one.
- Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (tasks B1 to B6).

## Amendment of 2026-12-12 (`v0.10.0`): baseline now, restricted with the charts

Point 3 of the decision asked for `pod-security.kubernetes.io/enforce=restricted` on every `Suite`
namespace. The e2e of the first implementation showed that the charts of the apps do not meet
`restricted` on Kubernetes: with their default values, no workload of the Drive chart and eight of the nine
of the Messages chart set `allowPrivilegeEscalation: false`, drop `ALL` capabilities, `runAsNonRoot` or the
`RuntimeDefault` seccomp profile (the pymta pod lacks the seccomp profile only); their `openshift` mode sets
them. The migration Jobs of Drive and Messages were refused, and the apps with them. The Docs and file scanner
charts comply.

So, for `v0.10.0`, on Kubernetes (every platform that is not detected as OpenShift):

- the namespace of a `Suite` gets `enforce=baseline`, which refuses what is root on the node (privileged,
  host namespaces, `hostPath`, `hostPort`, added capabilities beyond the default set, `procMount`, unsafe
  sysctls, AppArmor and seccomp `unconfined`, SELinux types, `hostProcess`), and `warn=restricted` and
  `audit=restricted`, which say what the charts still lack, without refusing anything;
- the operator writes the annotation `lsn.startx.fr/pod-security-set-by=lsn-operator` with them. A namespace
  that has the annotation is the operator's: a later release may change its three labels, and puts them
  back when they differ (to loosen them, remove the annotation). Once the operator sets `enforce` it owns all
  three labels, so a `warn` or `audit` label that an admin had set is replaced. A namespace without the annotation that
  has an `enforce` label is the choice of its admin, and is never touched; the admin sets it before the
  `Suite` is created;
- the operator waits for the detection of the platform before it writes anything, and never labels
  OpenShift, where the security context constraints do that job;
- `restricted` becomes the enforced level in a later release, once the Drive and Messages forks set a
  restricted security context on Kubernetes (WP-0013, B1-psa-2). Only the namespaces that carry the
  annotation are raised.

The check after rendering (point 2) is unchanged, and it is the first line.

