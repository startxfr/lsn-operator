# ADR-0029: The suite release lists the values that a user may set

- Status: proposed (two decisions by the user, 2026-12-13, marked below; the rest awaits the review of lsn-security)
- Date: 2026-12-13
- Deciders: the user (the two points marked), lsn-security (review), lsn-main
- Related: [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md), [ADR-0023](ADR-0023-policy-for-rendered-workloads.md),
  [ADR-0027](ADR-0027-suite-releases-pinned-by-digest-and-verified.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (B1)

## Context and problem

A user can set `spec.values` on an app, and the admin of a team `spec.apps.<app>.values` on a `Suite`, and the operator
merges both into the values of the chart. Any key of the chart is open: `clamav.extraConf.ScanArchive: "no"` turns the
scanning down for every user of a `Suite`, and other keys change where a component listens, logs or runs. The check
after rendering (ADR-0023) catches a pod that is root on the node, not a value that weakens the application.

## Decision

- **The release names the keys.** The entry of an app in the suite release may carry `allowedValues`: dotted paths. A path
  allows itself and every path under it. A user value at any other path is dropped, and the app reports
  `Supported=False`, reason `ValueNotAllowed`, listing the keys, and keeps running (**decided by the user,
  2026-12-13**: the key is ignored and reported, the render is not stopped). A key is named one by one: never a whole
  subtree that holds a security control (`clamav.extraConf` as a whole is not allowed; the keys `AlertEncrypted*` are, by name,
  user decision G7 of 2026-12-12).
- **A release without the list limits nothing** (**decided by the user, 2026-12-13**): releases up to `2027.1.0-alpha.12`
  keep working as they do, and the app shows the condition `ValuesRestricted` set to False, reason `NoValueAllowlist`,
  while the user sets values. The check is strict as soon as the release of the app carries the list (`ValuesRestricted`
  True, reason `ValueAllowlist`). An empty list allows no user value. The condition is absent while the user sets nothing.
- **What is checked.** The values of the `Suite` (`spec.suiteValues`, written by the `Suite` from `spec.apps.<app>.values`)
  and the values of the app (`spec.values`) are the user's: both go through the list. The values of the release, the
  operator defaults and the operator-owned values are not the user's and are not checked. The operator-owned values still win
  over a user value (`ValuesConflict`).
- **Keys, not strings.** A path is compared and removed key by key: a key that holds a dot, such as the annotation
  `haproxy.router.openshift.io/ip_whitelist`, is one key, and a top-level key named `backend.replicas` is not the path
  `backend.replicas`. A dropped path with such a key is reported quoted: `backend.podAnnotations["a.b/c"]`. (The first
  version of the filter compared dotted strings, and a dotted key was reported but kept; lsn-security found it.)
- **What a release may never allow.** The release is refused at parse time if an `allowedValues` path has, anywhere, a
  segment that names what runs (`image`, `repository`, `tag`, `digest`, `registry`, `command`, `args`, `env*`,
  `extraEnv*`, `volumes`, `volumeMounts`, `extraVolume*`, containers and sidecars, security contexts, host namespaces),
  who it runs as (`serviceAccount*`, `rbac`), who reaches it (`ingress`, `route`, `networkPolicy`, `tls`, `hostname*`,
  `domain*`, any `*annotations*`, `oidc.client*`), the Secrets it reads (`existingSecret*`), or where it runs
  (`tolerations`, `nodeSelector`, `affinity`: placement belongs to `spec.components`). The list is in
  `internal/release` with its test, and `TestPublishedReleases` applies it to every release file.
- **Each list is reviewed** against the `values.yaml` of the exact chart version that the release pins, and again when the
  chart version changes, because a key can change meaning. The keys that a team owns and that touch a security
  control (the `AlertEncrypted*` keys, by exact name, user decision G7) are marked as such in the README of the releases.
- **Where it applies.** B1 is in force only for the apps whose release carries the list: not for the `Suite`s that stay
  on `2027.1.0-alpha.12` or older.
- **Compatibility.** A release with the list needs an operator that knows the field: the release file is read strictly, so an
  operator before this one refuses it as unknown. The release sets `minOperatorVersion` to the operator that brings
  the field. The first release with lists comes after review of the paths (the next suite release after
  `2027.1.0-alpha.12`), published from `main` as every release (ADR-0026).

## Consequences

- Good: a release can close the keys that weaken a control, key by key, without a new operator, and a team that sets
  other keys sees why they are ignored.
- Good: nothing breaks on the upgrade of the operator, since the existing releases limit nothing.
- Bad: until the releases carry lists, nothing is limited: the condition says so. Each list is work: it needs the values
  that labs and users really set (replicas, resources, relay host, PodDisruptionBudgets, the `AlertEncrypted*` keys).
- Bad: a key that a user needs and the release does not list is ignored until the next release adds it.
