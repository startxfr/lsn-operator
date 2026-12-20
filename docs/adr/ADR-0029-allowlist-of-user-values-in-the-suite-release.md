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
- **What nobody may set, listed or not.** `internal/valuepolicy` lists the parts of a key that a user may never set: a key
  that contains one of them, in any case, wherever it stands in the path, is forbidden. The parts name what runs (`image`,
  `env`, `container`, `sidecar`, `command`, `args`, `volume`, `mount`, `probe`, `lifecycle`, `extra`, `object`), who it runs
  as (`securityContext`, `privileged`, `capabilit`, `runAs`, `serviceAccount`, `rbac`), what it reaches and who reaches it
  (`host`, `domain`, `ingress`, `egress`, `route`, `service`, `tls`, `dns`, `networkPolic`, `annotation`, `label`,
  `oidc.client*`), the Secrets it reads (`secret`, `existing`) and where it runs (`toleration`, `nodeSelector`, `nodeName`,
  `affinity`, `topologySpread`, `priorityClass`, `runtimeClass`: placement belongs to `spec.components`). It applies twice: at
  Parse, where a release that allows such a path is refused (so `TestPublishedReleases` applies it to every release file;
  a path of one key and a path under `global` are refused too), and at run time, to every leaf that a user sets, even under a
  path that the release allows, so that a list approved once cannot open a key that a chart later gives a new meaning.
- **Three closed paths, by prefix.** Three maps and lists that the charts copy to a manifest, or into a setting that the backend
  reads, are closed to the users with everything under them, whatever a release lists: `backend.cronjobs` (a command to run:
  Docs and Drive), `malwareDetection.fileScanner.parameters` (merged into the JSON of the malware detection: Docs and
  Drive) and `clamav.conf` (the options of clamd, which the chart maps to `CLAMD_CONF_<option>`: the file scanner). The
  keys are compared exactly from the top of the values, so `backend.cronjobs.0.command` is refused as `backend.cronjobs` is, and
  `clamav.extraConf.AlertEncrypted*` (below) is not touched. They were found by `hack/chart-scalars-fuzz.py --passthrough-out`
  on the three charts; `TestPassThroughPathsOfTheChartsAreClosed` fails when a new pass-through path can be allowed without a
  reason, and a test of each app shows that nothing the operator writes (`Values()`, `Defaults()`) lies under them.
- **One exception, in the code.** The three leaves `clamav.extraConf.AlertEncrypted`, `AlertEncryptedArchive` and
  `AlertEncryptedDoc` (user decision G7 of 2026-12-12: the team sets them per `Suite`) are allowed with a boolean or the string `yes` or `no`, and nothing else (the entrypoint of the clamav container writes the value into clamd.conf as it is, so any other text would be a line of that file), and
  only those leaves: not `clamav.extraConf` as a whole, not another key of that map (`ScanArchive`, `MaxFileSize`), not a
  map or a list under them. A release cannot extend the list of exceptions.
- **Kinds and empty values.** Under an allowed path a value keeps the kind of the value it replaces in the release or in the
  chart (a string where the chart has a map is dropped). An empty map and a null are values like any other: they replace the
  value of the release or of the chart, so they go through the list, and the parents that a drop leaves empty go with it.
- **Lists, prefixes, defaults.** The maps inside a list are checked key by key too (a list of maps under an allowed path
  cannot carry `image` or `command`). The kind of a value is checked against its prefixes as well: a map set under a key
  that is a scalar in the chart (`replicas: {x: y}`) is dropped. The values that the operator sets as defaults, such as the
  Drive SDK keys that let Messages open the picker, are operator defaults and not values of the user, so a list does not
  take them away, and under a list a user cannot set them (an unrestricted release still lets a user override a default).
- **Kinds are compared with the values of the release and of the chart**, not with the defaults of a subchart: none of the
  charts has one today, and a chart that gets one needs its defaults added to the comparison first.
- **A null is refused.** A bare `allowedValues:` reads as neither "no limit" (absent) nor "no value" (`[]`), so a release with
  it is refused at Parse.
- **Messages carries no list in the releases.** Parse refuses a release that lists the values of Messages, whoever serves
  it. From `v0.11` the operator holds the list of Messages itself (the consequences below), the technical domain is a field
  (`technicalDomain`), and the certificate of pymta (`pymta.tls.*`, the values of the `Suite` only) is checked by the
  operator: a list in the releases can come later.
- **Each drop is said.** `Supported=False`, reason `ValueNotAllowed`, lists the paths, and a Warning event `ValueNotAllowed`
  does the same when the set of ignored paths changes.
- **Each list is reviewed** against the `values.yaml` of the exact chart version that the release pins, and again when the
  chart version changes, because a key can change meaning. The keys that a team owns and that touch a security
  control (the `AlertEncrypted*` keys, by exact name, user decision G7) are marked as such in the README of the releases.
- **Where it applies.** B1 is in force only for the apps whose release carries the list: not for the `Suite`s that stay
  on `2027.1.0-alpha.12` or older.
- **Compatibility.** A release with the list needs an operator that knows the field: the release file is read strictly, so an
  operator before this one refuses it as unknown. The release sets `minOperatorVersion` to the operator that brings
  the field. The first release with lists comes after review of the paths (the next suite release after
  `2027.1.0-alpha.12`), published from `main` as every release (ADR-0026).

## Residual: the values of the clamd options (scanner charts up to alpha.12)

The entrypoint of the clamav container of the file-scanner chart did not write the value of a clamd option into `clamd.conf` as plain text. A value
could act on the container, and a second option could be set through it. The values come from `clamav.conf`, `clamav.extraConf` and
`exav.extraEnv`, and the leaves `clamav.extraConf.AlertEncrypted*` are the ones that a team sets (user decision G7): this was reachable by a
namespace admin, and by a delegated app role with write on the `FileScanner` or the `Suite` resource. The suite releases `2027.1.0-alpha.6` to
`2027.1.0-alpha.12` are concerned: they pin the scanner charts `0.6.0-startx.3` (alpha.6, alpha.7) and `0.6.0-startx.4` (alpha.8 to alpha.12);
`alpha.1` to `alpha.5` have no file scanner. This is read from the release files and from the history of the fork: the chart bytes as published
were not checked. The entrypoint was inherited with the chart. The release for the operator v0.11 (alpha.13) closes it in three places:
`valuepolicy` takes only a boolean or yes or no on the `AlertEncrypted*` leaves, the chart refuses a control character and the other characters
that a value of a clamd option does not need, in the values of the three maps, and the entrypoint writes the options as plain text, and
`clamav.conf` is a closed path. A `Suite` that stays on an older release keeps the hole until it moves to alpha.13.

The user decided on 2026-12-19 that there is no contact with upstream for now; the question is an open item for a later review (WP-0013,
H-grist-followups).

## Consequences

- Good: a release can close the keys that weaken a control, key by key, without a new operator, and a team that sets
  other keys sees why they are ignored.
- Good: nothing breaks on the upgrade of the operator, since the existing releases limit nothing.
- Bad: until the releases carry lists, nothing is limited: the condition says so. Each list is work: it needs the values
  that labs and users really set (replicas, resources, relay host, PodDisruptionBudgets, the `AlertEncrypted*` keys).
- Bad: a key that a user needs and the release does not list is ignored until the next release adds it.
- From `v0.11` (user decision of 2026-12-20, P4 M1 of the review of lsn-security): "a release without the list limits
  nothing" holds for the apps of a `Suite` only. An app that no `Suite` manages is refused (`PolicyRefused`, nothing
  applied) when its release entry has no list: without it, its `spec.values` could mount or name the Secrets of a
  `Suite` of the namespace, and it could pick an old release to escape the list. Standalone Docs, Drive and file scanner
  need `2027.1.0-alpha.13` or later; no standalone Messages runs until Messages can carry a list. An unreadable release
  or a missing entry refuses too.
- From `v0.11` (user decision of 2026-12-20, asked directly by lsn-main): the release carries no list for Messages, and
  the operator's own list stands in for it, on the values of the `Suite` and on `spec.values`, whatever the release: the
  replicas, the concurrency of the workers, the resources, the PodDisruptionBudgets and a few bounds, each checked for its
  kind by the operator; anything else is refused (`PolicyRefused`, nothing applied). The one exception is the certificate
  of pymta (`pymta.tls.enabled` and `pymta.tls.existingSecret`, the values of the `Suite` only), whose Secret must be a
  certificate only and not made by the operator. The technical domain, a host that no list can take, became a field of the
  `Suite` and of `Messages` (`technicalDomain`), which the operator writes.
- From `v0.11` (user decision of 2026-12-20, asked directly by lsn-main): on an app of a `Suite` whose release has no list
  for it (Docs, Drive and the file scanner on `2027.1.0-alpha.1` to `alpha.12`), the operator applies the lists of
  `2027.1.0-alpha.13`, which it holds (`release.BuiltinAllowedValues`, a test keeps them equal to the published file), to the
  values of the `Suite` and to `spec.values`, and refuses a value off them (`PolicyRefused`, nothing applied) instead of
  dropping it. It replaces a deny-list that three reviews in a row found gaps in (`malwareDetection.fileScanner.jwtIssuer`,
  which the charts embed raw in a JSON variable that Kubernetes expands, was the last). A release with its own list keeps
  it. The lists serve only the charts that the releases before them pin (`alpha.1` to `alpha.12`, by digest, whose charts
  they were checked against): a release without a list that pins another chart is refused, whatever its version. `backend.celeryWorkers` of Drive is a closed path, as `backend.cronjobs`.
