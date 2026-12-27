# Architecture decision records

Decisions about `lsn-operator`, in light [MADR](https://adr.github.io/madr/)
format. Copy [template.md](template.md), use the next free number, file name
`ADR-NNNN-kebab-title.md`, and add a line below.

`lsn-startx-context` references these records from its
[ADR-0007](https://github.com/startxfr/lsn-startx-context/blob/main/docs/adr/ADR-0007-lsn-operator.md).

| ADR | Title | Status | Date |
|---|---|---|---|
| [ADR-0001](ADR-0001-record-architecture-decisions.md) | Record architecture decisions | accepted | 2026-12-07 |
| [ADR-0002](ADR-0002-kubernetes-operator-in-go.md) | A Kubernetes operator written in Go | accepted | 2026-12-07 |
| [ADR-0003](ADR-0003-scaffolding-and-repository-layout.md) | Scaffolding, API group and repository layout | accepted | 2026-12-07 |
| [ADR-0004](ADR-0004-api-platform-suite-and-app-resources.md) | API: SuitePlatform, Suite and one resource per app | accepted | 2026-12-07 |
| [ADR-0005](ADR-0005-infrastructure-components.md) | Infrastructure components: managed or external, per tenant | accepted (amended 2026-12-09) | 2026-12-07 |
| [ADR-0006](ADR-0006-charts-suite-releases-render-and-apply.md) | Charts: suite releases from OCI, rendered and server-side applied | accepted | 2026-12-07 |
| [ADR-0007](ADR-0007-identity-keycloak-admin-api.md) | Identity: platform Keycloak, realms and clients through the Admin API | accepted | 2026-12-07 |
| [ADR-0008](ADR-0008-platforms-and-exposure.md) | Supported platforms and exposure | accepted | 2026-12-07 |
| [ADR-0009](ADR-0009-olm-distribution-and-capability-roadmap.md) | OLM distribution and capability roadmap | accepted (amended 2026-12-08) | 2026-12-07 |
| [ADR-0010](ADR-0010-environments-and-workload-placement.md) | Several environments on one cluster and workload placement | accepted | 2026-12-07 |
| [ADR-0011](ADR-0011-api-versioning-and-conversion.md) | API versioning: v1alpha1 to v1beta1 without a conversion webhook | accepted | 2026-12-07 |
| [ADR-0012](ADR-0012-lighter-placement-below-suite.md) | Lighter placement below the Suite level to keep the CRDs small | accepted | 2026-12-08 |
| [ADR-0013](ADR-0013-chart-engine-implementation.md) | Chart engine implementation for v0.3 | accepted | 2026-12-08 |
| [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md) | Keycloak database modes and external Keycloak levels | accepted | 2026-12-08 |
| [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md) | Infrastructure components implementation for v0.4 | accepted, implemented in v0.4.0 | 2026-12-09 |
| [ADR-0016](ADR-0016-keycloak-admin-api-client.md) | Keycloak Admin API client | accepted | 2026-12-09 |
| [ADR-0017](ADR-0017-suite-composition.md) | Suite composition: the Suite creates its app resources | accepted | 2026-12-10 |
| [ADR-0018](ADR-0018-filescanner-in-a-suite.md) | FileScanner in a Suite | accepted | 2026-12-10 |
| [ADR-0019](ADR-0019-networkpolicies-of-a-suite.md) | NetworkPolicies of a Suite | accepted | 2026-12-10 |
| [ADR-0020](ADR-0020-scanner-availability-and-recovery.md) | Scanner availability and recovery | accepted | 2026-12-11 |
| [ADR-0021](ADR-0021-upgrade-gate-and-backup-before-upgrade.md) | Upgrade gate and backup before an upgrade | accepted, gate, ordered upgrades and backups implemented | 2026-12-12 |
| [ADR-0022](ADR-0022-threat-model-and-delegation.md) | Threat model, trust boundaries and delegation | accepted | 2026-12-12 |
| [ADR-0023](ADR-0023-policy-for-rendered-workloads.md) | Policy for rendered workloads and user values | accepted | 2026-12-12 |
| [ADR-0024](ADR-0024-per-suite-isolation-of-external-data.md) | Per-`Suite` isolation of external data components | accepted | 2026-12-12 |
| [ADR-0025](ADR-0025-transport-security-and-identity-hardening.md) | Transport security and identity hardening | accepted | 2026-12-12 |
| [ADR-0026](ADR-0026-suite-releases-published-from-main-only.md) | Suite releases are published from `main` only | accepted | 2026-12-12 |
| [ADR-0027](ADR-0027-suite-releases-pinned-by-digest-and-verified.md) | Suite releases are pinned by digest and their signature is verified | accepted | 2026-12-12 |
| [ADR-0028](ADR-0028-access-model-rbac-enrolment-and-delegation.md) | The access model: operator RBAC, enrolment of namespaces, delegation roles | accepted | 2026-12-13 |
| [ADR-0029](ADR-0029-allowlist-of-user-values-in-the-suite-release.md) | The suite release lists the values that a user may set | proposed | 2026-12-13 |
| [ADR-0030](ADR-0030-keycloak-over-https-inside-the-cluster-on-openshift.md) | Keycloak over HTTPS inside the cluster on OpenShift | proposed | 2026-12-13 |
| [ADR-0031](ADR-0031-grist-as-an-app-of-the-suite.md) | Grist as an app of the Suite | accepted | 2026-12-14 |
| [ADR-0032](ADR-0032-patch-releases-from-a-release-branch.md) | Patch releases from a release branch | proposed | 2026-12-26 |
