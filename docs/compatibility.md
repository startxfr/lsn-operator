# Compatibility matrix

What each operator release was tested with. An operator release applies the suite releases
listed here; each suite release pins the charts of its apps by digest
([releases/README.md](../releases/README.md)).

The managed Keycloak needs the Red Hat build of Keycloak operator **26.6 or later** (or the community operator, 26.6 or later): from
`v0.11` the operator sets fields of its `Keycloak` resource (`http.tlsSecret`, `hostname.strict`, `proxy.headers`,
`additionalOptions`, `networkPolicy`) that were checked against the CRD of 26.6.9; an older CRD prunes the fields that it does not have.
With `httpEnabled` off, the management port of Keycloak must serve HTTPS only: the NetworkPolicy of the operator opens it to the
monitoring namespaces alone, and the gate on an OpenShift cluster probes plain HTTP on 8080 and on the management port and expects a refusal.

**Minimum Keycloak, for every Keycloak**: the Red Hat build of Keycloak **26.6.10 or later** (`rhbk-operator.v26.6.10-opr.1`, the head
of the `stable-v26.6` channel on the lab), or community Keycloak **26.8.3 or later**. The earlier releases carry CVE-2026-114461 (High, CVSS 8.1: a takeover of an account through the WebAuthn passwordless authenticator) and, for a realm that brokers an identity provider, CVE-2026-127227 (Critical, CVSS 9.6: anyone with an account at the brokered provider and a username can log in as any local user, the realm admins included, with no password or MFA). In the community releases one commit fixes both, `af9472e700d3d63fef7aa6cbebf183c7a19e2890` (26.8.3
release notes, issues #56244 and #56248), in 26.8.3 and 26.8.4 and not in 26.8.2; no community 26.6.x or 26.7.x image has it. `v0.11`
configures no broker itself (ProConnect is not configured yet) and does not read the version of Keycloak (`v0.12`). The CI e2e runs the
community operator and Keycloak 26.8.4; the SNO lab runs the Red Hat build of Keycloak 26.6.10 since 2026-12-21.

**CloudNativePG 1.31.0 and later revoke `CONNECT` from `PUBLIC`** on the databases that they create: `postgres`, `template1`,
the application database of a cluster bootstrapped with `initdb`, and every database of a `Database` resource
([release notes of 1.31.0](https://github.com/cloudnative-pg/cloudnative-pg/releases/tag/v1.31.0), cloudnative-pg#11976). A
role then connects only to the databases that it owns or that grant it `CONNECT`. Existing databases are never changed: a
cluster bootstrapped under 1.30 or earlier keeps `CONNECT` for `PUBLIC`, so the role of each app of a `Suite` can still connect to
the databases of the other apps of that `Suite` (no table rights; aligning them is planned for `v0.12`). On a cluster bootstrapped
under 1.31, the yhub of Docs in `v0.11.0` and `v0.11.1` never starts: its init Job checks its database through `postgres`
(*User does not have CONNECT privilege*). From `v0.11.2` yhub connects only to its own database, which the `Suite` creates, and the
operator grants nothing. The CI e2e runs CloudNativePG 1.31.0 and checks that the role of Docs reaches only its own databases; the
SNO lab runs 1.31.0 since 2026-12-21, 20:36 UTC (it moved from 1.30.2 to 1.30.3 earlier that day).

| Operator | Suite release | Charts | Kubernetes tested | OpenShift tested |
|---|---|---|---|---|
| `v0.11.3` | `2027.1.0-alpha.15` | same as `v0.11.0` | 1.33 (kind with kindnet, the gate of a patch, CI to be green on the tagged commit: unit tests, lint, envtest, the e2e and the OLM upgrade on kind; envtest runs a manager under the new leader election Role alone) | 4.22 (a patch has no candidate, context ADR-0023: the upgrade of the lab from `v0.11.2` follows the publication, with the check of F19 on the promoted ClusterRole: leases `create`, leases `get`, `update` and `patch` on `resourceNames` `2360727b.startx.fr` only, no `configmaps`, no `list`, `watch` or `delete`) |
| `v0.11.2` | `2027.1.0-alpha.15` | same as `v0.11.0` | 1.33 (kind with kindnet, CI green on the tagged commit: unit tests, lint, envtest, the e2e and the OLM upgrade on kind; the e2e now on CloudNativePG 1.31.0, with a check that the role of Docs reaches only its own databases) | 4.22 (a patch has no candidate, context ADR-0023; single-node lab rebuilt from `v0.11.2` after the incident of 2026-12-22: OLM installed the verified `v0.11.2` bundle (InstallPlan read before approval) and the namespaces were enrolled again with `hack/onboard-namespace.sh` of the tag; F19, the leader election Role promoted to a ClusterRole, was found then (fixed in `v0.11.3`); the rest of the rebuild is recorded in the lab pages of lsn-startx-context) |
| `v0.11.1` | `2027.1.0-alpha.15` | same as `v0.11.0` | 1.33 (kind with kindnet, CI green on the tagged commit: unit tests, lint, envtest, the e2e and the OLM upgrade on kind; `KeycloakOverHTTP` is never evaluated on kind, its rules are proven by unit tests on the StatefulSets that the Keycloak operators write) | 4.22 (a patch has no candidate, context ADR-0023; single-node lab, OLM upgrade from `v0.11.0` after the publication, 2026-12-22, as reported by the gate: the CSV `Succeeded`, every component with an oidc connection of both `Suite`s rolled once, no `KeycloakOverHTTP`, no error, a probe of the apps saw only 200. A CloudNativePG cluster bootstrapped since the lab moved to 1.31.0 on 2026-12-21 stops the yhub of Docs: fixed in `v0.11.2`) |
| `v0.11.0` | `2027.1.0-alpha.15` | `charts/docs` `6.1.1-startx.14` (backend `6.1.1-startx.4`), `charts/drive` `1.2.0-startx.8` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.12`, `charts/file-scanner` `0.6.0-startx.5` (`alpha.15`: the Docs frontend, y-provider, yhub and jwt-keys Job images pinned by digest) | 1.33 (kind with kindnet, CI e2e to run on the devel commit of this release; the community Keycloak operator and Keycloak `26.8.4`, the identity and Docs jobs also run locally on this branch, green; the relay of the e2e has no credentials, so the authentication of Messages to its relay is proven by the controller specs only) | 4.22 (not installed on the lab yet: the gate ran on `v0.11.0-rc.2` with `2027.1.0-alpha.14`, the Red Hat build of Keycloak `26.6.9` and CloudNativePG `1.30.2`; the lab moved to `26.6.10` and `1.30.3` after it, on 2026-12-21. `alpha.15` changes only image references to the same digests as `alpha.14`) |
| `v0.11.0-rc.2` | `2027.1.0-alpha.13`, `2027.1.0-alpha.14` | `charts/docs` `6.1.1-startx.14` (backend `6.1.1-startx.3`, then `6.1.1-startx.4` in `alpha.14`), `charts/drive` `1.2.0-startx.8` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.12`, `charts/file-scanner` `0.6.0-startx.5` | 1.33 (kind with kindnet, CI e2e on the devel commit of this candidate, the identity job green on a rerun; the relay of the e2e has no credentials, so the authentication of Messages to its relay is proven by the controller specs only) | 4.22 (single-node lab, gate B8 on 2026-12-21: the OLM upgrade from `rc.1` replaced the operator pod and did not restart Keycloak; both platforms stayed `httpsOnly` with no `KeycloakOverHTTP`; a probe of the six app hosts and the two realms every 5 s for 85 minutes, 0 non-2xx; the dry run of `hack/onboard-namespace.sh --all` planned only the enrolled namespaces; the two `Suite`s moved to `2027.1.0-alpha.14` rolled the Docs backend and its worker only. Observation: the Drive Celery worker of each `Suite` restarted once through its liveness probe after the Valkey roll. The closure of HTTP of Keycloak on a throwaway platform (B4), the values on a throwaway `Suite` (E3, E3b, E8a) and one mail through the lab relay with its credentials (E9) wait for the user) |
| `v0.11.0-rc.1` | `2027.1.0-alpha.13` | `charts/docs` `6.1.1-startx.14` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.8` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.12`, `charts/file-scanner` `0.6.0-startx.5` | 1.33 (kind with kindnet, CI e2e green on the devel commit of this release: the jobs of `v0.10.0`, with the enrolled namespaces of ADR-0028, the signed releases, the NetworkPolicies of the operator and the egress policy, the external data checks, and the inputs of the apps taken from the `Suite`; the relay of the e2e has no credentials, so the authentication of Messages to its relay is proven by the controller specs only) | 4.22 (single-node lab, gate run on this candidate, results as reported by the gate: the move of `technicalDomain`, Keycloak over HTTPS end to end with the closure of HTTP, the oidc Secrets on HTTPS, re-encrypting Routes, no app unavailable, the refusals of the dial guard; **found**: `hack/onboard-namespace.sh --all` failed on a `v0.10` cluster (the namespaces were enrolled with a corrected copy), an empty map in the values stopped a `Suite`, `KeycloakOverHTTP` went 20 to 30 s before the pods were replaced: fixed in `v0.11.0-rc.2`) |
| `v0.10.0` | `2027.1.0-alpha.11` | `charts/docs` `6.1.1-startx.13` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.7` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` | 1.33 (kind with kindnet, CI e2e as `v0.10.0-rc.1`: a `Suite` on `2027.1.0-alpha.10` upgraded to `alpha.11` after a real backup through the Barman Cloud plugin (v0.16.0, cert-manager v1.21.3, CloudNativePG 1.30.2) to the test S3, and a downgrade refused with nothing moved; the Suite namespaces labelled `enforce=baseline` with `warn` and `audit` `restricted`, all the e2e jobs green; the security fixes and the check of the rendered workloads are proven in envtest and unit tests, and by the same e2e jobs, where the opensearch job starts the operator with `--allow-plain-http-registries`) | 4.22 (4.22.24, single-node lab, gate run on `v0.10.0-rc.3`: the OLM upgrades `v0.8.1` to `v0.9.0-rc.1` to `v0.10.0-rc.2` to `v0.10.0-rc.3` with two `Suite`s on `2027.1.0-alpha.11`, no app pod rolled, every app `Supported` and `Available`, `ReleaseResolved` `True`, the release of each app recorded; the manager read-only, non-root, `RuntimeDefault`, JSON logs; no Pod Security label on OpenShift; the render check refused nothing; the re-scan CronJobs, `AlertEncrypted` per `Suite`, and a 180 s scanner outage recovered by the Drive retries; the Barman Cloud plugin `v0.16.0` under `restricted-v2`. **Not run on the lab when the release was tagged**: the upgrade of a `Suite` with a backup before it (kind e2e only), the SES relay, the inbound mail through a LoadBalancer. OKD 4.22 single node, trial on `v0.10.0-rc.2`: OLM install, community Keycloak 26.8.2, CloudNativePG 1.30.2, realm and client created, no app beyond the platform) |
| `v0.10.0-rc.3` | `2027.1.0-alpha.11` | `charts/docs` `6.1.1-startx.13` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.7` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` | 1.33 (kind with kindnet, CI e2e as `v0.10.0-rc.1`: a `Suite` on `2027.1.0-alpha.10` upgraded to `alpha.11` after a real backup through the Barman Cloud plugin (v0.16.0, cert-manager v1.21.3, CloudNativePG 1.30.2) to the test S3, and a downgrade refused with nothing moved; the Suite namespaces labelled `enforce=baseline` with `warn` and `audit` `restricted`, all the e2e jobs green; the security fixes and the check of the rendered workloads are proven in envtest and unit tests, and by the same e2e jobs, where the opensearch job starts the operator with `--allow-plain-http-registries`) | 4.22 (4.22.24, single-node lab, to confirm at the gate (the lab runs `v0.10.0-rc.2`, and `v0.10.0-rc.1` was never installed on it): the OLM upgrade from `v0.8.1` with the new RBAC, the scanner defaults on a single node, the re-scan CronJobs, the inbound mail through an NLB and the outbound mail through SES, the record of `status.version`, an upgrade between two suite releases, the refusals, a backup to a real bucket, no Pod Security label on the namespaces of the `Suite`s, the check of the rendered workloads refusing nothing of the charts) |
| `v0.10.0-rc.2` | `2027.1.0-alpha.11` | `charts/docs` `6.1.1-startx.13` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.7` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` | 1.33 (kind with kindnet, CI e2e as `v0.10.0-rc.1`: a `Suite` on `2027.1.0-alpha.10` upgraded to `alpha.11` after a real backup through the Barman Cloud plugin (v0.16.0, cert-manager v1.21.3, CloudNativePG 1.30.2) to the test S3, and a downgrade refused with nothing moved; the security fixes are proven in envtest and unit tests, and by the same e2e jobs, where the opensearch job starts the operator with `--allow-plain-http-registries`) | 4.22 (4.22.24, single-node lab, to confirm at the gate: the OLM upgrade from `v0.8.1` with the new RBAC, the scanner defaults on a single node, the re-scan CronJobs, the inbound mail through an NLB and the outbound mail through SES, the record of `status.version`, an upgrade between two suite releases, the refusals, a backup to a real bucket) |
| `v0.10.0-rc.1` | `2027.1.0-alpha.11` | `charts/docs` `6.1.1-startx.13` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.7` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` | 1.33 (kind with kindnet, CI e2e as `v0.9.0-rc.1`, plus: a `Suite` on `2027.1.0-alpha.10` upgraded to `alpha.11` after a real backup through the Barman Cloud plugin (v0.16.0, cert-manager v1.21.3, CloudNativePG 1.30.2) to the test S3, and a downgrade refused with nothing moved) | 4.22 (4.22.24, single-node lab, to confirm at the gate: the OLM upgrade from `v0.8.1` with the new RBAC, the scanner defaults on a single node, the re-scan CronJobs, the inbound mail through an NLB and the outbound mail through SES, the record of `status.version`, an upgrade between two suite releases, the refusals, a backup to a real bucket) |
| `v0.9.0-rc.1` | `2027.1.0-alpha.11` | `charts/docs` `6.1.1-startx.13` (backend `6.1.1-startx.3`), `charts/drive` `1.2.0-startx.7` (backend `1.2.0-startx.4`), `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` | 1.33 (kind with kindnet, CI e2e: inbound mail through pymta and rspamd to a mailbox, outbound through a relay with credentials, the policies of the inbound Service and of the Valkey of the spam filter, the scanner budgets, the Docs and Drive re-scan CronJobs and a dry-run Job of each) | 4.22 (4.22.24, single-node lab, to confirm at the `v0.9` gate: the OLM upgrade from `v0.8.1` with the new RBAC rule, no scanner budget on a single node, the re-scan CronJobs, the inbound mail through an NLB and the outbound mail through SES) |
| `v0.8.1` | `2027.1.0-alpha.9` | as `2027.1.0-alpha.8`, with the Docs backend `6.1.1-startx.3` (a file without a verdict kept, `rescan_unknown_attachments`) | 1.33 (kind with kindnet, CI e2e as `v0.8.1` on `2027.1.0-alpha.9`) | 4.22 (4.22.24, single-node lab, 2026-12-11: `allinone` and `demo` moved in place from `2027.1.0-alpha.8` through their committed manifests; only Docs rolled (backend, Celery worker, migration Job) to `6.1.1-startx.3`, Keycloak not restarted; `rescan_unknown_attachments --dry-run` present, nothing pending) |
| `v0.8.1` | `2027.1.0-alpha.8` | as `v0.8.0` | 1.33 (kind with kindnet, CI e2e as `v0.8.0`, plus: the `Suite` sets `SDK_ENABLED` and `SDK_CORS_ALLOWED_ORIGINS` on Drive; govulncheck with no reachable vulnerability) | 4.22 (4.22.24, single-node lab: OLM upgrade from `v0.8.0` (InstallPlan `install-q5gvs`) with no Keycloak restart; Drive rolled once in the `demo` `Suite` and got `SDK_ENABLED` and `SDK_CORS_ALLOWED_ORIGINS` from the operator; on `allinone` the manual workaround was removed and Drive kept both values with no roll. A patch has no gate (ADR-0023)) |
| `v0.8.0` | `2027.1.0-alpha.8` | `charts/docs` `6.1.1-startx.13`, `charts/drive` `1.2.0-startx.7`, `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` (the `Suite` creates Docs, Drive, Messages and the file scanner) | 1.33 (kind with kindnet, CI e2e as `v0.8.0-rc.1`) | 4.22 (4.22.24, single-node lab, OVN-Kubernetes; the `v0.8` gate passed with `v0.8.0-rc.1`: OLM upgrade from `v0.7.0` (InstallPlan `install-nlrjg`) with no Keycloak restart and no app roll; the NetworkPolicies enforced by OVN-Kubernetes, checked by a probe matrix with its closed rows, the router to the apps and Keycloak, and the back-channel logout path through the router; `allinone` and `demo` moved in place to `2027.1.0-alpha.8` with their file scanner, ClamAV under the random user of `restricted-v2` with the signatures seeded from the image; a clean file ready and EICAR refused on Drive and Docs, the global logout, checked in a browser by the user. F7 (scanner down), F10 (keys rotation) and 3.6 (policies off and on) were not run; 3.4 with the workaround is not checked in a browser; the user accepted these gaps for `v0.8.0`. Messages attaching from Drive needs the workaround of the `v0.8.0` notes until `v0.8.1`) |
| `v0.8.0-rc.1` | `2027.1.0-alpha.8` | `charts/docs` `6.1.1-startx.13`, `charts/drive` `1.2.0-startx.7`, `charts/messages` `0.1.0-startx.11`, `charts/file-scanner` `0.6.0-startx.4` (the `Suite` creates Docs, Drive, Messages and the file scanner) | 1.33 (kind with kindnet, CI e2e as `v0.7.0` on `2027.1.0-alpha.8`, plus: the NetworkPolicies of a `Suite` checked by a probe matrix, its closed rows included; no Keycloak restart when a `Suite` joins the platform; the file scanner: a clean file ready and EICAR refused on Drive and Docs) | 4.22 (4.22.24, single-node lab, to confirm at the `v0.8` gate: the policies on OVN-Kubernetes with the probe matrix, the back-channel logout through the router, ClamAV under the random user of `restricted-v2`, EICAR refused) |
| `v0.7.0` | `2027.1.0-alpha.5` | `charts/docs` `6.1.1-startx.12`, `charts/drive` `1.2.0-startx.6`, `charts/messages` `0.1.0-startx.11` (the `Suite` creates Docs, Drive and Messages) | 1.33 (kind, CI e2e as `v0.7.0-rc.1`) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.7.0-rc.1` without an app roll or a Keycloak restart; the `v0.7` gate passed with `v0.7.0-rc.1`: five `Suite`s that deploy their apps on `2027.1.0-alpha.5`, a Drive upload to the AWS bucket, the global logout on the all-in-one `Suite` from each app, and checked in a browser by the user) |
| `v0.7.0-rc.1` | `2027.1.0-alpha.5` | `charts/docs` `6.1.1-startx.12`, `charts/drive` `1.2.0-startx.6`, `charts/messages` `0.1.0-startx.11` (the `Suite` creates Docs, Drive and Messages) | 1.33 (kind, CI e2e as `v0.6.0` on `2027.1.0-alpha.5`, plus: a `Suite` with Docs, Drive and Messages, single sign-on and global logout across the three, a Drive upload through the object storage, no managed client setting set back) | 4.22 (4.22.24, single-node lab, the `v0.7` gate passed: OLM upgrade from `v0.6.0`; five `Suite`s on `2027.1.0-alpha.5` (`docs`, `drive` and `messages` of `dev` recreated, `allinone` and `demo` moved in place) `Available` with `AppsReady=True`; a Drive upload to the AWS bucket with the ACL `private`; Messages given the URL of Drive; the global logout on `allinone` from each app: the back-channel logout answered 204, then 401 for both sessions) |
| `v0.6.0` | `2027.1.0-alpha.4` | `charts/docs` `6.1.1-startx.11`, `charts/drive` `1.2.0-startx.5`, `charts/messages` `0.1.0-startx.10` (Drive and Messages installed by hand) | 1.33 (kind, CI e2e as `v0.6.0-rc.2`) | 4.22 (4.22.24, single-node lab, the `v0.6` gate passed with `v0.6.0-rc.2`: the global logout on the all-in-one `Suite` and on the `demo` platform, and checked in a browser by the user; OLM upgrade from `v0.6.0-rc.2` without a Keycloak restart, the `Suite`s of `dev` and `demo` available on `2027.1.0-alpha.4`) |
| `v0.6.0-rc.2` | `2027.1.0-alpha.4` | `charts/docs` `6.1.1-startx.11`, `charts/drive` `1.2.0-startx.5`, `charts/messages` `0.1.0-startx.10` (Drive and Messages installed by hand) | 1.33 (kind, CI e2e as `v0.6.0-rc.1` on `2027.1.0-alpha.4`, plus: Docs signed out by the back-channel logout of Keycloak, its session row deleted) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.6.0-rc.1` without a Keycloak restart; the `Suite`s of `dev` and `demo` on `2027.1.0-alpha.4`; the global logout on the all-in-one `Suite`: a logout at Docs answered 204 by the back-channel logout of Docs, Drive and Messages, then 401 on the three apps) |
| `v0.6.0-rc.1` | `2027.1.0-alpha.3` | `charts/docs` `6.1.1-startx.10`, `charts/drive` `1.2.0-startx.4`, `charts/messages` `0.1.0-startx.9` (Drive and Messages installed by hand) | 1.33 (kind, CI e2e as `v0.5.1` on `2027.1.0-alpha.3`, plus: OpenSearch shared by two `Suite`s with opensearch-k8s-operator `3.0.14` and OpenSearch `2.19.2`, each user limited to its indices; single sign-on between Docs and an `extraClients` client with the community Keycloak operator `26.6.4`, and the back-channel logout call of Keycloak to Docs through a private CA, which Docs on `2027.1.0-alpha.3` refuses (known limitation); OLM install of `v0.5.1` and upgrade to the commit) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.5.1`, the `v0.6` gate: the master client moved, the shared OpenSearch of `lasuite-dev`, the all-in-one `Suite` with single sign-on, and Keycloak calling the back-channel logout of the apps through the router CA) |
| `v0.5.1` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e as `v0.5.0`, the `Keycloak` resource as `v2beta1` with the community Keycloak operator `26.6.4`) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.5.0` without restart; `lasuite-dev` on the managed Red Hat build of Keycloak `26.6.9`, its `Keycloak` resource as `v2beta1`; the database modes and the external Keycloak with managed realms proven with `v0.5.0` by a lab run) |
| `v0.5.0` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e as `v0.5.0-rc.1`: a managed Keycloak with the community Keycloak operator `26.6.4` on a managed CloudNativePG database, realm, clients, sign-in by password grant, a deleted client created again that rolls Docs) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.5.0-rc.1`; the `v0.5` gate of 2026-12-09 on `lasuite-dev`: a managed Red Hat build of Keycloak `26.6.9` on a managed CloudNativePG database with `verify-full`, the realms and clients of the three Suites, Docs rolled on a new client secret, browser sign-ins) |
| `v0.5.0-rc.1` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e as `v0.4.1`, plus a managed Keycloak with the community Keycloak operator `26.6.4` on a managed CloudNativePG database: realm, clients, sign-in by password grant, a deleted client created again with a new secret that rolls Docs) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.4.1`; `lasuite-dev` on an external connection-only Keycloak, the Red Hat build of Keycloak `26.6.9`) |
| `v0.4.1` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e as `v0.4.0`, plus CloudNativePG uninstalled and reinstalled under a `Suite`) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.4.0`; `lasuite-dev` as `v0.4.0`) |
| `v0.4.0` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e: a `Suite` provides PostgreSQL from CloudNativePG 1.30.2, Valkey 8.1 and the test S3; Docs deployed on its Secrets and checked) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.3.0` through `v0.4.0-rc.1`; `lasuite-dev`: CloudNativePG 1.30.2 with `verify-full`, Valkey on `restricted-v2`, external S3; Docs deployed) |
| `v0.3.0` | `2027.1.0-alpha.2` | `charts/docs` `6.1.1-startx.5` | 1.33 (kind, CI e2e: Docs deployed and checked) | 4.22 (4.22.24, single-node lab, OLM upgrade from `v0.2.0` through `v0.3.0-rc.1`; Docs not deployed) |
| `v0.2.0` | none yet | none yet | 1.33 (kind, CI e2e) | 4.22 (4.22.24, single-node lab, OLM channel `candidate-v0`) |
| `v0.1.0` | none yet | none yet | 1.33 (kind, CI e2e) | not tested |

- Kubernetes: the CI e2e runs on kind with the node image pinned in lsn-startx-context
  `environments/kind/versions.yaml`. The bundle declares `minKubeVersion` 1.33.0.
- OpenShift: tested on the STARTX lab, with the operator installed from the catalog image
  of the release.
- `v0.3.0`: Docs is tested on kind only, through the operator: sign-in, media through the
  proxy, collaboration WebSocket. Its chart runs on OpenShift since `6.1.1-startx.4`
  (lsn-startx-context WP-0004), but the operator does not deploy it on the lab yet.

- `v0.4.0`: the infrastructure of a `Suite` (PostgreSQL, Valkey, external S3) is tested on
  kind and on the lab. On the lab, Docs runs on the `Suite` of `lasuite-dev-docs` with the
  lab Keycloak as an external provider; Drive and Messages are installed by hand on the
  Secrets of their `Suite`s, the operator deploys them from `v0.7`.

- `v0.4.1`: a patch of `v0.4.0`, built with Go 1.26.12 and OpenTelemetry v1.47.0
  (reachable vulnerabilities fixed), and a `Suite` reports a provider removed or still
  being installed at once.

- `v0.11.3`: a patch of `v0.11.2`, same suite release and charts, for an upgrade from it, with one exception to the patch rule, accepted by the user on 2026-12-22: a `Suite` with an app hostname that is not a public DNS name (upper case, a wildcard, an address, a single label, a trailing dot, a last label that is not letters only; some of them worked in `v0.11.2` with an internal DNS) stops as a whole, `Degraded` with reason `DomainNotAllowed`, and its apps apply nothing until the hostname is corrected or the app disabled ([upgrade guide](user-guide/upgrading.md#upgrading-the-operator-to-v0113)). The apps of a `Suite` that `allowedDomains` refuses wait with it; a `Suite` that gives its own clients to a platform that manages the realms holds its apps; the oidc Secrets of the clients that a `Suite` no longer has are deleted; the leader election Role reaches only its own Lease (F19).
- `v0.11.2`: a patch of `v0.11.1`, same suite release and charts, for an upgrade from it. The yhub of Docs connects only to its own database, so that Docs starts on a CloudNativePG cluster bootstrapped under 1.31.0 or later (above); the yhub pods of every Docs with `collaborationDatabase` (every `Suite` with Docs) roll once at the upgrade, and the yhub init-db Job runs again. The e2e tests run only on their own kind cluster (a test-only change). No exception to the patch rule.
- `v0.11.1`: a patch of `v0.11.0`, same suite release and charts (the four exceptions to the patch rule that the user accepted on 2026-12-22, context ADR-0023, are in the [notes](../CHANGELOG.md)). `KeycloakOverHTTP` takes the pods of Keycloak as closed only when they look like what the Keycloak operator writes (while the condition is set); the `ca.crt` of an oidc Secret is trusted only when it is the bundle of the platform, and the apps of a managed identity take their issuers from the platform. The upgrade rolls every app that has an oidc connection once; a `Suite` on a bucket in upper case stops until its apps move to a bucket in lower case, and one with an immutable Secret that it
  controls until you delete it.
- `v0.11.0`: the release of `v0.11.0-rc.2` with the changes of the [notes](../CHANGELOG.md), after the lab gate of both
  candidates (see the rows above; B4, E3, E3b, E8a and E9 wait for the user). Its suite release is `2027.1.0-alpha.15` (the images of Docs pinned by
  digest; move the `Suite`s to it after the upgrade). Every Keycloak needs the Red Hat build of Keycloak 26.6.10
  or later or community Keycloak 26.8.3 or later (above; CVE-2026-114461, and CVE-2026-127227 for a brokered realm); a public-sector `Suite` shows
  `ProConnectNotConfigured`; `KeycloakOverHTTP` also stays while the Keycloak container may set `http-enabled`
  elsewhere than in `KC_HTTP_ENABLED`; the list of Messages refuses an empty map above a listed path where the
  chart and the release hold no map. Behaviour changes and limits: those of `v0.11.0-rc.2` and `v0.11.0-rc.1` below.
- `v0.11.0-rc.2`: the second candidate of `v0.11`, with the fixes of the gate of `rc.1`, same suite release and charts.
  `hack/onboard-namespace.sh --all` runs on a `v0.10` cluster (an app kind whose CRD the cluster does not have yet is
  skipped and named); `KeycloakOverHTTP` goes only when the StatefulSet that the Keycloak operator runs for the Keycloak
  resource has rolled out pods with HTTP off (it relies on `KC_HTTP_ENABLED`, as the Red Hat build of Keycloak 26.6 writes
  it); an empty map where the chart holds a map passes every list of values, and a refusal names the field of the `Suite`;
  the Valkey StatefulSet is read back from the API server, and the readiness of CloudNativePG is tied to its generation
  when CloudNativePG reports it; the built-in Valkey of the `Suite`s is 8.1.13 (Messages keeps the Valkey of its suite
  release). The notes of `rc.1` still hold.

- `v0.11.0-rc.1`: the first candidate of `v0.11`, for an upgrade from `v0.10.0`, with the suite release
  `2027.1.0-alpha.13`. **Before the upgrade**: enrol the namespaces (ADR-0028), move every `Suite` to a release signed
  from `main` (`alpha.12` or later), audit the values of the apps and of the `Suite`s, and list the standalone apps.
  **After the upgrade**: move `technicalDomain` of Messages out of the values. **Behaviour changes**: the apps of a
  `Suite` take their inputs from it; Messages takes a list of values held by the operator; a standalone app needs a
  release with a list, and no standalone Messages runs; Keycloak over HTTPS on OpenShift; the egress policy;
  `SecretNotControlled`; the restore of the salt key of Messages with two annotations. Grist is in the code, off, and
  not supported. The CHANGELOG and the upgrade guide have the details and the limits.
- `v0.10.0`: the release of `v0.10.0-rc.3` with the version changed, after the gate on the lab (see the row above). Behaviour changes and limits: those of `v0.10.0-rc.3`, `v0.10.0-rc.2` and `v0.10.0-rc.1` below; the CHANGELOG has the details.
- `v0.10.0-rc.3`: the third candidate of `v0.10.0`, after `v0.10.0-rc.1` and `v0.10.0-rc.2`, with the security audit (WP-0013). On Kubernetes, the
  namespaces of the `Suite`s are labelled `enforce=baseline`, `warn=restricted` and `audit=restricted` (an admin's own
  `enforce` label is kept), the operator refuses rendered workloads that are root on the node (`PolicyRefused`), logs
  in JSON and runs read only. Nothing is labelled on OpenShift. The CRDs and the permissions are those of
  `v0.10.0-rc.2`. **Behaviour changes** since `v0.10.0-rc.2`: the Pod Security labels and `PolicyRefused`; since
  `v0.10.0-rc.1`: those of `v0.10.0-rc.2` below. Finish any upgrade under way before you upgrade from
  `v0.10.0-rc.1`. The CHANGELOG has the details and the limits.
- `v0.10.0-rc.2`: the security fixes of the review of 2026-12-12 on top of `v0.10.0-rc.1` (which was published
  and never installed on the lab). The operator holds no new permission. **Behaviour changes**: a release source
  with `plainHTTP` is refused unless the operator runs with `--allow-plain-http-registries`; an app that a `Suite`
  owns takes the release source of its platform and applies only a release that the status of its `Suite` names;
  a held `Suite` moves no app. Finish any upgrade under way before you upgrade from `v0.10.0-rc.1`. The details
  and the limits are in the [CHANGELOG](../CHANGELOG.md).
- `v0.10.0-rc.1`: `v0.9` was folded into it (no `v0.9.0`; `v0.9.0-rc.1` stays as the only `v0.9` tag, and its row
  is kept as history). It holds the scanner that survives a stopped pod, the re-scan CronJobs, the opt-in mail of
  Messages and a relay that checks its TLS certificate, and the safe upgrades of ADR-0021: the `Suite` records
  its release (`status.version`), a gate refuses a downgrade, a missing path and an operator that is too old and
  holds every app where it is, the apps move one at a time, and a backup of the databases through the Barman
  Cloud plugin comes before they move. The upgrade is judged from `v0.9.0-rc.1` or `v0.8.1` the same way: a
  `Suite` with no `status.version` takes its current release as the one it runs at its first reconcile. New
  RBAC on `Infrastructure/cluster`, backups and object stores. Needs, to back up, cert-manager and the plugin on
  the cluster. Known limitations: see the [CHANGELOG](../CHANGELOG.md).
- `v0.9.0-rc.1`: the file scanner survives a stopped pod (two workers, budgets except on a single-node
  OpenShift, ClamAV that rolls), the re-scan CronJobs `<app>-malware-rescan` for the suite
  releases that declare `malware-rescan` (`2027.1.0-alpha.10` Docs, `2027.1.0-alpha.11` Docs and Drive),
  and the mail of Messages, off until `inbound` or `relay` is set: a LoadBalancer Service with
  `status.inbound.address`, a relay that checks its TLS certificate when it has credentials. New read-only
  RBAC on `Infrastructure/cluster`. `2027.1.0-alpha.11` rolls Drive once (backend `1.2.0-startx.4`);
  an older operator ignores the capability and runs no CronJob. Known limitations: a relay that drops a
  message after accepting it loses it silently; the LoadBalancer class and a fixed IP are not applied; on
  a real outage the re-scans are proven only at the gate. Details: the [CHANGELOG](../CHANGELOG.md).
- `v0.8.1`: a patch of `v0.8.0`. `golang.org/x/net` v0.64.0 (GO-2026-7051, GO-2026-7052), and the
  `Suite` sets the Drive values that the picker of Messages needs, which fixes the known issue of `v0.8.0`.
  Known issue, until `v0.9`: a scanner outage longer than about 2 minutes leaves the Drive items uploaded
  meanwhile suspicious (re-scan them from the Drive admin) and deletes the Docs attachments uploaded meanwhile
  ([file scanning](user-guide/file-scanning.md#when-something-stops-working)).
  Messages attaches Drive files as public links (upstream behaviour, documented in the
  [app notes](user-guide/deploying-apps.md#app-notes)).
  With suite release `2027.1.0-alpha.9` (no operator change), Docs keeps the attachments that the
  scanner could not judge instead of deleting them; re-scan them by hand with
  `rescan_unknown_attachments` until `v0.9`.
- `v0.8.0`: as `v0.8.0-rc.1`, proven on the OpenShift lab. Known issue, fixed in `v0.8.1`: Messages cannot attach a file
  from Drive (the Drive picker answers 404) until `v0.8.1`; the workaround is `SDK_ENABLED` and
  `SDK_CORS_ALLOWED_ORIGINS` (the URL of Messages) in `spec.apps.drive.values.backend.envVars` of the
  `Suite`. The attachments of Messages are not scanned.
- `v0.8.0-rc.1`: NetworkPolicies on every `Suite` namespace by default (ADR-0019), effective
  where the CNI enforces them; the file scanner of a `Suite` (ADR-0018), with Docs and
  Drive switched to it once it is `Available` (they roll once or twice, depending on whether the
  scanner is `Available` before their pre-phase Jobs end).
  `2027.1.0-alpha.8` declares `minOperatorVersion` `0.8.0`, enforced from `v0.10`; its
  clamd reports a file that hits one of its limits as partial, never clean (Drive marks it
  suspicious, Docs removes it). Do not run `2027.1.0-alpha.6` with the scanner on (it does
  not start); `2027.1.0-alpha.7` reports a file over a clamd limit as clean. Known
  limitation, unchanged: a back-channel logout ends all the sessions of the user in that
  app.
- `v0.7.0`: the `Suite` deploys Docs, Drive and Messages (the release candidate folded).
  Messages has no inbound mail until `v0.9`; `2027.1.0-alpha.5` needs this operator
  (`minOperatorVersion` enforced from `v0.10`). Known limitation, unchanged: a
  back-channel logout ends all the sessions of the user in that app.
- `v0.7.0-rc.1`: the `Suite` creates and owns its `Docs`, `Drive` and `Messages` resources
  (ADR-0017); a resource of the same name made by hand is not adopted (`AppConflict`).
  Messages has no inbound mail (SMTP) until `v0.9`. `2027.1.0-alpha.5` declares
  `minOperatorVersion` `0.7.0`, which the operator enforces only from `v0.10`: do not
  apply it with an older operator. Known limitation, unchanged: a back-channel logout ends
  all the sessions of the user in that app.
- `v0.6.0`: single sign-on and global logout in a `Suite`, effective with
  `2027.1.0-alpha.4`, OpenSearch for Messages, and the TLS prerequisites (the release
  candidates folded). Known limitation: a back-channel logout ends all the sessions of the
  user in that app. The first upgrade to `2027.1.0-alpha.4` signs Docs users out once.
- `v0.6.0-rc.2`: the global logout effective in Docs, Drive and Messages with
  `2027.1.0-alpha.4`. Known limitation: a back-channel logout ends all the sessions of the
  user in that app, not only the one that signed out. The first upgrade to
  `2027.1.0-alpha.4` signs Docs users out once.
- `v0.6.0-rc.1`: single sign-on and global logout in a `Suite`, OpenSearch for Messages,
  the TLS prerequisites; the OpenShift cell names the checks of the `v0.6` gate, to confirm
  there. Known limitation: the global logout is not yet effective in any app, as the apps of
  `2027.1.0-alpha.3` refuse the back-channel logout (no `OIDC_OP_URL` in the charts, and
  sessions in the cache for Docs); it comes with `2027.1.0-alpha.4`.
- `v0.5.1`: a patch of `v0.5.0`: a working managed Keycloak looked at again every 3
  minutes, and the `Keycloak` resource written as `v2beta1`.
- `v0.5.0`: identity, without the S3 backup of the managed Keycloak database. It comes in
  `v0.8` with the other CloudNativePG backups (user decision, 2026-12-09), and needs the
  CloudNativePG Barman Cloud plugin as a cluster prerequisite. The managed Keycloak on
  OpenShift is the Red Hat build of Keycloak, proven at the `v0.5` gate on the lab.
- `v0.5.0-rc.1`: identity. The S3 backup of the managed Keycloak database is not in it
  (WP-0004 T7). The managed Keycloak on OpenShift (RHBK) is proven at the `v0.5` gate.

- Managed Keycloak (from `v0.5`): tested with the community Keycloak operator and image
  `26.6.4` on kind until `v0.11.0-rc.2`, and `26.8.4` from `v0.11.0` (CI e2e, the five
  manifests of its `keycloak-k8s-resources` release checked by SHA-256, the CRDs
  `keycloakoidcclients` and `keycloaksamlclients` included, images pinned by digest); on the
  lab, the Red Hat build of Keycloak `26.6.9` (`rhbk-operator.v26.6.9-opr.2`, channel
  `stable-v26.6`), then `26.6.10` (`rhbk-operator.v26.6.10-opr.1`) from 2026-12-21.
  From `v0.5.1` the operator writes the `Keycloak` resource as `k8s.keycloak.org/v2beta1`,
  the storage version of the operators `26.6` and `26.8`, which still serve the deprecated
  `v2alpha1` with the same schema; an operator that does not serve `v2beta1` is reported
  as missing.

Update this file in the release-prep commit of each release.
