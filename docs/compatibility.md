# Compatibility matrix

What each operator release was tested with. An operator release applies the suite releases
listed here; each suite release pins the charts of its apps by digest
([releases/README.md](../releases/README.md)).

| Operator | Suite release | Charts | Kubernetes tested | OpenShift tested |
|---|---|---|---|---|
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

Update this file in the release-prep commit of each release.
