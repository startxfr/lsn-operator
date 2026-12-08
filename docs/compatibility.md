# Compatibility matrix

What each operator release was tested with. An operator release applies the suite releases
listed here; each suite release pins the charts of its apps by digest
([releases/README.md](../releases/README.md)).

| Operator | Suite release | Charts | Kubernetes tested | OpenShift tested |
|---|---|---|---|---|
| `v0.2.0` | none yet | none yet | 1.33 (kind, CI e2e) | 4.22 (4.22.24, single-node lab, OLM channel `candidate-v0`) |
| `v0.1.0` | none yet | none yet | 1.33 (kind, CI e2e) | not tested |

- Kubernetes: the CI e2e runs on kind with the node image pinned in lsn-startx-context
  `environments/kind/versions.yaml`. The bundle declares `minKubeVersion` 1.33.0.
- OpenShift: tested on the STARTX lab, with the operator installed from the catalog image
  of the release.
- `v0.3` adds suite release `2027.1.0-alpha.1`, with the Docs chart
  `oci://quay.io/startx_lsn/charts/docs` `6.1.1-startx.2`. Docs is tested on kind only:
  its chart does not run on OpenShift yet (lsn-startx-context WP-0004).

Update this file in the release-prep commit of each release.
