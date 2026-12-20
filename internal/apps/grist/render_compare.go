/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The comparison with the render (review C-3 of lsn-security). An allow-list says which keys an object may hold; for the keys whose value the render decides, that value is compared with the render
// of this pass (EffectParams.Rendered), with the value that the API server gives a field that the render leaves out. Every other key of the allow-lists has a fixed value, checked by its rule, or is in
// freeKeys below, with its reason.

// freeKeys are the keys that the check reads and does not compare with the render or with a fixed value, each with why that is safe.
var freeKeys = map[string]string{
	"container.volumeMounts[].readOnly": "it only narrows what the container can do with a volume that the check already limits to persist and the CA",
	"pod.nodeName (live Pod)": "the scheduler sets it, and the placement keys that choose it (nodeSelector, affinity, tolerations) are compared. Residual (review S-A1): a Pod that a person " +
		"makes with a forged controller reference may name any node and skip the scheduler; the check cannot tell it from the scheduler (the kubelet sets PodScheduled too). What is at stake is " +
		"the placement, never the content of the container, which is compared in full",
	"pod-template-hash and controller-revision-hash label values (Pod, ReplicaSet template)": "the workload controller writes them; the hash of a Pod of a Deployment must be the one " +
		"of the ReplicaSet that controls it (revisions.controller), and the revision of a Pod of a StatefulSet selects nothing that the operator renders",
	"Pod metadata.finalizers and owner references other than the controller (live Pod)": "they can only delay or cause the deletion of the Pod, which its workload makes again; what " +
		"runs is compared in full",
	"workload metadata.labels (Deployment, StatefulSet)": "Services and NetworkPolicies select Pods, not workloads; the selector and the labels of the pod template are compared",
	"pod.securityContext.seccompProfile RuntimeDefault":  "the same profile as the one that every container must hold (the container check requires RuntimeDefault)",
	"metadata.annotations k8s.ovn.org/pod-networks value and the dockercfg pull Secret name (live Pod on OpenShift)": "OVN-Kubernetes and OpenShift write them. Residual (review " +
		"S-A1): a Pod that a person makes may carry its own value, so its address or the name of its pull Secret; the image is pulled by digest and the container is compared in full",
	"pod.securityContext.runAsUser, runAsGroup, fsGroup, supplementalGroups, seLinuxOptions.level (live Pod on OpenShift)": "the SCC admission sets them from the range of the project; the check refuses root and any SELinux type, user or role (residual: another range passes)",
	"pod.imagePullSecrets (live Pod on OpenShift)":                                         "OpenShift adds the dockercfg Secret of the service account; the image is pulled by digest",
	"metadata.annotations openshift.io/scc and the network status (live Pod on OpenShift)": "the cluster writes them after the admission; they change nothing in the pod",
	"Ingress spec.ingressClassName (when the render sets none)":                            "the default class admission names the controller of the cluster; the rules, the hosts and the backends are compared",
}

// renderedWorkload is the rendered Deployment or StatefulSet of a role, nil when the check has no render (the check of the render itself).
func (p EffectParams) renderedWorkload(role string) *unstructured.Unstructured {
	if p.Expect == nil {
		return nil
	}
	for _, u := range p.Rendered {
		if p.Expect.workloadRole(u.GetKind(), u.GetName()) == role {
			return u
		}
	}
	return nil
}

// renderedContainer is the container of Grist in the pod template of a rendered workload.
func renderedContainer(r *unstructured.Unstructured) map[string]any {
	spec, _, _ := unstructured.NestedMap(r.Object, templatePath...)
	for _, it := range asList(spec["containers"]) {
		if c, _ := it.(map[string]any); c[keyName] == containerName {
			return c
		}
	}
	return nil
}

// normal is a value as JSON reads it (numbers are float64, maps and lists are plain): two values compare equal when they say the same, whatever Go types they came in.
func normal(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("unreadable %T", v)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Sprintf("unreadable %T", v)
	}
	return out
}

func sameValue(a, b any) bool { return reflect.DeepEqual(normal(a), normal(b)) }

// workloadRenderViolations compares a workload as the cluster holds it with the render: its replicas, its selector, the labels of its pod template and, for the doc workers, the claims.
func workloadRenderViolations(where string, u, r *unstructured.Unstructured) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, where+": "+fmt.Sprintf(format, args...)) }
	got, _, _ := unstructured.NestedFieldNoCopy(u.Object, keySpec, "replicas")
	want, _, _ := unstructured.NestedFieldNoCopy(r.Object, keySpec, "replicas")
	if !sameValue(got, want) {
		bad("replicas are not the ones that the operator renders")
	}
	gotSel, _, _ := unstructured.NestedFieldNoCopy(u.Object, keySpec, "selector")
	wantSel, _, _ := unstructured.NestedFieldNoCopy(r.Object, keySpec, "selector")
	if !sameValue(gotSel, wantSel) {
		bad("the selector is not the one that the operator renders")
	}
	gotLabels, _, _ := unstructured.NestedStringMap(u.Object, keySpec, keyTemplate, "metadata", "labels")
	wantLabels, _, _ := unstructured.NestedStringMap(r.Object, keySpec, keyTemplate, "metadata", "labels")
	if !maps.Equal(gotLabels, wantLabels) {
		bad("the labels of the pod template are not the ones that the operator renders")
	}
	if u.GetKind() == kindStatefulSet {
		out = append(out, claimRenderViolations(where, u, r)...)
	}
	return out
}

// claimRenderViolations: each claim of the doc workers is the rendered one: its name, its access modes, its storage class, its size; the API server may add the volume mode Filesystem, the kind, the
// version and an empty status, and nothing else (another class, a shared access, a volume name, a data source, annotations are refused).
func claimRenderViolations(where string, u, r *unstructured.Unstructured) []string {
	got, _, _ := unstructured.NestedSlice(u.Object, keySpec, "volumeClaimTemplates")
	want, _, _ := unstructured.NestedSlice(r.Object, keySpec, "volumeClaimTemplates")
	if len(got) != len(want) {
		return []string{where + ": the volume claims are not the ones that the operator renders"}
	}
	for i := range got {
		g, _ := got[i].(map[string]any)
		w, _ := want[i].(map[string]any)
		if !sameClaim(g, w) {
			return []string{where + ": the volume claim " + fmt.Sprint(i) + " is not the one that the operator renders"}
		}
	}
	return nil
}

func sameClaim(g, w map[string]any) bool {
	for k, v := range g {
		switch k {
		case "metadata", keySpec:
		case "apiVersion":
			if v != "v1" {
				return false
			}
		case "kind":
			if v != "PersistentVolumeClaim" {
				return false
			}
		case "status":
			if st, _ := v.(map[string]any); len(st) > 1 || (len(st) == 1 && st["phase"] != "Pending") {
				return false
			}
		default:
			return false
		}
	}
	gm, _ := g["metadata"].(map[string]any)
	wm, _ := w["metadata"].(map[string]any)
	for k, v := range gm {
		if k != keyName && (k != "creationTimestamp" || v != nil) {
			return false
		}
	}
	if gm[keyName] != wm[keyName] {
		return false
	}
	gs, _ := g[keySpec].(map[string]any)
	ws, _ := w[keySpec].(map[string]any)
	for k, v := range gs {
		switch k {
		case "accessModes", "storageClassName":
			if !sameValue(v, ws[k]) {
				return false
			}
		case "volumeMode":
			if v != "Filesystem" && !sameValue(v, ws[k]) {
				return false
			}
		case "resources":
			if !sameResources(v, ws[k]) {
				return false
			}
		default:
			return false
		}
	}
	_, gClass := gs["storageClassName"]
	_, wClass := ws["storageClassName"]
	return gClass == wClass && sameValue(gs["accessModes"], ws["accessModes"])
}

// sameResources: the same keys (requests, limits), each with the same resources, each quantity equal as a quantity ("1" and "1000m" are equal; the API server writes them in its own form).
func sameResources(got, want any) bool {
	g, _ := got.(map[string]any)
	w, _ := want.(map[string]any)
	if len(g) != len(w) {
		return false
	}
	for k, gv := range g {
		wv, ok := w[k]
		if !ok || (k != "requests" && k != "limits") {
			return false
		}
		gq, _ := gv.(map[string]any)
		wq, _ := wv.(map[string]any)
		if len(gq) != len(wq) {
			return false
		}
		for name, q := range gq {
			a, errA := resource.ParseQuantity(fmt.Sprint(q))
			b, errB := resource.ParseQuantity(fmt.Sprint(wq[name]))
			if _, ok := wq[name]; !ok || errA != nil || errB != nil || a.Cmp(b) != 0 {
				return false
			}
		}
	}
	return true
}

// withRequestsFromLimits is the resources of a container as the API server stores them on a Pod (not on a template): each resource with a limit and no request gets the limit as its request (review C-1
// of lsn-security). A LimitRange of the namespace that adds requests or limits is not followed: the Pods are then refused (it fails closed; see the user guide).
func withRequestsFromLimits(v any) any {
	res, ok := v.(map[string]any)
	if !ok {
		return v
	}
	limits, _ := res["limits"].(map[string]any)
	if len(limits) == 0 {
		return v
	}
	out := maps.Clone(res)
	requests, _ := res["requests"].(map[string]any)
	filled := maps.Clone(requests)
	if filled == nil {
		filled = map[string]any{}
	}
	for name, q := range limits {
		if _, set := filled[name]; !set {
			filled[name] = q
		}
	}
	out["requests"] = filled
	return out
}

// probeDefaults are the values that the API server gives the fields of a probe that the render leaves out.
var probeDefaults = map[string]any{"timeoutSeconds": int64(1), "periodSeconds": int64(10), "successThreshold": int64(1), "failureThreshold": int64(3)}

// withProbeDefaults is a probe with the defaults of the API server filled in, nil for no probe.
func withProbeDefaults(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := maps.Clone(m)
	for k, d := range probeDefaults {
		if _, set := out[k]; !set {
			out[k] = d
		}
	}
	if get, ok := out["httpGet"].(map[string]any); ok {
		get = maps.Clone(get)
		if _, set := get["scheme"]; !set {
			get["scheme"] = "HTTP"
		}
		out["httpGet"] = get
	}
	return out
}

// containerRenderViolations compares the container of Grist with the one of the render: the resources, the pull policy, the three probes (with the defaults of the API server) and the read-only root
// file system.
func containerRenderViolations(who string, ct, rct map[string]any, live bool) []string {
	if rct == nil {
		return []string{who + ": the render has no container of Grist to compare with"}
	}
	var out []string
	bad := func(format string, args ...any) { out = append(out, who+": "+fmt.Sprintf(format, args...)) }
	want := rct["resources"]
	if live {
		want = withRequestsFromLimits(want) // what the API server makes of the render on a Pod (review C-1)
	}
	if res, set := ct["resources"]; (set && !emptyValue(res)) || !emptyValue(want) {
		if !sameResources(res, want) {
			bad("resources are not the ones that the operator renders")
		}
	}
	if pull, _ := ct["imagePullPolicy"].(string); pull != rct["imagePullPolicy"] {
		bad("imagePullPolicy is not the one that the operator renders")
	}
	for _, probe := range []string{keyReadiness, keyLiveness, keyStartup} {
		if !sameValue(withProbeDefaults(ct[probe]), withProbeDefaults(rct[probe])) {
			bad("%s is not the one that the operator renders", probe)
		}
	}
	gotSC, _ := ct["securityContext"].(map[string]any)
	wantSC, _ := rct["securityContext"].(map[string]any)
	if ro, set := gotSC["readOnlyRootFilesystem"]; set && ro != false && !sameValue(ro, wantSC["readOnlyRootFilesystem"]) {
		bad("readOnlyRootFilesystem is not the one that the operator renders")
	}
	return out
}

// cutLast cuts s around the last sep.
func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// clusterPodLabels are the labels that a workload controller adds to its Pods, by role: the hash of the ReplicaSet; the revision, the name and the index of a Pod of a StatefulSet.
var clusterPodLabels = map[string][]string{
	roleHome: {"pod-template-hash"},
	roleDoc:  {"controller-revision-hash", "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index"},
}

// podLabelViolations: the labels of a Pod (or of the template of a ReplicaSet) are the rendered labels of its pod template, plus the ones that its controller adds, and no other: an extra label could make
// another Service or NetworkPolicy of the namespace select the Pod.
func podLabelViolations(where string, labels map[string]string, r *unstructured.Unstructured, role, pod string) []string {
	want, _, _ := unstructured.NestedStringMap(r.Object, keySpec, keyTemplate, "metadata", "labels")
	var out []string
	for k, v := range labels {
		switch {
		case slices.Contains(clusterPodLabels[role], k):
			if k == "statefulset.kubernetes.io/pod-name" && v != pod {
				out = append(out, where+": the label "+k+" is not the name of the pod")
			}
			if _, ordinal, _ := cutLast(pod, "-"); k == "apps.kubernetes.io/pod-index" && (pod == "" || v != ordinal) {
				out = append(out, where+": the label "+k+" is not the index of the pod")
			}
		default:
			if w, ok := want[k]; !ok || w != v {
				out = append(out, where+": the label "+k+" is not one that the operator renders")
			}
		}
	}
	for k := range want {
		if _, ok := labels[k]; !ok {
			out = append(out, where+": the label "+k+" is missing")
		}
	}
	slices.Sort(out)
	return out
}

const (
	kindIngress = "Ingress"
	kindRoute   = "Route"
)

// exposureKinds are the kinds that expose the app: the live check reads them back and compares them with the render (review C3 of lsn-security).
var exposureKinds = []string{kindIngress, kindRoute}

// clusterExposureAnnotations are the annotations that the cluster writes on an exposure object of the app, by kind: OpenShift marks a Route whose host it made, and accepts nothing else.
var clusterExposureAnnotations = map[string][]string{kindRoute: {"openshift.io/host.generated"}}

// exposureViolations compares the Ingresses and Routes of the app as the cluster holds them with the render: each rendered one is there, none is added, each has the rendered annotations and no other
// (but the ones that the cluster writes), and the spec that routes the requests is the rendered one, with the defaults of the API server. Another writer that adds a rewrite to an Ingress, or a path,
// or a second backend to a Route, or deletes the Route that refuses /boot, is refused at the next pass.
func exposureViolations(objs []*unstructured.Unstructured, p EffectParams) []string {
	rendered := map[string]*unstructured.Unstructured{}
	for _, r := range p.Rendered {
		if slices.Contains(exposureKinds, r.GetKind()) {
			rendered[r.GetKind()+"/"+r.GetName()] = r
		}
	}
	if len(rendered) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, u := range objs {
		if !slices.Contains(exposureKinds, u.GetKind()) {
			continue
		}
		key := u.GetKind() + "/" + u.GetName()
		seen[key] = true
		r, ok := rendered[key]
		if !ok {
			out = append(out, key+": an exposure of the app that the operator did not render")
			continue
		}
		want := r.GetAnnotations()
		have, ok := stringMap(u.Object, "metadata", "annotations")
		if !ok {
			out = append(out, key+": the annotations are not a map of strings")
		}
		for k, v := range have {
			if w, ok := want[k]; (!ok || w != v) && !slices.Contains(clusterExposureAnnotations[u.GetKind()], k) {
				out = append(out, key+": the annotation "+k+" is not one that the operator renders")
			}
		}
		for k := range want {
			if _, ok := have[k]; !ok {
				out = append(out, key+": the annotation "+k+" is missing")
			}
		}
		if !sameValue(exposureSpec(u), exposureSpec(r)) {
			out = append(out, key+": the routing is not the one that the operator renders")
		}
	}
	for key := range rendered {
		if !seen[key] {
			out = append(out, key+": the exposure is missing")
		}
	}
	slices.Sort(out)
	return out
}

// exposureSpec is the spec of an Ingress or a Route with the defaults of the API server: a Route sends all of its weight to its one Service and has no wildcard; an Ingress with no class gets the default
// class of the cluster from the admission, which routes it as the cluster admin chose (a free key: the class names the controller, not where the requests go).
func exposureSpec(u *unstructured.Unstructured) any {
	spec, _, _ := unstructured.NestedMap(u.Object, keySpec)
	spec = maps.Clone(spec)
	switch u.GetKind() {
	case kindRoute:
		if to, ok := spec["to"].(map[string]any); ok {
			to = maps.Clone(to)
			if _, set := to["weight"]; !set {
				to["weight"] = int64(100)
			}
			spec["to"] = to
		}
		if _, set := spec["wildcardPolicy"]; !set {
			spec["wildcardPolicy"] = "None"
		}
	case kindIngress:
		delete(spec, "ingressClassName")
	}
	return spec
}
