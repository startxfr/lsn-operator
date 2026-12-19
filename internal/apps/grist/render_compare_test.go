/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// liveEffect is the check of the objects read from the cluster, compared with this render.
func liveEffect(p Params, rendered []*unstructured.Unstructured) EffectParams {
	e := Effect(p)
	for _, u := range rendered {
		if k := u.GetKind(); k == "Deployment" || k == kindStatefulSet {
			e.Rendered = append(e.Rendered, u.DeepCopy())
		}
	}
	return e
}

// TestGristLiveObjectsEqualTheRender (reviews C-2 and C-3 of lsn-security): what the render decides is compared with the render (the replicas, the selector, the labels, the claims, the resources, the pull
// policy, the probes, the read-only root), with the value that the API server gives a field that the render leaves out; the nested objects are allow-lists too. Each change is refused on the workload or on
// the Pod; the defaults of the API server pass.
func TestGristLiveObjectsEqualTheRender(t *testing.T) {
	user := map[string]any{"home": map[string]any{"resources": map[string]any{"requests": map[string]any{"cpu": "1", "memory": "1Gi"}}}}
	p := testParams(false)
	res := renderGrist(t, p, user)
	base := objects(res)
	eff := liveEffect(p, base)
	pods := podsOf(t, copyObjects(base))
	if got := EffectViolations(append(copyObjects(base), pods...), eff); len(got) != 0 {
		t.Fatalf("the render and its pods are refused: %v", got)
	}
	// the API server's forms and defaults
	read := copyObjects(base)
	for _, u := range read {
		switch u.GetKind() {
		case "Deployment":
			spec, write := podOf(t, read, "Deployment")
			c := firstContainer(spec)
			c["resources"] = map[string]any{"requests": map[string]any{"cpu": "1000m", "memory": "1024Mi"}}
			for _, probe := range []string{"readinessProbe", "livenessProbe"} {
				pr := c[probe].(map[string]any)
				pr["timeoutSeconds"], pr["periodSeconds"], pr["successThreshold"], pr["failureThreshold"] = int64(1), int64(10), int64(1), int64(3)
				pr["httpGet"].(map[string]any)["scheme"] = "HTTP"
			}
			write(spec)
		case kindStatefulSet:
			claim := u.Object["spec"].(map[string]any)["volumeClaimTemplates"].([]any)[0].(map[string]any)
			claim["apiVersion"], claim["kind"], claim["status"] = "v1", "PersistentVolumeClaim", map[string]any{"phase": "Pending"}
			claim["spec"].(map[string]any)["volumeMode"] = "Filesystem"
			claim["metadata"].(map[string]any)["creationTimestamp"] = nil
		}
	}
	if got := EffectViolations(read, eff); len(got) != 0 {
		t.Errorf("the defaults of the API server are refused: %v", got)
	}

	type mutation struct {
		name, kind string
		apply      func(u *unstructured.Unstructured)
		want       string
	}
	podSpec := func(u *unstructured.Unstructured) map[string]any {
		return u.Object["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	}
	container := func(u *unstructured.Unstructured) map[string]any { return firstContainer(podSpec(u)) }
	claim := func(u *unstructured.Unstructured) map[string]any {
		return u.Object["spec"].(map[string]any)["volumeClaimTemplates"].([]any)[0].(map[string]any)
	}
	sec := func(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }
	probe := func(c map[string]any) map[string]any { return c["livenessProbe"].(map[string]any) }
	envEntry := func(c map[string]any, name string) map[string]any {
		return c["env"].([]any)[envIndex(c, name)].(map[string]any)
	}
	mutations := []mutation{
		{"no replicas", "Deployment", func(u *unstructured.Unstructured) { u.Object["spec"].(map[string]any)["replicas"] = int64(0) }, "replicas"},
		{"more doc workers", kindStatefulSet, func(u *unstructured.Unstructured) { u.Object["spec"].(map[string]any)["replicas"] = int64(9) }, "replicas"},
		{"a selector with an expression", "Deployment", func(u *unstructured.Unstructured) {
			u.Object["spec"].(map[string]any)["selector"].(map[string]any)["matchExpressions"] = []any{map[string]any{"key": "x", "operator": "Exists"}}
		}, "selector"},
		{"a template label of another app", "Deployment", func(u *unstructured.Unstructured) {
			u.Object["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)["app"] = "other"
		}, "labels of the pod template"},
		{"another storage class", kindStatefulSet, func(u *unstructured.Unstructured) { claim(u)["spec"].(map[string]any)["storageClassName"] = "tenant" }, "volume claim"},
		{"a shared access", kindStatefulSet, func(u *unstructured.Unstructured) {
			claim(u)["spec"].(map[string]any)["accessModes"] = []any{"ReadWriteMany"}
		}, "volume claim"},
		{"a tiny claim", kindStatefulSet, func(u *unstructured.Unstructured) {
			claim(u)["spec"].(map[string]any)["resources"] = map[string]any{"requests": map[string]any{"storage": "1Mi"}}
		}, "volume claim"},
		{"a volume name", kindStatefulSet, func(u *unstructured.Unstructured) { claim(u)["spec"].(map[string]any)["volumeName"] = "pv-of-another" }, "volume claim"},
		{"a data source", kindStatefulSet, func(u *unstructured.Unstructured) {
			claim(u)["spec"].(map[string]any)["dataSource"] = map[string]any{"kind": "PersistentVolumeClaim", "name": "other"}
		}, "volume claim"},
		{"claim annotations", kindStatefulSet, func(u *unstructured.Unstructured) {
			claim(u)["metadata"].(map[string]any)["annotations"] = map[string]any{"volume.kubernetes.io/selected-node": "n"}
		}, "volume claim"},
		{"other resources", "Deployment", func(u *unstructured.Unstructured) {
			container(u)["resources"] = map[string]any{"requests": map[string]any{"cpu": "64", "memory": "512Gi"}}
		}, "resources"},
		{"no resources", "Deployment", func(u *unstructured.Unstructured) { delete(container(u), "resources") }, "resources"},
		{"resources on the doc workers", kindStatefulSet, func(u *unstructured.Unstructured) {
			container(u)["resources"] = map[string]any{"limits": map[string]any{"cpu": "64"}}
		}, "resources"},
		{"pull policy Never", "Deployment", func(u *unstructured.Unstructured) { container(u)["imagePullPolicy"] = "Never" }, "imagePullPolicy"},
		{"a startup probe", "Deployment", func(u *unstructured.Unstructured) {
			container(u)["startupProbe"] = map[string]any{"httpGet": map[string]any{"path": "/status", "port": "http"}}
		}, "startupProbe"},
		{"a liveness period of 1", "Deployment", func(u *unstructured.Unstructured) { probe(container(u))["periodSeconds"] = int64(1) }, "livenessProbe"},
		{"a liveness failure threshold of 1", kindStatefulSet, func(u *unstructured.Unstructured) { probe(container(u))["failureThreshold"] = int64(1) }, "livenessProbe"},
		{"a probe grace period", "Deployment", func(u *unstructured.Unstructured) { probe(container(u))["terminationGracePeriodSeconds"] = int64(1) }, "livenessProbe"},
		{"a probe key that no rule lists", "Deployment", func(u *unstructured.Unstructured) { probe(container(u))["futureProbeField"] = "x" }, "futureProbeField"},
		{"an HTTP GET key that no rule lists", "Deployment", func(u *unstructured.Unstructured) {
			probe(container(u))["httpGet"].(map[string]any)["futureGetField"] = "x"
		}, "futureGetField"},
		{"a read-only root", "Deployment", func(u *unstructured.Unstructured) { sec(container(u))["readOnlyRootFilesystem"] = true }, "readOnlyRootFilesystem"},
		{"fsGroup 0", "Deployment", func(u *unstructured.Unstructured) {
			podSpec(u)["securityContext"].(map[string]any)["fsGroup"] = int64(0)
		}, "pod securityContext"},
		{"a securityContext key that no rule lists", "Deployment", func(u *unstructured.Unstructured) { sec(container(u))["futureSecurityField"] = "x" }, "container securityContext"},
		{"a capabilities key that no rule lists", "Deployment", func(u *unstructured.Unstructured) {
			sec(container(u))["capabilities"].(map[string]any)["ambient"] = []any{"NET_RAW"}
		}, "container securityContext"},
		{"a seccomp key that no rule lists", "Deployment", func(u *unstructured.Unstructured) {
			sec(container(u))["seccompProfile"].(map[string]any)["futureSeccompField"] = "x"
		}, "container securityContext"},
		{"an env entry key that no rule lists", "Deployment", func(u *unstructured.Unstructured) {
			envEntry(container(u), "GRIST_FORCE_LOGIN")["futureEnvField"] = "x"
		}, "futureEnvField"},
		{"a secretKeyRef key that no rule lists", "Deployment", func(u *unstructured.Unstructured) {
			envEntry(container(u), EnvBootKey)["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)["futureRefField"] = "x"
		}, EnvBootKey},
		{"a fieldRef of another API version", kindStatefulSet, func(u *unstructured.Unstructured) {
			envEntry(container(u), "POD_NAME")["valueFrom"].(map[string]any)["fieldRef"].(map[string]any)["apiVersion"] = "v2"
		}, "POD_NAME"},
		{"an init container with the image and the env of Grist", "Deployment", func(u *unstructured.Unstructured) {
			init := map[string]any{}
			for k, v := range container(u) {
				init[k] = v
			}
			init["name"] = "init"
			podSpec(u)["initContainers"] = []any{init}
		}, "initContainers"},
		{"an ephemeral container with the image and the env of Grist", "Deployment", func(u *unstructured.Unstructured) {
			eph := map[string]any{}
			for k, v := range container(u) {
				eph[k] = v
			}
			eph["name"] = "debug"
			podSpec(u)["ephemeralContainers"] = []any{eph}
		}, "ephemeralContainers"},
		{"a sidecar (restartPolicy Always) with the image and the env of Grist", kindStatefulSet, func(u *unstructured.Unstructured) {
			side := map[string]any{"restartPolicy": "Always"}
			for k, v := range container(u) {
				side[k] = v
			}
			side["name"] = "side"
			podSpec(u)["initContainers"] = []any{side}
		}, "initContainers"},
	}
	for _, m := range mutations {
		objs := copyObjects(base)
		for _, u := range objs {
			if u.GetKind() == m.kind {
				m.apply(u)
			}
		}
		if got := strings.Join(EffectViolations(objs, eff), "\n"); !strings.Contains(got, m.kind+"/") || !strings.Contains(got, m.want) {
			t.Errorf("%s: not refused: %s", m.name, got)
		}
	}
	// Pods: an extra label, a label value of another app, a pod-name label that is not the pod, a changed probe
	for name, edit := range map[string]func(pods []*unstructured.Unstructured){
		"an extra label": func(pods []*unstructured.Unstructured) {
			l := pods[0].GetLabels()
			l["role"] = "db"
			pods[0].SetLabels(l)
		},
		"the instance label of another app": func(pods []*unstructured.Unstructured) {
			l := pods[1].GetLabels()
			l["app.kubernetes.io/instance"] = "docs"
			pods[1].SetLabels(l)
		},
		"a pod-name label that is not the pod": func(pods []*unstructured.Unstructured) {
			l := pods[1].GetLabels()
			l["statefulset.kubernetes.io/pod-name"] = "grist-doc-7"
			pods[1].SetLabels(l)
		},
		"a liveness period of 1 on the Pod": func(pods []*unstructured.Unstructured) {
			probe(firstContainer(pods[0].Object["spec"].(map[string]any)))["periodSeconds"] = int64(1)
		},
	} {
		pods := podsOf(t, copyObjects(base))
		edit(pods)
		if got := strings.Join(EffectViolations(append(copyObjects(base), pods...), eff), "\n"); !strings.Contains(got, "Pod/") {
			t.Errorf("%s: not refused: %s", name, got)
		}
	}
	// the labels that the workload controllers add pass
	pods = podsOf(t, copyObjects(base))
	l := pods[0].GetLabels()
	l["pod-template-hash"] = "5d8f9c"
	pods[0].SetLabels(l)
	l = pods[1].GetLabels()
	l["controller-revision-hash"], l["statefulset.kubernetes.io/pod-name"], l["apps.kubernetes.io/pod-index"] = "grist-doc-7b9", pods[1].GetName(), "0"
	pods[1].SetLabels(l)
	if got := EffectViolations(append(copyObjects(base), pods...), eff); len(got) != 0 {
		t.Errorf("the labels of the workload controllers are refused: %v", got)
	}
}

// TestGristEveryFreeKeyHasAReason (review C-3): the keys that the check reads and does not compare are named, each with why that is safe.
func TestGristEveryFreeKeyHasAReason(t *testing.T) {
	for k, why := range freeKeys {
		if len(why) < 20 {
			t.Errorf("%s: no reason", k)
		}
	}
}

// TestGristLiveExposureEqualsTheRender (review C3 of lsn-security): the Ingresses and Routes as the cluster holds them are the rendered ones, with the defaults of the API server and the annotation that
// OpenShift writes. An annotation, a path, a backend or a second Service that another writer adds, and a deleted /boot route, are refused.
func TestGristLiveExposureEqualsTheRender(t *testing.T) {
	exposure := func(objs []*unstructured.Unstructured) []*unstructured.Unstructured {
		var out []*unstructured.Unstructured
		for _, u := range objs {
			if k := u.GetKind(); k == "Ingress" || k == "Route" {
				out = append(out, u.DeepCopy())
			}
		}
		return out
	}
	check := func(p Params, rendered, live []*unstructured.Unstructured) string {
		e := Effect(p)
		e.Rendered = exposure(rendered)
		return strings.Join(exposureViolations(live, e), "\n")
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		base := objects(renderGrist(t, p, nil))
		live := exposure(base)
		for _, u := range live { // the defaults of the API server and what the cluster writes
			if u.GetKind() == "Route" {
				u.Object["spec"].(map[string]any)["to"].(map[string]any)["weight"] = int64(100)
				u.Object["spec"].(map[string]any)["wildcardPolicy"] = "None"
				u.SetAnnotations(map[string]string{"openshift.io/host.generated": "false"})
			} else {
				u.Object["spec"].(map[string]any)["ingressClassName"] = "default-class"
			}
		}
		if got := check(p, base, live); got != "" {
			t.Fatalf("openshift %v: the exposure as the cluster holds it is refused: %s", openshift, got)
		}
		kind := map[bool]string{true: "Route", false: "Ingress"}[openshift]
		first := func(l []*unstructured.Unstructured) *unstructured.Unstructured {
			for _, u := range l {
				if strings.HasSuffix(u.GetName(), "-home") {
					return u
				}
			}
			return l[0]
		}
		for name, edit := range map[string]func(l []*unstructured.Unstructured) []*unstructured.Unstructured{
			"a rewrite annotation": func(l []*unstructured.Unstructured) []*unstructured.Unstructured {
				first(l).SetAnnotations(map[string]string{"nginx.ingress.kubernetes.io/rewrite-target": "/boot", "haproxy.router.openshift.io/rewrite-target": "/boot"})
				return l
			},
			"another backend": func(l []*unstructured.Unstructured) []*unstructured.Unstructured {
				u := first(l)
				if kind == "Route" {
					u.Object["spec"].(map[string]any)["to"].(map[string]any)["name"] = "grist-deny"
				} else {
					rule := u.Object["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
					paths := rule["http"].(map[string]any)["paths"].([]any)
					paths[1].(map[string]any)["backend"] = map[string]any{"service": map[string]any{"name": "grist-home", "port": map[string]any{"name": "http"}}}
				}
				return l
			},
			"a second Service": func(l []*unstructured.Unstructured) []*unstructured.Unstructured {
				u := first(l)
				if kind == "Route" {
					u.Object["spec"].(map[string]any)["alternateBackends"] = []any{map[string]any{"kind": "Service", "name": "tenant", "weight": int64(50)}}
				} else {
					rule := u.Object["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
					paths := rule["http"].(map[string]any)["paths"].([]any)
					rule["http"].(map[string]any)["paths"] = append(paths, map[string]any{"path": "/api", "pathType": "Prefix",
						"backend": map[string]any{"service": map[string]any{"name": "tenant", "port": map[string]any{"number": int64(80)}}}})
				}
				return l
			},
			"the /boot exposure deleted": func(l []*unstructured.Unstructured) []*unstructured.Unstructured {
				if kind == "Ingress" {
					u := first(l)
					rule := u.Object["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
					rule["http"].(map[string]any)["paths"] = rule["http"].(map[string]any)["paths"].([]any)[:1]
					return l
				}
				var out []*unstructured.Unstructured
				for _, u := range l {
					if !strings.HasSuffix(u.GetName(), "-boot") {
						out = append(out, u)
					}
				}
				return out
			},
			"an exposure that the operator did not render": func(l []*unstructured.Unstructured) []*unstructured.Unstructured {
				extra := first(l).DeepCopy()
				extra.SetName("grist-extra")
				return append(l, extra)
			},
		} {
			got := check(p, base, edit(exposure(live)))
			if !strings.Contains(got, kind+"/") {
				t.Errorf("openshift %v, %s: not refused: %q", openshift, name, got)
			}
		}
	}
}

// TestGristAMapThatIsNotStringsFailsClosed: annotations or labels that do not read as a map of strings (GetAnnotations would give an empty map, and the check would see nothing) are refused, and a claim
// list whose entry is not an object does not panic.
func TestGristAMapThatIsNotStringsFailsClosed(t *testing.T) {
	p := testParams(false)
	base := objects(renderGrist(t, p, nil))
	pods := podsOf(t, copyObjects(base))
	pods[0].Object["metadata"].(map[string]any)["annotations"] = map[string]any{"k8s.v1.cni.cncf.io/networks": map[string]any{"x": "y"}}
	if got := strings.Join(EffectViolations(append(copyObjects(base), pods...), liveEffect(p, base)), "\n"); !strings.Contains(got, "not a map of strings") {
		t.Errorf("annotations that are not strings are accepted: %s", got)
	}
	objs := copyObjects(base)
	for _, u := range objs {
		if u.GetKind() == "Deployment" {
			u.Object["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"] = map[string]any{"a": int64(1)}
		}
		if u.GetKind() == kindStatefulSet {
			u.Object["spec"].(map[string]any)["volumeClaimTemplates"] = []any{"not an object"}
		}
	}
	if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "not a map of strings") || !strings.Contains(got, "volume claim") {
		t.Errorf("a template with annotations that are not strings, or a claim that is not an object, is accepted: %s", got)
	}
}
