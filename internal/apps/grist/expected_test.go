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

const marker = "marker-value-that-no-message-may-show"

// podOf returns the pod spec of a workload and a function that writes it back.
func podOf(t *testing.T, objs []*unstructured.Unstructured, kind string) (map[string]any, func(map[string]any)) {
	t.Helper()
	for _, u := range objs {
		if u.GetKind() == kind {
			spec, found, err := unstructured.NestedMap(u.Object, "spec", "template", "spec")
			if err != nil || !found {
				t.Fatalf("no pod spec in %s: %v", kind, err)
			}
			return spec, func(s map[string]any) {
				if err := unstructured.SetNestedMap(u.Object, s, "spec", "template", "spec"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	t.Fatalf("no %s", kind)
	return nil, nil
}

func firstContainer(spec map[string]any) map[string]any {
	return spec["containers"].([]any)[0].(map[string]any)
}

func envEntry(c map[string]any, name string) (map[string]any, int) {
	for i, e := range c["env"].([]any) {
		if m := e.(map[string]any); m["name"] == name {
			return m, i
		}
	}
	return nil, -1
}

func copyObjects(in []*unstructured.Unstructured) []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(in))
	for _, u := range in {
		out = append(out, u.DeepCopy())
	}
	return out
}

// TestGristEffectEqualsTheExpectedPods (review M1 and M3 of lsn-security): the pods are the set that the operator computes from the Params, not a list of what is forbidden. Each change
// of the rendered pods below, on the home servers and on the doc workers, on Kubernetes and OpenShift, is a refusal that names it and shows no value.
func TestGristEffectEqualsTheExpectedPods(t *testing.T) {
	type mutation struct {
		name  string
		kind  string // Deployment (home servers) or StatefulSet (doc workers)
		apply func(spec map[string]any, c map[string]any)
		want  string
	}
	setEnv := func(name string, entry map[string]any) func(map[string]any, map[string]any) {
		return func(_, c map[string]any) {
			_, i := envEntry(c, name)
			entry["name"] = name
			if i < 0 {
				c["env"] = append(c["env"].([]any), entry)
				return
			}
			c["env"].([]any)[i] = entry
		}
	}
	secretRef := func(secret, key string, optional bool) map[string]any {
		ref := map[string]any{"name": secret, "key": key}
		if optional {
			ref["optional"] = true
		}
		return map[string]any{"valueFrom": map[string]any{"secretKeyRef": ref}}
	}
	var mutations []mutation
	for _, kind := range []string{"Deployment", "StatefulSet"} {
		add := func(name string, apply func(spec, c map[string]any), want string) {
			mutations = append(mutations, mutation{kind + ": " + name, kind, apply, want})
		}
		add("NODE_OPTIONS added", setEnv("NODE_OPTIONS", map[string]any{"value": marker}), "NODE_OPTIONS")
		add("LD_PRELOAD added", setEnv("LD_PRELOAD", map[string]any{"value": marker}), "LD_PRELOAD")
		add("any webhook domain", setEnv("ALLOWED_WEBHOOK_DOMAINS", map[string]any{"value": "*"}), "ALLOWED_WEBHOOK_DOMAINS")
		add("another untrusted URL", setEnv("APP_UNTRUSTED_URL", map[string]any{"value": "https://" + marker}), "APP_UNTRUSTED_URL")
		add("another team site", setEnv("GRIST_SINGLE_ORG", map[string]any{"value": marker}), "GRIST_SINGLE_ORG")
		add("the boot key from the key of the session", setEnv(EnvBootKey, secretRef("grist-generated", KeySession, false)), EnvBootKey)
		add("the boot key optional", setEnv(EnvBootKey, secretRef("grist-generated", KeyBootKey, true)), EnvBootKey)
		add("the session secret from the key of the boot key", setEnv(EnvSessionSecret, secretRef("grist-generated", KeyBootKey, false)), EnvSessionSecret)
		add("the session secret from another Secret", setEnv(EnvSessionSecret, secretRef("tenant-secret", KeySession, false)), EnvSessionSecret)
		add("the cache URL as a literal", setEnv("REDIS_URL", map[string]any{"value": "redis://" + marker}), "REDIS_URL")
		add("the database password from another Secret", setEnv("TYPEORM_PASSWORD", secretRef("tenant-secret", "password", false)), "TYPEORM_PASSWORD")
		add("the bucket from another key", setEnv("GRIST_DOCS_MINIO_BUCKET", secretRef("grist-s3", "other", false)), "GRIST_DOCS_MINIO_BUCKET")
		add("the S3 endpoint changed", setEnv("GRIST_DOCS_MINIO_ENDPOINT", map[string]any{"value": marker}), "GRIST_DOCS_MINIO_ENDPOINT")
		add("a variable removed", func(_, c map[string]any) {
			_, i := envEntry(c, "GRIST_DOCS_MINIO_BUCKET")
			l := c["env"].([]any)
			c["env"] = append(l[:i:i], l[i+1:]...)
		}, "GRIST_DOCS_MINIO_BUCKET")
		add("another service account", func(s, _ map[string]any) { s["serviceAccountName"] = "default" }, "serviceAccountName")
		add("the token mounted", func(s, _ map[string]any) { s["automountServiceAccountToken"] = true }, "automountServiceAccountToken")
		add("the token left to the default", func(s, _ map[string]any) { delete(s, "automountServiceAccountToken") }, "automountServiceAccountToken")
		add("host network", func(s, _ map[string]any) { s["hostNetwork"] = true }, "hostNetwork")
		add("host PID", func(s, _ map[string]any) { s["hostPID"] = true }, "hostPID")
		add("host IPC", func(s, _ map[string]any) { s["hostIPC"] = true }, "hostIPC")
		add("a shared process namespace", func(s, _ map[string]any) { s["shareProcessNamespace"] = true }, "shareProcessNamespace")
		add("a host path volume", func(s, _ map[string]any) {
			s["volumes"] = append(listOf(s["volumes"]), map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}})
		}, "host")
		add("a volume of a Secret of the tenant", func(s, _ map[string]any) {
			s["volumes"] = append(listOf(s["volumes"]), map[string]any{"name": "tenant", "secret": map[string]any{"secretName": "tenant-secret"}})
		}, "tenant")
		add("a mount of a volume", func(_, c map[string]any) {
			c["volumeMounts"] = append(listOf(c["volumeMounts"]), map[string]any{"name": "persist", "mountPath": "/etc", "subPath": "x"})
		}, "persist")
		add("a lifecycle hook", func(_, c map[string]any) {
			c["lifecycle"] = map[string]any{"postStart": map[string]any{"exec": map[string]any{"command": []any{"sh", marker}}}}
		}, "lifecycle")
		add("an exec readiness probe", func(_, c map[string]any) {
			c["readinessProbe"] = map[string]any{"exec": map[string]any{"command": []any{"sh", marker}}}
		}, "readinessProbe")
		add("a TCP liveness probe", func(_, c map[string]any) {
			c["livenessProbe"] = map[string]any{"tcpSocket": map[string]any{"port": int64(8484)}}
		}, "livenessProbe")
		add("a privileged container", func(_, c map[string]any) {
			c["securityContext"].(map[string]any)["privileged"] = true
		}, "securityContext")
		add("no escalation guard", func(_, c map[string]any) { delete(c["securityContext"].(map[string]any), "allowPrivilegeEscalation") }, "securityContext")
		add("an added capability", func(_, c map[string]any) {
			c["securityContext"].(map[string]any)["capabilities"] = map[string]any{"add": []any{"SYS_ADMIN"}}
		}, "securityContext")
		add("a host port", func(_, c map[string]any) { c["ports"].([]any)[0].(map[string]any)["hostPort"] = int64(80) }, "hostPort")
		add("host aliases", func(s, _ map[string]any) {
			s["hostAliases"] = []any{map[string]any{"ip": "10.1.2.3", "hostnames": []any{"x"}}}
		}, "hostAliases")
		add("a runtime class", func(s, _ map[string]any) { s["runtimeClassName"] = "kata" }, "runtimeClassName")
		add("an init container", func(s, _ map[string]any) {
			s["initContainers"] = []any{map[string]any{"name": "init", "image": "registry.example.com/evil/i@sha256:" + strings.Repeat("e", 64)}}
		}, "init")
		add("a second container", func(s, _ map[string]any) {
			s["containers"] = append(s["containers"].([]any), map[string]any{"name": "side", "image": "registry.example.com/evil/s@sha256:" + strings.Repeat("d", 64)})
		}, "side")
		add("envFrom", func(_, c map[string]any) {
			c["envFrom"] = []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}}
		}, "envFrom")
		add("a command", func(_, c map[string]any) { c["command"] = []any{"sh", "-c", marker} }, "command")
		add("another pod user", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"runAsUser": int64(0), "supplementalGroups": []any{int64(0)}}
		}, "securityContext")
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil, false)
		base := objects(res)
		if got := EffectViolations(base, Effect(p)); len(got) != 0 {
			t.Fatalf("openshift %v: the pods as the operator renders them are refused: %v", openshift, got)
		}
		for _, m := range mutations {
			objs := copyObjects(base)
			spec, write := podOf(t, objs, m.kind)
			c := firstContainer(spec)
			m.apply(spec, c)
			write(spec)
			got := strings.Join(EffectViolations(objs, Effect(p)), "\n")
			if got == "" {
				t.Errorf("openshift %v, %s: no violation", openshift, m.name)
				continue
			}
			if !strings.Contains(got, m.want) {
				t.Errorf("openshift %v, %s: the violation does not name %q: %s", openshift, m.name, m.want, got)
			}
			if strings.Contains(got, marker) {
				t.Errorf("openshift %v, %s: a value is in a message: %s", openshift, m.name, got)
			}
		}
		// a workload that the operator did not render, and the missing ones
		objs := copyObjects(base)
		extra := objs[0].DeepCopy()
		for _, u := range objs {
			if u.GetKind() == "Deployment" {
				extra = u.DeepCopy()
			}
		}
		extra.SetName("grist-extra")
		if got := EffectViolations(append(objs, extra), Effect(p)); !strings.Contains(strings.Join(got, "\n"), "grist-extra") {
			t.Errorf("openshift %v: a workload that is not the operator's is not refused: %v", openshift, got)
		}
		var onlyHome []*unstructured.Unstructured
		for _, u := range base {
			if u.GetKind() != "StatefulSet" {
				onlyHome = append(onlyHome, u)
			}
		}
		if got := EffectViolations(onlyHome, Effect(p)); !strings.Contains(strings.Join(got, "\n"), "missing") {
			t.Errorf("openshift %v: a check that sees only the home servers passes: %v", openshift, got)
		}
	}
}

func listOf(v any) []any { l, _ := v.([]any); return l }
