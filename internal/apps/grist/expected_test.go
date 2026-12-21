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

func envIndex(c map[string]any, name string) int {
	for i, e := range c["env"].([]any) {
		if m := e.(map[string]any); m["name"] == name {
			return i
		}
	}
	return -1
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
			i := envIndex(c, name)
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
			i := envIndex(c, "GRIST_DOCS_MINIO_BUCKET")
			l := c["env"].([]any)
			c["env"] = append(l[:i:i], l[i+1:]...)
		}, "GRIST_DOCS_MINIO_BUCKET")
		add("another service account", func(s, _ map[string]any) { s["serviceAccountName"] = "default" }, "serviceAccountName")
		add("the token mounted", func(s, _ map[string]any) { s["automountServiceAccountToken"] = true }, "automountServiceAccountToken")
		add("the token left to the default", func(s, _ map[string]any) { delete(s, "automountServiceAccountToken") }, "automountServiceAccountToken")
		// The TLS of the database (T13): the mode and the CA are pins, the CA is mounted from the connection Secret in every pod, and nothing downgrades the connection.
		add("PGSSLMODE downgraded to disable", setEnv(EnvSSLMode, map[string]any{"value": "disable"}), EnvSSLMode)
		add("PGSSLMODE as require", setEnv(EnvSSLMode, map[string]any{"value": "require"}), EnvSSLMode)
		add("PGSSLMODE as no-verify", setEnv(EnvSSLMode, map[string]any{"value": "no-verify"}), EnvSSLMode)
		add("PGSSLMODE empty", setEnv(EnvSSLMode, map[string]any{"value": ""}), EnvSSLMode)
		add("PGSSLMODE from a Secret", setEnv(EnvSSLMode, secretRef("grist-db", "sslmode", false)), EnvSSLMode)
		add("PGSSLMODE removed", func(_, c map[string]any) {
			var env []any
			for _, e := range c["env"].([]any) {
				if e.(map[string]any)["name"] != EnvSSLMode {
					env = append(env, e)
				}
			}
			c["env"] = env
		}, EnvSSLMode)
		add("PGSSLROOTCERT another file", setEnv(EnvSSLRootCert, map[string]any{"value": "/tmp/" + marker}), EnvSSLRootCert)
		add("PGSSLROOTCERT removed", func(_, c map[string]any) {
			var env []any
			for _, e := range c["env"].([]any) {
				if e.(map[string]any)["name"] != EnvSSLRootCert {
					env = append(env, e)
				}
			}
			c["env"] = env
		}, EnvSSLRootCert)
		add("the CA of the database not mounted", func(sp, _ map[string]any) {
			var vols []any
			for _, v := range listOf(sp["volumes"]) {
				if v.(map[string]any)["name"] != "db-ca" {
					vols = append(vols, v)
				}
			}
			sp["volumes"] = vols
		}, "the volume of the CA of the database is missing")
		add("the CA of the database from another Secret", func(sp, _ map[string]any) {
			for _, v := range listOf(sp["volumes"]) {
				if vm := v.(map[string]any); vm["name"] == "db-ca" {
					vm["secret"].(map[string]any)["secretName"] = "tenant-secret"
				}
			}
		}, "db-ca")
		add("the CA of the database mounted elsewhere", func(_, c map[string]any) {
			for _, m := range listOf(c["volumeMounts"]) {
				if mm := m.(map[string]any); mm["name"] == "db-ca" {
					mm["mountPath"] = "/etc/" + marker
				}
			}
		}, "db-ca")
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
			s["hostAliases"] = []any{map[string]any{"ip": "192.0.2.1", "hostnames": []any{"x"}}}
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
		res := renderGrist(t, p, nil)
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

// TestGristWorkersHoldNoClientSecretNorToken (WP-0014, review S5): the doc workers hold no variable that reads the Secret of the OIDC client, mount no Secret, and have no token of the cluster, on
// Kubernetes and OpenShift, with and without a CA of Keycloak. Only the home servers hold the client. The test reads the pods as the chart renders them, and the expected set that the operator computes,
// and a chart that gives the workers the client secret fails it.
func TestGristWorkersHoldNoClientSecretNorToken(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		for _, ca := range []bool{false, true} {
			p := testParams(openshift)
			p.OIDC.CA = ca
			res := renderGrist(t, p, nil)
			oidc := p.Connections.OIDC.Name
			spec, _ := podOf(t, objects(res), "StatefulSet")
			if got, ok := spec["automountServiceAccountToken"].(bool); !ok || got {
				t.Errorf("openshift %v ca %v: the doc workers mount the token of the service account", openshift, ca)
			}
			c := firstContainer(spec)
			for _, e := range c["env"].([]any) {
				m := e.(map[string]any)
				name, _ := m["name"].(string)
				if strings.HasPrefix(name, "GRIST_OIDC_IDP_") || name == "NODE_EXTRA_CA_CERTS" {
					t.Errorf("openshift %v ca %v: a doc worker has %s", openshift, ca, name)
				}
				vf, _ := m["valueFrom"].(map[string]any)
				if ref, _ := vf["secretKeyRef"].(map[string]any); ref != nil && ref["name"] == oidc {
					t.Errorf("openshift %v ca %v: a doc worker reads the Secret of the client through %s", openshift, ca, name)
				}
			}
			for _, v := range listOf(spec["volumes"]) {
				vm, _ := v.(map[string]any)
				if vm["secret"] == nil {
					continue
				}
				// The one Secret that a doc worker mounts is the CA of the database: the ca.crt key of the database connection Secret, which it already reads for its credentials, never the client.
				sec, _ := vm["secret"].(map[string]any)
				items := listOf(sec["items"])
				if vm["name"] != "db-ca" || sec["secretName"] != p.Connections.Database.Name || len(items) != 1 || items[0].(map[string]any)["key"] != "ca.crt" {
					t.Errorf("openshift %v ca %v: a doc worker mounts a Secret that is not the CA of the database: %v", openshift, ca, vm)
				}
			}
			for _, secret := range Effect(p).Expect.SecretTargetsOf(roleDoc) {
				if secret == oidc {
					t.Errorf("openshift %v ca %v: the expected set of the doc workers reads the Secret of the client", openshift, ca)
				}
			}
			// the home servers do hold the client (the login is their job)
			home, _ := podOf(t, objects(res), "Deployment")
			if envIndex(firstContainer(home), "GRIST_OIDC_IDP_CLIENT_SECRET") < 0 {
				t.Errorf("openshift %v ca %v: the home servers lost the client secret", openshift, ca)
			}
			// a doc worker that is given the client secret is refused by the effect assertion
			objs := copyObjects(objects(res))
			wspec, write := podOf(t, objs, "StatefulSet")
			wc := firstContainer(wspec)
			wc["env"] = append(wc["env"].([]any), map[string]any{"name": "GRIST_OIDC_IDP_CLIENT_SECRET",
				"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": oidc, "key": "clientSecret"}}})
			write(wspec)
			if got := EffectViolations(objs, Effect(p)); !strings.Contains(strings.Join(got, "\n"), "GRIST_OIDC_IDP_CLIENT_SECRET") {
				t.Errorf("openshift %v ca %v: a doc worker with the client secret is not refused: %v", openshift, ca, got)
			}
		}
	}
}

// podsOf makes the Pods that the workloads would run, as a Pod of the cluster has them: the template of the workload, its labels, and what a cluster adds.
func podsOf(t *testing.T, objs []*unstructured.Unstructured) []*unstructured.Unstructured {
	t.Helper()
	var pods []*unstructured.Unstructured
	for _, kind := range []string{"Deployment", "StatefulSet"} {
		spec, _ := podOf(t, objs, kind)
		for _, u := range objs {
			if u.GetKind() != kind {
				continue
			}
			labels, _, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "labels")
			pod := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": u.GetName() + "-0"}}}
			pod.SetLabels(labels)
			if annotations, _, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "annotations"); len(annotations) > 0 {
				pod.SetAnnotations(annotations) // a Pod carries the annotations of its template: the connections hash is compared (review C-3)
			}
			pod.Object["spec"] = spec
			if kind == "StatefulSet" { // the claim of the StatefulSet is a volume of its pods
				spec["volumes"] = append(listOf(spec["volumes"]), map[string]any{"name": "persist", "persistentVolumeClaim": map[string]any{"claimName": "persist-" + u.GetName() + "-0"}})
			}
			pods = append(pods, pod)
		}
	}
	return pods
}

// TestGristPodsAsTheClusterHoldThemAreChecked (review S6): the Pods are read too, since an admission webhook or a person changes a pod after its workload said what it wanted. The pods of the
// workloads pass; an injected container, an init container, a volume, a variable, another service account or a token are refused, and a pod with no label of the app is not the operator's.
func TestGristPodsAsTheClusterHoldThemAreChecked(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		base := podsOf(t, copyObjects(objects(res)))
		if len(base) != 2 {
			t.Fatalf("%d pods made, want a home and a doc pod", len(base))
		}
		// the workloads and the pods together, as the live check reads them
		all := append(copyObjects(objects(res)), base...)
		if got := EffectViolations(all, Effect(p)); len(got) != 0 {
			t.Fatalf("openshift %v: the workloads and their pods are refused: %v", openshift, got)
		}
		for name, mutate := range map[string]func(pod map[string]any){
			"an injected container": func(s map[string]any) {
				s["containers"] = append(s["containers"].([]any), map[string]any{"name": "istio-proxy", "image": "registry.example.com/mesh/proxy@sha256:" + strings.Repeat("a", 64)})
			},
			"an init container": func(s map[string]any) {
				s["initContainers"] = []any{map[string]any{"name": "init-iptables", "image": "registry.example.com/mesh/init@sha256:" + strings.Repeat("a", 64)}}
			},
			"an ephemeral container": func(s map[string]any) {
				s["ephemeralContainers"] = []any{map[string]any{"name": "debugger", "image": "registry.example.com/debug/shell@sha256:" + strings.Repeat("a", 64)}}
			},
			"a volume of a host path": func(s map[string]any) {
				s["volumes"] = append(listOf(s["volumes"]), map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}})
			},
			"a token":                 func(s map[string]any) { s["automountServiceAccountToken"] = true },
			"host network":            func(s map[string]any) { s["hostNetwork"] = true },
			"another service account": func(s map[string]any) { s["serviceAccountName"] = "default" },
			"a variable": func(s map[string]any) {
				c := firstContainer(s)
				c["env"] = append(c["env"].([]any), map[string]any{"name": "LD_PRELOAD", "value": marker})
			},
		} {
			pods := podsOf(t, copyObjects(objects(res)))
			spec := pods[0].Object["spec"].(map[string]any)
			mutate(spec)
			got := strings.Join(EffectViolations(pods, Effect(p)), "\n")
			if got == "" {
				t.Errorf("openshift %v, %s: a pod that was changed after its workload is accepted", openshift, name)
			}
			if strings.Contains(got, marker) {
				t.Errorf("openshift %v, %s: a value is in a message", openshift, name)
			}
		}
		stray := podsOf(t, copyObjects(objects(res)))[0]
		stray.SetLabels(map[string]string{"app.kubernetes.io/component": "other"})
		if got := EffectViolations([]*unstructured.Unstructured{stray}, Effect(p)); !strings.Contains(strings.Join(got, "\n"), "did not render") {
			t.Errorf("openshift %v: a pod of the app that is not a home or a doc pod is accepted: %v", openshift, got)
		}
	}
}

// TestGristACheckThatSeesNoGristContainerIsARefusal (review S6): a check that read objects with no container of Grist saw nothing of what it guards.
func TestGristACheckThatSeesNoGristContainerIsARefusal(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, nil)
	objs := copyObjects(objects(res))
	for _, u := range objs {
		if k := u.GetKind(); k == "Deployment" || k == "StatefulSet" {
			spec, _ := podOf(t, []*unstructured.Unstructured{u}, k)
			firstContainer(spec)["image"] = "registry.example.com/team/other@sha256:" + strings.Repeat("c", 64)
			_ = unstructured.SetNestedMap(u.Object, spec, "spec", "template", "spec")
		}
	}
	if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "no container with the image of Grist") {
		t.Errorf("a check that saw no container of Grist passes: %s", got)
	}
}

// TestGristEffectRefusesADatabaseCAMountThatIsNotTheOperators (round 3, B5): in both roles, the CA of the database is mounted in the container, from the key ca.crt of the Secret that the operator names and
// from nothing else: a missing mount, the whole Secret and another key mounted as ca.crt are refused, and the message names the volume and shows no value.
func TestGristEffectRefusesADatabaseCAMountThatIsNotTheOperators(t *testing.T) {
	for name, mutate := range map[string]func(spec, c map[string]any){
		"the mount removed from the container": func(_, c map[string]any) {
			var mounts []any
			for _, m := range listOf(c["volumeMounts"]) {
				if m.(map[string]any)["name"] != "db-ca" {
					mounts = append(mounts, m)
				}
			}
			c["volumeMounts"] = mounts
		},
		"the whole Secret mounted as the CA": func(sp, _ map[string]any) {
			for _, v := range listOf(sp["volumes"]) {
				if vm := v.(map[string]any); vm["name"] == "db-ca" {
					delete(vm["secret"].(map[string]any), "items")
				}
			}
		},
		"another key mounted as ca.crt": func(sp, _ map[string]any) {
			for _, v := range listOf(sp["volumes"]) {
				if vm := v.(map[string]any); vm["name"] == "db-ca" {
					vm["secret"].(map[string]any)["items"].([]any)[0].(map[string]any)["key"] = "password"
				}
			}
		},
	} {
		for _, kind := range []string{"Deployment", "StatefulSet"} {
			for _, openshift := range []bool{false, true} {
				p := testParams(openshift)
				objs := copyObjects(objects(renderGrist(t, p, nil)))
				spec, write := podOf(t, objs, kind)
				mutate(spec, firstContainer(spec))
				write(spec)
				got := strings.Join(EffectViolations(objs, Effect(p)), "\n")
				if !strings.Contains(got, "db-ca") {
					t.Errorf("%s, %s, openshift %v: not refused as a db-ca violation: %q", name, kind, openshift, got)
				}
				if strings.Contains(got, marker) {
					t.Errorf("%s, %s, openshift %v: a value is in a message", name, kind, openshift)
				}
			}
		}
	}
}
