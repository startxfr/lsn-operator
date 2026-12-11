/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package rescan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/startxfr/lsn-operator/internal/release"
)

const backendYAML = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: docs-backend, namespace: acme}
spec:
  template:
    metadata:
      labels: {app.kubernetes.io/name: docs, app.kubernetes.io/component: backend}
      annotations: {checksum: x}
    spec:
      serviceAccountName: docs
      shareProcessNamespace: false
      securityContext: {runAsNonRoot: true}
      nodeSelector: {node-role.kubernetes.io/lasuite-prod: ""}
      initContainers:
      - {name: wait, image: busybox}
      containers:
      - name: docs
        image: quay.io/startx_lsn/docs-backend:1@sha256:00
        command: [gunicorn]
        args: [app]
        env: [{name: DB_HOST, value: pg}]
        ports: [{containerPort: 8000}]
        readinessProbe: {httpGet: {path: /, port: 8000}}
        livenessProbe: {httpGet: {path: /, port: 8000}}
        lifecycle: {preStop: {exec: {command: [sleep, "5"]}}}
        volumeMounts:
        - {name: jwt-keys, mountPath: /data/jwt}
        - {name: database-ca, mountPath: /etc/ca}
        - {name: media, mountPath: /data/media}
      - {name: sidecar, image: nginx}
      volumes:
      - {name: jwt-keys, secret: {secretName: docs-jwt-keys}}
      - {name: database-ca, configMap: {name: docs-database-ca}}
      - {name: media, persistentVolumeClaim: {claimName: docs-media}}
`

// TestCronJob checks that the re-scan pod is the main container of the backend with its
// image, settings and Secrets, and nothing that serves the web process or that the backend
// may hold: no init container, sidecar, probe, port, hook or persistent volume.
func TestCronJob(t *testing.T) {
	backend := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(backendYAML), &backend.Object); err != nil {
		t.Fatal(err)
	}
	before := backend.DeepCopy()
	cj, err := CronJob(backend, "docs", Commands[release.AppDocs])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(backend, before) {
		t.Error("the backend Deployment was changed")
	}
	if cj.GetName() != "docs-malware-rescan" || cj.GetNamespace() != "acme" {
		t.Errorf("name %s/%s", cj.GetNamespace(), cj.GetName())
	}
	spec := func(path ...string) any {
		v, _, _ := unstructured.NestedFieldNoCopy(cj.Object, append([]string{"spec"}, path...)...)
		return v
	}
	for path, want := range map[string]any{
		"schedule": Schedule, "concurrencyPolicy": "Forbid", "successfulJobsHistoryLimit": int64(1),
		"failedJobsHistoryLimit": int64(3), "startingDeadlineSeconds": int64(startingDeadlineSeconds),
	} {
		if got := spec(path); got != want {
			t.Errorf("spec.%s = %v, want %v", path, got, want)
		}
	}
	if spec("jobTemplate", "spec", "backoffLimit") != int64(0) ||
		spec("jobTemplate", "spec", "activeDeadlineSeconds") != int64(activeDeadlineSeconds) ||
		spec("jobTemplate", "spec", "ttlSecondsAfterFinished") != int64(ttlSecondsAfterFinished) {
		t.Errorf("job spec %v", spec("jobTemplate", "spec"))
	}
	pod := spec("jobTemplate", "spec", "template", "spec").(map[string]any)
	want := map[string]any{
		"serviceAccountName": "docs",
		"securityContext":    map[string]any{"runAsNonRoot": true},
		"nodeSelector":       map[string]any{"node-role.kubernetes.io/lasuite-prod": ""},
		"restartPolicy":      "Never",
		"containers": []any{map[string]any{
			"name":    "docs",
			"image":   "quay.io/startx_lsn/docs-backend:1@sha256:00",
			"env":     []any{map[string]any{"name": "DB_HOST", "value": "pg"}},
			"command": []any{"python", "manage.py", "rescan_unknown_attachments"},
			"volumeMounts": []any{
				map[string]any{"name": "jwt-keys", "mountPath": "/data/jwt"},
				map[string]any{"name": "database-ca", "mountPath": "/etc/ca"},
			},
		}},
		"volumes": []any{
			map[string]any{"name": "jwt-keys", "secret": map[string]any{"secretName": "docs-jwt-keys"}},
			map[string]any{"name": "database-ca", "configMap": map[string]any{"name": "docs-database-ca"}},
		},
	}
	if !reflect.DeepEqual(pod, want) {
		got, _ := yaml.Marshal(pod)
		t.Errorf("pod spec:\n%s", got)
	}
	labels, _, _ := unstructured.NestedStringMap(cj.Object, "spec", "jobTemplate", "spec", "template", "metadata", "labels")
	if labels["app.kubernetes.io/component"] != Component || labels["app.kubernetes.io/name"] != "docs" {
		t.Errorf("pod labels %v: a backend Service would select the re-scan pod", labels)
	}

	if _, err := CronJob(&unstructured.Unstructured{Object: map[string]any{"kind": "Deployment"}}, "docs",
		Commands[release.AppDocs]); err == nil {
		t.Error("a Deployment without a pod template gives a CronJob")
	}
}

// TestReleasesDeclareKnownCommands checks that every published release declares the
// capability only on an app whose command the operator knows. The image of the release
// must have that command: see the fork commit next to it in Commands.
func TestReleasesDeclareKnownCommands(t *testing.T) {
	files, err := filepath.Glob("../../../releases/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no release under releases/: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := release.Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for name, app := range r.Apps {
			if _, known := Commands[name]; app.Has(Capability) && !known {
				t.Errorf("%s: %s declares %s, but the operator knows no re-scan command for it", f, name, Capability)
			}
		}
	}
}
