/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package rescan builds the CronJob that analyses again, on a schedule, the files of an
// app that the file scanner left without a verdict (ADR-0020): the scanner was down
// longer than the retries. It runs a management command of the STARTX fork of the app,
// in a pod made from the pod template of the app backend.
package rescan

import (
	"fmt"
	"maps"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/startxfr/lsn-operator/internal/release"
)

// Capability is declared by a suite release on an app whose image has the re-scan
// command. An operator older than v0.9 ignores it, as any capability that it does not
// know.
const Capability = "malware-rescan"

// Commands are the re-scan commands of the STARTX forks, by app of the suite release.
// Declare the capability only in a release whose image has the command.
var Commands = map[string][]string{
	// lsn-docs fa199f182, docs-backend 6.1.1-startx.3: the attachments kept in their
	// processing status when the scan gave no verdict.
	release.AppDocs: {"python", "manage.py", "rescan_unknown_attachments"},
	// lsn-drive 44415a02, drive-backend 1.2.0-startx.4: the items left suspicious with the
	// error 9100 or 5000.
	release.AppDrive: {"python", "manage.py", "rescan_suspicious_items"},
}

// Settings of the CronJob (lsn-main, 2026-12-11).
const (
	// Schedule: every 20 minutes.
	Schedule = "*/20 * * * *"
	// A run may start up to 5 minutes late (an operator or node restart), never later.
	startingDeadlineSeconds = 300
	// A run that hangs is stopped before the next one is due.
	activeDeadlineSeconds = 900
	// A finished Job stays one day, for its logs, within the history limits.
	ttlSecondsAfterFinished = 86400
	// Component is the app.kubernetes.io/component label of the re-scan pods: not that
	// of the backend, so that no Service of the backend selects them.
	Component = "malware-rescan"
)

// Keys of the objects that the CronJob repeats.
const (
	keyMetadata = "metadata"
	keyLabels   = "labels"
	keySpec     = "spec"
)

// Name is the name of the CronJob of an app resource.
func Name(app string) string { return app + "-" + Component }

// BackendDeployment is the name of the backend Deployment that the CronJob copies: the
// charts of Docs and Drive name it <fullname>-backend, and the operator sets the full name
// to the name of the app resource.
func BackendDeployment(app string) string { return app + "-backend" }

// podKeys are the keys of the backend pod spec that the re-scan pod keeps: who it runs
// as and where. Init containers, sidecars and the web-only settings are dropped.
var podKeys = []string{"serviceAccountName", "automountServiceAccountToken", "securityContext",
	"imagePullSecrets", "nodeSelector", "tolerations", "affinity", "priorityClassName", "dnsConfig",
	"dnsPolicy", "hostAliases"}

// containerKeys are the keys of the main container that the re-scan container keeps:
// image, settings and Secrets. Ports, probes and lifecycle hooks serve the web process.
var containerKeys = []string{"name", "image", "imagePullPolicy", "env", "envFrom", "resources",
	"securityContext", "workingDir"}

// volumeSources are the volumes that the re-scan pod may mount: settings and Secrets,
// never a persistent volume, which the backend may hold ReadWriteOnce.
var volumeSources = []string{"secret", "configMap", "projected", "downwardAPI", "emptyDir"}

// CronJob builds the re-scan CronJob of the app resource name from its rendered backend
// Deployment, with the command of the app.
func CronJob(backend *unstructured.Unstructured, name string, command []string) (*unstructured.Unstructured, error) {
	tmpl, ok, err := unstructured.NestedMap(backend.Object, keySpec, "template")
	if err != nil || !ok {
		return nil, fmt.Errorf("the Deployment %s has no pod template", backend.GetName())
	}
	spec, _ := tmpl[keySpec].(map[string]any)
	containers, _ := spec["containers"].([]any)
	if len(containers) == 0 {
		return nil, fmt.Errorf("the Deployment %s has no container", backend.GetName())
	}
	main, ok := containers[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the Deployment %s has an invalid container", backend.GetName())
	}

	volumes := map[string]bool{}
	var keptVolumes []any
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		vm, _ := v.(map[string]any)
		for _, src := range volumeSources {
			if _, ok := vm[src]; ok {
				keptVolumes = append(keptVolumes, runtimeDeepCopy(vm))
				volumes[fmt.Sprint(vm["name"])] = true
				break
			}
		}
	}
	container := pick(main, containerKeys)
	var mounts []any
	ms, _ := main["volumeMounts"].([]any)
	for _, m := range ms {
		mm, _ := m.(map[string]any)
		if volumes[fmt.Sprint(mm["name"])] {
			mounts = append(mounts, runtimeDeepCopy(mm))
		}
	}
	if len(mounts) > 0 {
		container["volumeMounts"] = mounts
	}
	container["command"] = toAny(command)

	pod := pick(spec, podKeys)
	pod["containers"] = []any{container}
	pod["restartPolicy"] = "Never"
	if len(keptVolumes) > 0 {
		pod["volumes"] = keptVolumes
	}

	meta, _ := tmpl[keyMetadata].(map[string]any)
	labels := map[string]any{}
	if l, ok := meta[keyLabels].(map[string]any); ok {
		maps.Copy(labels, l)
	}
	labels["app.kubernetes.io/component"] = Component

	cj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "batch/v1",
		"kind":       "CronJob",
		keyMetadata: map[string]any{
			"name":      Name(name),
			"namespace": backend.GetNamespace(),
			keyLabels:   labels,
		},
		keySpec: map[string]any{
			"schedule":                   Schedule,
			"concurrencyPolicy":          "Forbid",
			"startingDeadlineSeconds":    int64(startingDeadlineSeconds),
			"successfulJobsHistoryLimit": int64(1),
			"failedJobsHistoryLimit":     int64(3),
			"jobTemplate": map[string]any{
				keyMetadata: map[string]any{keyLabels: maps.Clone(labels)},
				keySpec: map[string]any{
					"backoffLimit":            int64(0),
					"activeDeadlineSeconds":   int64(activeDeadlineSeconds),
					"ttlSecondsAfterFinished": int64(ttlSecondsAfterFinished),
					"template": map[string]any{
						keyMetadata: map[string]any{keyLabels: maps.Clone(labels)},
						keySpec:     pod,
					},
				},
			},
		},
	}}
	return cj, nil
}

// pick returns a deep copy of the given keys of m.
func pick(m map[string]any, keys []string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = runtimeDeepCopy(v)
		}
	}
	return out
}

func runtimeDeepCopy(v any) any {
	return (&unstructured.Unstructured{Object: map[string]any{"v": v}}).DeepCopy().Object["v"]
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}
