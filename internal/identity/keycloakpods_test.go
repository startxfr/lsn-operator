/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet checks the fix of G1 (v0.11.0-rc.1 gate): the pods of Keycloak are closed to HTTP
// only when the StatefulSet of that Keycloak resource has rolled out a template with HTTP off; every other state keeps the warning.
func TestKeycloakPodsServeNoHTTPMeasuresTheStatefulSet(t *testing.T) {
	kc := &unstructured.Unstructured{Object: map[string]any{}}
	kc.SetAPIVersion(KeycloakAPIVersion)
	kc.SetKind("Keycloak")
	kc.SetName("dev-keycloak")
	kc.SetUID(types.UID("kc-uid"))
	yes := true
	closed := func() *appsv1.StatefulSet {
		replicas := int32(2)
		return &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Name: "dev-keycloak", Generation: 5, OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "k8s.keycloak.org/v2alpha1", Kind: "Keycloak", Name: "dev-keycloak", UID: "kc-uid", Controller: &yes}}},
			Spec: appsv1.StatefulSetSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "sidecar", Env: []corev1.EnvVar{{Name: "KC_HTTP_ENABLED", Value: "false"}}},
				{Name: "keycloak", Env: []corev1.EnvVar{{Name: "KC_HOSTNAME", Value: "auth"}, {Name: "KC_HTTP_ENABLED", Value: "false"}}},
			}}}},
			Status: appsv1.StatefulSetStatus{ObservedGeneration: 5, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2,
				AvailableReplicas: 2, CurrentRevision: "dev-keycloak-new", UpdateRevision: "dev-keycloak-new"},
		}
	}
	if ok, why := KeycloakPodsServeNoHTTP(kc, closed()); !ok {
		t.Fatalf("a rolled-out StatefulSet with HTTP off: %s", why)
	}
	keycloakEnv := func(s *appsv1.StatefulSet) *corev1.EnvVar { return &s.Spec.Template.Spec.Containers[1].Env[1] }
	for name, change := range map[string]func(*appsv1.StatefulSet){
		"no controller":                func(s *appsv1.StatefulSet) { s.OwnerReferences = nil },
		"an owner, not the controller": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Controller = nil },
		"another Keycloak":             func(s *appsv1.StatefulSet) { s.OwnerReferences[0].UID = "other" },
		"another kind":                 func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Kind = "Deployment" },
		"another group":                func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "example.com/v1" },
		"HTTP on":                      func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "true" },
		"HTTP from a reference": func(s *appsv1.StatefulSet) {
			// The API server refuses value and valueFrom together; the function does not rely on it.
			keycloakEnv(s).ValueFrom = &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}
		},
		"no HTTP variable": func(s *appsv1.StatefulSet) {
			s.Spec.Template.Spec.Containers[1].Env = s.Spec.Template.Spec.Containers[1].Env[:1]
		},
		"no Keycloak container":           func(s *appsv1.StatefulSet) { s.Spec.Template.Spec.Containers[1].Name = "other" },
		"status of the generation before": func(s *appsv1.StatefulSet) { s.Status.ObservedGeneration = 4 },
		"a replica missing":               func(s *appsv1.StatefulSet) { s.Status.Replicas = 1 },
		"a replica not updated":           func(s *appsv1.StatefulSet) { s.Status.UpdatedReplicas = 1 },
		"a replica not ready":             func(s *appsv1.StatefulSet) { s.Status.ReadyReplicas = 1 },
		"a replica not available":         func(s *appsv1.StatefulSet) { s.Status.AvailableReplicas = 1 },
		"the old revision runs":           func(s *appsv1.StatefulSet) { s.Status.CurrentRevision = "dev-keycloak-old" },
		"no update revision":              func(s *appsv1.StatefulSet) { s.Status.CurrentRevision, s.Status.UpdateRevision = "", "" },
	} {
		s := closed()
		change(s)
		if ok, _ := KeycloakPodsServeNoHTTP(kc, s); ok {
			t.Errorf("%s: taken as closed", name)
		}
	}
	// One replica when the StatefulSet names none.
	s := closed()
	s.Spec.Replicas = nil
	s.Status.Replicas, s.Status.UpdatedReplicas, s.Status.ReadyReplicas, s.Status.AvailableReplicas = 1, 1, 1, 1
	if ok, why := KeycloakPodsServeNoHTTP(kc, s); !ok {
		t.Errorf("one replica by default: %s", why)
	}
}
