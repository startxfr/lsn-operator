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
			// The ownerReference as RHBK 26.6.9 writes it (read on the SNO lab): no controller, no blockOwnerDeletion.
			ObjectMeta: metav1.ObjectMeta{Name: "dev-keycloak", Generation: 5, OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "k8s.keycloak.org/v2beta1", Kind: "Keycloak", Name: "dev-keycloak", UID: "kc-uid"}}},
			Spec: appsv1.StatefulSetSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "sidecar", Env: []corev1.EnvVar{{Name: "KC_HTTP_ENABLED", Value: "false"}}},
				{Name: "keycloak", Env: []corev1.EnvVar{{Name: "KC_HOSTNAME", Value: "auth"}, {Name: "KC_HTTP_ENABLED", Value: "false"}}},
			}}}},
			Status: appsv1.StatefulSetStatus{ObservedGeneration: 5, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 2,
				AvailableReplicas: 2, CurrentRevision: "dev-keycloak-new", UpdateRevision: "dev-keycloak-new"},
		}
	}
	if ok, why := KeycloakPodsServeNoHTTP(kc, closed()); !ok {
		t.Fatalf("a rolled-out StatefulSet with HTTP off, owned as RHBK writes it: %s", why)
	}
	for name, change := range map[string]func(*appsv1.StatefulSet){
		"the reference with controller set": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Controller = &yes },
		"another version of the group":      func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "k8s.keycloak.org/v2alpha1" },
		"another owner beside it, not controlling": func(s *appsv1.StatefulSet) {
			s.OwnerReferences = append(s.OwnerReferences, metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "x"})
		},
	} {
		s := closed()
		change(s)
		if ok, why := KeycloakPodsServeNoHTTP(kc, s); !ok {
			t.Errorf("%s: refused: %s", name, why)
		}
	}
	keycloakEnv := func(s *appsv1.StatefulSet) *corev1.EnvVar { return &s.Spec.Template.Spec.Containers[1].Env[1] }
	for name, change := range map[string]func(*appsv1.StatefulSet){
		"no owner":                        func(s *appsv1.StatefulSet) { s.OwnerReferences = nil },
		"another UID, same name and kind": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].UID = "other" },
		"the UID, another group":          func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "apps/v1" },
		"the UID, another kind":           func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Kind = "Deployment" },
		"the UID, another name":           func(s *appsv1.StatefulSet) { s.OwnerReferences[0].Name = "other-keycloak" },
		"the UID, a group that only starts the same": func(s *appsv1.StatefulSet) {
			s.OwnerReferences[0].APIVersion = "k8s.keycloak.org.example.com/v1"
		},
		"an apiVersion that does not parse": func(s *appsv1.StatefulSet) { s.OwnerReferences[0].APIVersion = "a/b/c" },
		"another controller beside it": func(s *appsv1.StatefulSet) {
			s.OwnerReferences = append(s.OwnerReferences, metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "x",
				UID: "x", Controller: &yes})
		},
		"HTTP on": func(s *appsv1.StatefulSet) { keycloakEnv(s).Value = "true" },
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
	// Two entries of the variable: the last one wins, as in the kubelet.
	twice := func(first, last string) *appsv1.StatefulSet {
		s := closed()
		c := &s.Spec.Template.Spec.Containers[1]
		c.Env = append(c.Env, corev1.EnvVar{Name: "KC_HTTP_ENABLED", Value: last})
		c.Env[1].Value = first
		return s
	}
	if ok, why := KeycloakPodsServeNoHTTP(kc, twice("true", "false")); !ok {
		t.Errorf("true then false: refused: %s", why)
	}
	if ok, _ := KeycloakPodsServeNoHTTP(kc, twice("false", "true")); ok {
		t.Error("false then true: taken as closed")
	}
	// One replica when the StatefulSet names none.
	s := closed()
	s.Spec.Replicas = nil
	s.Status.Replicas, s.Status.UpdatedReplicas, s.Status.ReadyReplicas, s.Status.AvailableReplicas = 1, 1, 1, 1
	if ok, why := KeycloakPodsServeNoHTTP(kc, s); !ok {
		t.Errorf("one replica by default: %s", why)
	}
}

// TestAKeycloakWithoutUIDOwnsNothing checks that a Keycloak resource that names no UID (never one of the API server) matches no
// ownerReference, an empty one included.
func TestAKeycloakWithoutUIDOwnsNothing(t *testing.T) {
	kc := &unstructured.Unstructured{Object: map[string]any{}}
	kc.SetName("dev-keycloak")
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
		APIVersion: "k8s.keycloak.org/v2beta1", Kind: "Keycloak", Name: "dev-keycloak"}}}}
	if ownedByKeycloak(sts, kc) {
		t.Error("owned by a resource with no UID")
	}
}
