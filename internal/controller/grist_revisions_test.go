/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
)

// TestGristLivePodsOfAnOlderRevisionAreMarkedByTheOperator (review S-D of lsn-security): the Pods that a rollout has not replaced yet are marked on the operator's copy, from the current ReplicaSet of the Deployment and
// the update revision of the StatefulSet. A Pod that no workload of the app controls, a workload with no known revision, and a Pod that carries the marker itself are all checked in full.
func TestGristLivePodsOfAnOlderRevisionAreMarkedByTheOperator(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{appsv1.AddToScheme, corev1.AddToScheme, lasuitev1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const ns, app = "acme", "grist"
	appLabel := "Grist." + ns + "." + app
	selector := map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app, "app.kubernetes.io/component": "home"}
	yes := true
	controlledBy := func(kind, name string, uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: &yes}}
	}
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: app + "-home", Namespace: ns, UID: "d1", Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel},
		Annotations: map[string]string{revisionAnnotation: "2"}}, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: selector}}}
	rs := func(name, revision, hash string) *appsv1.ReplicaSet {
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, OwnerReferences: controlledBy("Deployment", deployment.Name, "d1"),
			Labels:      map[string]string{labelPodHash: hash, "app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app, "app.kubernetes.io/component": "home"},
			Annotations: map[string]string{revisionAnnotation: revision}}}
	}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: app + "-doc", Namespace: ns, UID: "s1", Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel}},
		Status: appsv1.StatefulSetStatus{UpdateRevision: "doc-new"}}
	pod := func(name string, owner []metav1.OwnerReference, labels map[string]string, annotations map[string]string) *corev1.Pod {
		l := map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app}
		for k, v := range labels {
			l[k] = v
		}
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, OwnerReferences: owner, Labels: l, Annotations: annotations}}
	}
	forged := map[string]string{c.AnnotationPreviousRevision: "true"}
	objs := []runtime.Object{deployment, rs(deployment.Name+"-old", "1", "old"), rs(deployment.Name+"-new", "2", "new"), sts,
		pod("home-old", controlledBy("ReplicaSet", deployment.Name+"-old", "r1"), map[string]string{labelPodHash: "old"}, nil),
		pod("home-new", controlledBy("ReplicaSet", deployment.Name+"-new", "r2"), map[string]string{labelPodHash: "new"}, forged),
		pod("doc-old", controlledBy("StatefulSet", sts.Name, "s1"), map[string]string{labelSetRevision: "doc-old"}, nil),
		pod("doc-new", controlledBy("StatefulSet", sts.Name, "s1"), map[string]string{labelSetRevision: "doc-new"}, nil),
		pod("stray", nil, map[string]string{labelPodHash: "old"}, forged),
		pod("claims-another-owner", controlledBy("ReplicaSet", "something-else-old", "x"), map[string]string{labelPodHash: "old"}, nil),
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
	r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: app, Namespace: ns}}
	live, err := r.liveWorkloads(context.Background(), g, appLabel)
	if err != nil {
		t.Fatal(err)
	}
	marked := map[string]bool{}
	for _, u := range live {
		if u.GetKind() == "Pod" {
			marked[u.GetName()] = u.GetAnnotations()[c.AnnotationPreviousRevision] == "true"
		}
	}
	want := map[string]bool{"home-old": true, "home-new": false, "doc-old": true, "doc-new": false, "stray": false, "claims-another-owner": false}
	for name, w := range want {
		if got, seen := marked[name]; !seen || got != w {
			t.Errorf("%s: marked %v (read %v), want %v", name, got, seen, w)
		}
	}

	// A Deployment whose current ReplicaSet cannot be told: its Pods are checked in full.
	noRevision := deployment.DeepCopy()
	noRevision.Annotations = nil
	cl2 := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(append(objs[1:], noRevision)...).Build()
	r2 := &appReconciler{Client: cl2, apiReader: cl2, app: gristApp{enabled: true}}
	live, err = r2.liveWorkloads(context.Background(), g, appLabel)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range live {
		if u.GetKind() == "Pod" && u.GetName() == "home-old" && u.GetAnnotations()[c.AnnotationPreviousRevision] == "true" {
			t.Error("a Pod of a Deployment with no known revision is taken for a previous revision")
		}
	}
}

// TestGristReadsPodsAndReplicaSetsWithListOnly (review S-G of lsn-security): the pods and the ReplicaSets are read by one namespaced list through the reader without a cache, so the role of the operator holds
// list on both and no get or watch (a cache would watch them). Without that reader the check refuses to run: it never falls back to a cache that the role does not allow.
func TestGristReadsPodsAndReplicaSetsWithListOnly(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var role struct {
		Rules []struct {
			APIGroups []string `json:"apiGroups"`
			Resources []string `json:"resources"`
			Verbs     []string `json:"verbs"`
		} `json:"rules"`
	}
	if err := yaml.Unmarshal(data, &role); err != nil {
		t.Fatal(err)
	}
	seen := map[string][]string{}
	for _, rule := range role.Rules {
		for _, res := range rule.Resources {
			if res == "pods" || res == "replicasets" {
				seen[res] = append(seen[res], rule.Verbs...)
			}
		}
	}
	for _, res := range []string{"pods", "replicasets"} {
		if len(seen[res]) != 1 || seen[res][0] != "list" {
			t.Errorf("the role holds %v on %s, want list only", seen[res], res)
		}
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), app: gristApp{enabled: true}}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	if _, err := r.liveWorkloads(context.Background(), g, "Grist.acme.grist"); err == nil {
		t.Error("the pods are read through the cache of the operator when no reader without a cache is given")
	}
}
