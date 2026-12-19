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
)

// TestGristPodFactsComeFromTheControllersOfThePods (reviews S-D, P1 and Q4 of lsn-security): a Pod is controlled, and of an older revision, only by what the objects of the cluster say, matched by UID: a ReplicaSet that
// was listed by the selector of the Deployment of the app and that this Deployment controls, a StatefulSet of the app with an ordinal below its replicas. The Pod's own owner reference and labels decide
// nothing: forged Pods, a ReplicaSet that nobody listed, a Deployment that is not rolling out and two ReplicaSets that claim the current revision all give a Pod that is controlled or not, and never "previous"
// when the rollout is not real.
func TestGristPodFactsComeFromTheControllersOfThePods(t *testing.T) {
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
	two := int32(2)
	deployment := func(rolling bool) *appsv1.Deployment {
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: app + "-home", Namespace: ns, UID: "d1", Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel},
			Annotations: map[string]string{revisionAnnotation: "2"}}, Spec: appsv1.DeploymentSpec{Replicas: &two, Selector: &metav1.LabelSelector{MatchLabels: selector}},
			Status: appsv1.DeploymentStatus{Replicas: 2, UpdatedReplicas: 2}}
		if rolling {
			d.Status = appsv1.DeploymentStatus{Replicas: 3, UpdatedReplicas: 1}
		}
		return d
	}
	rs := func(name, revision, hash string, uid types.UID, labels map[string]string) *appsv1.ReplicaSet {
		l := map[string]string{labelPodHash: hash}
		for k, v := range labels {
			l[k] = v
		}
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: uid, OwnerReferences: controlledBy("Deployment", app+"-home", "d1"), Labels: l,
			Annotations: map[string]string{revisionAnnotation: revision}}}
	}
	sts := func(update, current string) *appsv1.StatefulSet {
		return &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: app + "-doc", Namespace: ns, UID: "s1", Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel}},
			Spec: appsv1.StatefulSetSpec{Replicas: &two}, Status: appsv1.StatefulSetStatus{UpdateRevision: update, CurrentRevision: current, UpdatedReplicas: map[bool]int32{true: 2, false: 1}[update == current]}}
	}
	pod := func(name string, owner []metav1.OwnerReference, labels map[string]string) *corev1.Pod {
		l := map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app}
		for k, v := range labels {
			l[k] = v
		}
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, OwnerReferences: owner, Labels: l}}
	}
	run := func(objs ...runtime.Object) map[string][2]bool {
		cl := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
		r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: app, Namespace: ns}}
		live, facts, err := r.liveWorkloads(context.Background(), g, appLabel)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][2]bool{}
		for _, u := range live {
			if u.GetKind() == "Pod" {
				got[u.GetName()] = [2]bool{facts.controlled[u.GetName()], facts.previous[u.GetName()]}
			}
		}
		return got
	}
	check := func(name string, got map[string][2]bool, want map[string][2]bool) {
		t.Helper()
		for pod, w := range want {
			if g, seen := got[pod]; !seen || g != w {
				t.Errorf("%s, %s: [controlled previous] = %v (read %v), want %v", name, pod, g, seen, w)
			}
		}
	}
	rsOld, rsNew := rs(app+"-home-old", "1", "old", "r-old", selector), rs(app+"-home-new", "2", "new", "r-new", selector)
	homeOld := pod("home-old", controlledBy("ReplicaSet", rsOld.Name, "r-old"), map[string]string{labelPodHash: "old"})
	homeNew := pod("home-new", controlledBy("ReplicaSet", rsNew.Name, "r-new"), map[string]string{labelPodHash: "new"})
	docOld := pod(app+"-doc-0", controlledBy("StatefulSet", app+"-doc", "s1"), map[string]string{labelSetRevision: "doc-old"})
	docNew := pod(app+"-doc-1", controlledBy("StatefulSet", app+"-doc", "s1"), map[string]string{labelSetRevision: "doc-new"})

	// a rollout under way: the old Pods are of a previous revision, the new ones are not
	check("rolling", run(deployment(true), rsOld, rsNew, sts("doc-new", "doc-old"), homeOld, homeNew, docOld, docNew), map[string][2]bool{
		"home-old": {true, true}, "home-new": {true, false}, app + "-doc-0": {true, true}, app + "-doc-1": {true, false}})
	// no rollout under way: an old revision is not expected, every Pod is checked in full
	check("complete", run(deployment(false), rsOld, rsNew, sts("doc-new", "doc-new"), homeOld, homeNew, docOld, docNew), map[string][2]bool{
		"home-old": {true, false}, "home-new": {true, false}, app + "-doc-0": {true, false}, app + "-doc-1": {true, false}})
	// a Deployment that gave up
	given := deployment(true)
	given.Status.Conditions = []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded"}}
	check("deadline", run(given, rsOld, rsNew, homeOld, homeNew), map[string][2]bool{"home-old": {true, false}, "home-new": {true, false}})
	// two ReplicaSets that claim the current revision: the revision is unknown, nothing is previous
	rsTwin := rs(app+"-home-twin", "2", "twin", "r-twin", selector)
	check("two current", run(deployment(true), rsOld, rsNew, rsTwin, homeOld, homeNew), map[string][2]bool{"home-old": {true, false}, "home-new": {true, false}})

	// forged Pods
	noSuchRS := pod("forged-1", controlledBy("ReplicaSet", app+"-home-deadbeef", "r-none"), map[string]string{labelPodHash: "deadbeef"})
	wrongUID := pod("forged-2", controlledBy("ReplicaSet", rsOld.Name, "another-uid"), map[string]string{labelPodHash: "old"})
	wrongHash := pod("forged-3", controlledBy("ReplicaSet", rsOld.Name, "r-old"), map[string]string{labelPodHash: "new"})
	stsWrongUID := pod(app+"-doc-0-forged", controlledBy("StatefulSet", app+"-doc", "someone-elses"), map[string]string{labelSetRevision: "doc-old"})
	stsOrdinal := pod(app+"-doc-7", controlledBy("StatefulSet", app+"-doc", "s1"), map[string]string{labelSetRevision: "doc-old"})
	stsName := pod(app+"-doc-x", controlledBy("StatefulSet", app+"-doc", "s1"), map[string]string{labelSetRevision: "doc-old"})
	stsLeading := pod(app+"-doc-01", controlledBy("StatefulSet", app+"-doc", "s1"), map[string]string{labelSetRevision: "doc-old"})
	bare := pod("forged-4", nil, map[string]string{labelPodHash: "old", "statefulset.kubernetes.io/pod-name": app + "-doc-0"})
	check("forged", run(deployment(true), rsOld, rsNew, sts("doc-new", "doc-old"), noSuchRS, wrongUID, wrongHash, stsWrongUID, stsOrdinal, stsName, stsLeading, bare),
		map[string][2]bool{"forged-1": {false, false}, "forged-2": {false, false}, "forged-3": {false, false}, app + "-doc-0-forged": {false, false}, app + "-doc-7": {false, false},
			app + "-doc-x": {false, false}, app + "-doc-01": {false, false}, "forged-4": {false, false}})

	// a ReplicaSet that the Deployment does not list (its labels are not the selector's), named like the Deployment's, and one that carries a controller reference to another UID
	evil := rs(app+"-home-evil", "1", "evil", "r-evil", map[string]string{"app.kubernetes.io/name": "other"})
	delete(evil.Labels, "app.kubernetes.io/component")
	other := rs(app+"-home-other", "1", "other", "r-other", selector)
	other.OwnerReferences = controlledBy("Deployment", app+"-home", "not-the-deployment")
	podEvil := pod("forged-5", controlledBy("ReplicaSet", evil.Name, "r-evil"), map[string]string{labelPodHash: "evil"})
	podOther := pod("forged-6", controlledBy("ReplicaSet", other.Name, "r-other"), map[string]string{labelPodHash: "other"})
	check("not listed", run(deployment(true), rsOld, rsNew, evil, other, podEvil, podOther), map[string][2]bool{"forged-5": {false, false}, "forged-6": {false, false}})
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
	if _, _, err := r.liveWorkloads(context.Background(), g, "Grist.acme.grist"); err == nil {
		t.Error("the pods are read through the cache of the operator when no reader without a cache is given")
	}
}
