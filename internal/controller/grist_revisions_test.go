/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestGristPodFactsComeFromTheControllersOfThePods (reviews S-D, P1, Q4, Q5 and Q10 of lsn-security, design note v2 S4): which workload controls a Pod comes only from what the objects of the cluster say,
// matched by UID: a ReplicaSet that was listed by the selector of a rendered Deployment of the app and that this Deployment controls, a rendered StatefulSet of the app with an ordinal below its replicas.
// The Pod's own owner reference and labels decide nothing. The ReplicaSets tell more: one with an older template that still has replicas is a violation of its Deployment (a rollout in its bound allows
// it), and two with the current template, or one with the current template that the revision of the Deployment does not name, is a refusal once the Deployment observed its generation.
func TestGristPodFactsComeFromTheControllersOfThePods(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{appsv1.AddToScheme, corev1.AddToScheme, lasuitev1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const ns, app = "acme", "grist"
	appLabel := "Grist." + ns + "." + app
	homeKey, docKey := "Deployment/"+app+"-home", "StatefulSet/"+app+"-doc"
	rendered := map[string]bool{homeKey: true, docKey: true}
	selector := map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app, "app.kubernetes.io/component": "home"}
	yes := true
	controlledBy := func(kind, name string, uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: &yes}}
	}
	template := func(image string) corev1.PodTemplateSpec {
		return corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: selector}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "grist", Image: image}}}}
	}
	two := int32(2)
	deployment := func(rolling bool) *appsv1.Deployment {
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: app + "-home", Namespace: ns, UID: "d1", Generation: 3, Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel},
			Annotations: map[string]string{revisionAnnotation: "2"}}, Spec: appsv1.DeploymentSpec{Replicas: &two, Selector: &metav1.LabelSelector{MatchLabels: selector}, Template: template("new")},
			Status: appsv1.DeploymentStatus{ObservedGeneration: 3, Replicas: 2, UpdatedReplicas: 2}}
		if rolling {
			d.Status = appsv1.DeploymentStatus{ObservedGeneration: 3, Replicas: 3, UpdatedReplicas: 1}
		}
		return d
	}
	rs := func(name, revision, hash, image string, replicas int32, uid types.UID, labels map[string]string) *appsv1.ReplicaSet {
		l := map[string]string{labelPodHash: hash}
		for k, v := range labels {
			l[k] = v
		}
		tmpl := template(image)
		tmpl.Labels = map[string]string{labelPodHash: hash}
		for k, v := range selector {
			tmpl.Labels[k] = v
		}
		return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: uid, OwnerReferences: controlledBy("Deployment", app+"-home", "d1"), Labels: l,
			Annotations: map[string]string{revisionAnnotation: revision}}, Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Template: tmpl}}
	}
	sts := func(update, current string) *appsv1.StatefulSet {
		return &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: app + "-doc", Namespace: ns, UID: "s1", Generation: 1, Labels: map[string]string{lasuitev1alpha1.LabelApp: appLabel}},
			Spec: appsv1.StatefulSetSpec{Replicas: &two}, Status: appsv1.StatefulSetStatus{ObservedGeneration: 1, UpdateRevision: update, CurrentRevision: current,
				UpdatedReplicas: map[bool]int32{true: 2, false: 1}[update == current]}}
	}
	pod := func(name string, owner []metav1.OwnerReference, labels map[string]string) *corev1.Pod {
		l := map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": app}
		for k, v := range labels {
			l[k] = v
		}
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, OwnerReferences: owner, Labels: l}}
	}
	read := func(render map[string]bool, objs ...runtime.Object) (map[string]string, podFacts) {
		cl := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
		r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: app, Namespace: ns}}
		live, facts, err := r.liveWorkloads(context.Background(), g, appLabel, render)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, u := range live {
			if u.GetKind() == "Pod" {
				got[u.GetName()] = facts.workloads["Pod/"+u.GetName()]
			}
		}
		return got, facts
	}
	check := func(name string, got map[string]string, want map[string]string) {
		t.Helper()
		for pod, w := range want {
			if g, seen := got[pod]; !seen || g != w {
				t.Errorf("%s, %s: controlled by %q (read %v), want %q", name, pod, g, seen, w)
			}
		}
	}
	expect := func(name string, ok bool, got any) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %+v", name, got)
		}
	}
	rsOld, rsNew := rs(app+"-home-old", "1", "old", "old", 1, "r-old", selector), rs(app+"-home-new", "2", "new", "new", 2, "r-new", selector)
	homeOld := pod("home-old", controlledBy("ReplicaSet", rsOld.Name, "r-old"), map[string]string{labelPodHash: "old"})
	homeNew := pod("home-new", controlledBy("ReplicaSet", rsNew.Name, "r-new"), map[string]string{labelPodHash: "new"})
	doc0 := pod(app+"-doc-0", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	doc1 := pod(app+"-doc-1", controlledBy("StatefulSet", app+"-doc", "s1"), nil)

	// a rollout under way: every Pod is controlled, by its workload; the old ReplicaSet with replicas is a violation of the Deployment; both workloads are rolling
	got, facts := read(rendered, deployment(true), rsOld, rsNew, sts("doc-new", "doc-old"), homeOld, homeNew, doc0, doc1)
	check("rolling", got, map[string]string{"home-old": homeKey, "home-new": homeKey, app + "-doc-0": docKey, app + "-doc-1": docKey})
	if !facts.rolling[homeKey] || !facts.rolling[docKey] || facts.workloads["ReplicaSet/"+rsOld.Name] != homeKey || facts.workloads["ReplicaSet/"+rsNew.Name] != "" ||
		len(facts.anomalies.other) != 0 || len(facts.anomalies.transient) != 0 {
		t.Errorf("rolling: facts %+v", facts)
	}
	// complete: nothing rolls; the old ReplicaSet scaled to zero says nothing
	rsOldZero := rs(app+"-home-old", "1", "old", "old", 0, "r-old", selector)
	_, facts = read(rendered, deployment(false), rsOldZero, rsNew, sts("doc-new", "doc-new"))
	if facts.rolling[homeKey] || facts.rolling[docKey] || facts.workloads["ReplicaSet/"+rsOld.Name] != "" || len(facts.anomalies.other) != 0 {
		t.Errorf("complete: facts %+v", facts)
	}
	// a generation that the controllers have not observed yet is rolling (review Q10)
	unobserved, set := deployment(false), sts("doc-new", "doc-new")
	unobserved.Status.ObservedGeneration, set.Status.ObservedGeneration = 2, 0
	if _, facts = read(rendered, unobserved, set); !facts.rolling[homeKey] || !facts.rolling[docKey] {
		t.Errorf("unobserved generation: not rolling: %+v", facts.rolling)
	}
	// two ReplicaSets with the current template: a refusal once observed, a rollout fact before
	rsTwin := rs(app+"-home-twin", "2", "twin", "new", 1, "r-twin", selector)
	_, facts = read(rendered, deployment(true), rsNew, rsTwin)
	expect("two current", len(facts.anomalies.other) == 1, facts.anomalies)
	_, facts = read(rendered, unobserved, rsNew, rsTwin)
	expect("two current, generation not observed", len(facts.anomalies.other) == 0 && len(facts.anomalies.transient[homeKey]) == 1, facts.anomalies)
	// the ReplicaSet with the current template is not the revision that the Deployment names
	rsStale := rs(app+"-home-new", "1", "new", "new", 2, "r-new", selector)
	_, facts = read(rendered, deployment(false), rsStale)
	expect("current template, other revision", len(facts.anomalies.other) == 1, facts.anomalies)

	// forged Pods
	noSuchRS := pod("forged-1", controlledBy("ReplicaSet", app+"-home-deadbeef", "r-none"), map[string]string{labelPodHash: "deadbeef"})
	wrongUID := pod("forged-2", controlledBy("ReplicaSet", rsOld.Name, "another-uid"), map[string]string{labelPodHash: "old"})
	wrongHash := pod("forged-3", controlledBy("ReplicaSet", rsOld.Name, "r-old"), map[string]string{labelPodHash: "new"})
	stsWrongUID := pod(app+"-doc-0-forged", controlledBy("StatefulSet", app+"-doc", "someone-elses"), nil)
	stsOrdinal := pod(app+"-doc-7", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	stsName := pod(app+"-doc-x", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	stsLeading := pod(app+"-doc-01", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	bare := pod("forged-4", nil, map[string]string{labelPodHash: "old", "statefulset.kubernetes.io/pod-name": app + "-doc-0"})
	got, _ = read(rendered, deployment(true), rsOld, rsNew, sts("doc-new", "doc-old"), noSuchRS, wrongUID, wrongHash, stsWrongUID, stsOrdinal, stsName, stsLeading, bare)
	check("forged", got, map[string]string{"forged-1": "", "forged-2": "", "forged-3": "", app + "-doc-0-forged": "", app + "-doc-7": "", app + "-doc-x": "", app + "-doc-01": "", "forged-4": ""})

	// a ReplicaSet that the Deployment does not list (its labels are not the selector's), and one that carries a controller reference to another UID
	evil := rs(app+"-home-evil", "1", "evil", "evil", 1, "r-evil", map[string]string{"app.kubernetes.io/name": "other"})
	delete(evil.Labels, "app.kubernetes.io/component")
	other := rs(app+"-home-other", "1", "other", "other", 1, "r-other", selector)
	other.OwnerReferences = controlledBy("Deployment", app+"-home", "not-the-deployment")
	podEvil := pod("forged-5", controlledBy("ReplicaSet", evil.Name, "r-evil"), map[string]string{labelPodHash: "evil"})
	podOther := pod("forged-6", controlledBy("ReplicaSet", other.Name, "r-other"), map[string]string{labelPodHash: "other"})
	got, _ = read(rendered, deployment(true), rsOld, rsNew, evil, other, podEvil, podOther)
	check("not listed", got, map[string]string{"forged-5": "", "forged-6": ""})

	// workloads that the operator did not render: their ReplicaSets are not read, and nothing they hold is controlled
	got, facts = read(map[string]bool{}, deployment(true), rsOld, rsNew, sts("doc-new", "doc-old"), homeOld, doc0)
	check("not rendered", got, map[string]string{"home-old": "", app + "-doc-0": ""})
	expect("not rendered", len(facts.rolling) == 0 && len(facts.workloads) == 0, facts)

	// a StatefulSet scaled down: its Pod above the replicas that is terminating is still its Pod, checked in full; one that is not terminating is not its Pod (review S5)
	now := metav1.Now()
	leaving := pod(app+"-doc-2", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	leaving.DeletionTimestamp, leaving.Finalizers = &now, []string{"test/keep"}
	staying := pod(app+"-doc-3", controlledBy("StatefulSet", app+"-doc", "s1"), nil)
	got, _ = read(rendered, deployment(false), sts("doc-new", "doc-new"), leaving, staying)
	check("scale down", got, map[string]string{app + "-doc-2": docKey, app + "-doc-3": ""})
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
	if _, _, err := r.liveWorkloads(context.Background(), g, "Grist.acme.grist", map[string]bool{"Deployment/grist-home": true}); err == nil {
		t.Error("the pods are read through the cache of the operator when no reader without a cache is given")
	}
}

// futureReader serves lists as an API server newer than the vendored API would: each object carries a field that the Go types do not know.
type futureReader struct{ client.Reader }

func (futureReader) List(_ context.Context, list client.ObjectList, _ ...client.ListOption) error {
	l, ok := list.(*unstructured.UnstructuredList)
	if !ok {
		return errors.New("the live objects must be read as unstructured")
	}
	kind := strings.TrimSuffix(l.GetKind(), "List")
	if kind != "Pod" {
		return nil
	}
	l.Items = []unstructured.Unstructured{{Object: map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "grist-home-x", "namespace": "acme"},
		"spec":     map[string]any{"futurePodField": map[string]any{"x": "y"}, "containers": []any{map[string]any{"name": "grist", "futureContainerField": "z"}}}}}}
	return nil
}

// TestGristLiveObjectsKeepTheFieldsThatTheGoTypesDoNotKnow (review C-1 of lsn-security): the live objects are read as unstructured, so that a field that a newer API server holds and the vendored API
// does not know reaches the check of the keys that no rule lists, instead of being dropped by a decode.
func TestGristLiveObjectsKeepTheFieldsThatTheGoTypesDoNotKnow(t *testing.T) {
	r := &appReconciler{apiReader: futureReader{}, app: gristApp{enabled: true}}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	live, _, err := r.liveWorkloads(context.Background(), g, "Grist.acme.grist", map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 {
		t.Fatalf("%d objects read", len(live))
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(live[0].Object, "spec", "futurePodField"); !found {
		t.Error("a pod field that the Go types do not know was dropped")
	}
	c := live[0].Object["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if _, found := c["futureContainerField"]; !found {
		t.Error("a container field that the Go types do not know was dropped")
	}
}
