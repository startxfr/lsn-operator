/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package apply

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/render"
)

const (
	testNamespace = "default"
	appLabel      = "Docs.default.docs"
)

var k8sClient client.Client

func TestMain(m *testing.M) {
	env := &envtest.Environment{UseExistingCluster: noExistingCluster()}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if dirs, _ := filepath.Glob(filepath.Join("..", "..", "bin", "k8s", "*")); len(dirs) > 0 {
			env.BinaryAssetsDirectory = dirs[0]
		}
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start envtest:", err)
		os.Exit(1)
	}
	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// object decodes a YAML object, labelled for the test app as the render does.
func object(t *testing.T, phase render.Phase, doc string) render.Object {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
		t.Fatal(err)
	}
	u.SetNamespace(testNamespace)
	u.SetLabels(map[string]string{lasuitev1alpha1.LabelApp: appLabel})
	return render.Object{Unstructured: u, Phase: phase}
}

func job(name, command string) string {
	return fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s}
spec:
  ttlSecondsAfterFinished: 30
  template:
    spec:
      restartPolicy: Never
      containers: [{name: run, image: busybox, command: [sh, -c, %q]}]
`, name, command)
}

const deployment = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: web, image: nginx}]}
`

func configMap(name, value string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s}\ndata: {key: %s}\n", name, value)
}

// owner stands for the app resource: any object with a UID can own the applied objects.
func owner(t *testing.T, name string) client.Object {
	t.Helper()
	o := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}}
	if err := k8sClient.Create(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	return o
}

func setJobCondition(t *testing.T, name string, cond batchv1.JobConditionType, message string) {
	t.Helper()
	ctx := context.Background()
	j := &batchv1.Job{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, j); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	j.Status.StartTime = &now
	if cond == batchv1.JobComplete {
		j.Status.CompletionTime = &now
		j.Status.Succeeded = 1
		j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{
			Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastTransitionTime: now})
	} else {
		j.Status.Failed = 1
		j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{
			Type: batchv1.JobFailureTarget, Status: corev1.ConditionTrue, LastTransitionTime: now,
			Reason: "BackoffLimitExceeded", Message: message})
	}
	j.Status.Conditions = append(j.Status.Conditions, batchv1.JobCondition{
		Type: cond, Status: corev1.ConditionTrue, LastTransitionTime: now, Message: message,
		Reason: map[batchv1.JobConditionType]string{batchv1.JobComplete: "Completed", batchv1.JobFailed: "BackoffLimitExceeded"}[cond]})
	if err := k8sClient.Status().Update(ctx, j); err != nil {
		t.Fatal(err)
	}
}

func setDeploymentAvailable(t *testing.T, name string) {
	t.Helper()
	ctx := context.Background()
	d := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, d); err != nil {
		t.Fatal(err)
	}
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1,
		ReadyReplicas: 1, AvailableReplicas: 1}
	if err := k8sClient.Status().Update(ctx, d); err != nil {
		t.Fatal(err)
	}
}

func TestApplyPhasesDriftAndPrune(t *testing.T) {
	ctx := context.Background()
	a := &Applier{Client: k8sClient, Reader: k8sClient}
	own := owner(t, "app-phases")
	res := &render.Result{Objects: []render.Object{
		object(t, render.PhasePre, job("migrate", "migrate v1")),
		object(t, render.PhaseMain, configMap("settings", "v1")),
		object(t, render.PhaseMain, deployment),
	}}

	// pre: the Job is created and waited for.
	out := mustApply(t, a, own, res, nil)
	if out.Phase != render.PhasePre || out.Waiting != "Job migrate" || out.Done {
		t.Fatalf("first apply: %+v", out)
	}
	j := &batchv1.Job{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "migrate"}, j); err != nil {
		t.Fatal(err)
	}
	if j.Spec.TTLSecondsAfterFinished != nil || j.Annotations[AnnotationRenderHash] == "" ||
		len(j.OwnerReferences) != 1 || j.OwnerReferences[0].UID != own.GetUID() {
		t.Errorf("Job: ttl %v, annotations %v, owners %v", j.Spec.TTLSecondsAfterFinished, j.Annotations, j.OwnerReferences)
	}

	// main: the Deployment is waited for.
	setJobCondition(t, "migrate", batchv1.JobComplete, "")
	out = mustApply(t, a, own, res, nil)
	if out.Phase != render.PhaseMain || out.Waiting != "Deployment web" {
		t.Fatalf("second apply: %+v", out)
	}

	// done: inventory of the three objects.
	setDeploymentAvailable(t, "web")
	out = mustApply(t, a, own, res, nil)
	if !out.Done || len(out.Inventory) != 3 {
		t.Fatalf("third apply: %+v", out)
	}

	// drift: a change by another manager is reverted; the finished Job is not run again.
	cm := &corev1.ConfigMap{}
	key := client.ObjectKey{Namespace: testNamespace, Name: "settings"}
	if err := k8sClient.Get(ctx, key, cm); err != nil {
		t.Fatal(err)
	}
	cm.Data["key"] = "edited by hand"
	if err := k8sClient.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
	if out = mustApply(t, a, own, res, out.Inventory); !out.Done {
		t.Fatalf("drift apply: %+v", out)
	}
	if err := k8sClient.Get(ctx, key, cm); err != nil || cm.Data["key"] != "v1" {
		t.Errorf("drift not reverted: %v, %v", cm.Data, err)
	}

	// prune: a ConfigMap the render drops is deleted; one without the app label is kept.
	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "foreign", Namespace: testNamespace}}
	if err := k8sClient.Create(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	inventory := append(out.Inventory, lasuitev1alpha1.InventoryEntry{Kind: "ConfigMap", Namespace: testNamespace, Name: "foreign"})
	res.Objects = slicesWithout(res.Objects, "settings")
	if out = mustApply(t, a, own, res, inventory); !out.Done {
		t.Fatalf("prune apply: %+v", out)
	}
	if len(out.Pruned) != 1 || out.Pruned[0].Name != "settings" {
		t.Errorf("Pruned = %v", out.Pruned)
	}
	if err := k8sClient.Get(ctx, key, cm); !apierrors.IsNotFound(err) {
		t.Errorf("settings not pruned: %v", err)
	}
	if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), foreign); err != nil {
		t.Errorf("a ConfigMap without the app label was deleted: %v", err)
	}
	for _, e := range out.Inventory {
		if e.Name == "settings" || e.Name == "foreign" {
			t.Errorf("inventory still lists %v", e)
		}
	}
}

func TestApplyRecreatesAChangedJob(t *testing.T) {
	ctx := context.Background()
	a := &Applier{Client: k8sClient, Reader: k8sClient}
	own := owner(t, "app-jobs")
	key := client.ObjectKey{Namespace: testNamespace, Name: "init"}

	res := &render.Result{Objects: []render.Object{object(t, render.PhasePre, job("init", "init v1"))}}
	if _, err := a.Apply(ctx, own, appLabel, res, nil); err != nil {
		t.Fatal(err)
	}
	setJobCondition(t, "init", batchv1.JobComplete, "")
	first := &batchv1.Job{}
	if err := k8sClient.Get(ctx, key, first); err != nil {
		t.Fatal(err)
	}

	res = &render.Result{Objects: []render.Object{object(t, render.PhasePre, job("init", "init v2"))}}
	out, err := a.Apply(ctx, own, appLabel, res, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Waiting != "Job init (recreated)" {
		t.Fatalf("changed Job: %+v", out)
	}
	// envtest runs no garbage collector: the Job goes once its pods would be gone.
	j := &batchv1.Job{}
	switch err := k8sClient.Get(ctx, key, j); {
	case apierrors.IsNotFound(err):
	case err != nil:
		t.Fatal(err)
	case j.DeletionTimestamp == nil:
		t.Fatal("the changed Job was not deleted")
	default:
		j.Finalizers = nil
		if err := k8sClient.Update(ctx, j); client.IgnoreNotFound(err) != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Apply(ctx, own, appLabel, res, nil); err != nil {
		t.Fatal(err)
	}
	if err := k8sClient.Get(ctx, key, j); err != nil || j.UID == first.UID ||
		!strings.Contains(strings.Join(j.Spec.Template.Spec.Containers[0].Command, " "), "init v2") {
		t.Errorf("the Job was not recreated with the new render: %v", err)
	}

	setJobCondition(t, "init", batchv1.JobFailed, "BackoffLimitExceeded")
	out, err = a.Apply(ctx, own, appLabel, res, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Failed != "Job init: BackoffLimitExceeded" || out.Done {
		t.Errorf("failed Job: %+v", out)
	}
}

func mustApply(t *testing.T, a *Applier, own client.Object, res *render.Result,
	previous []lasuitev1alpha1.InventoryEntry) Outcome {
	t.Helper()
	out, err := a.Apply(context.Background(), own, appLabel, res, previous)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestApplyWaitsForEachWeight(t *testing.T) {
	ctx := context.Background()
	a := &Applier{Client: k8sClient, Reader: k8sClient}
	own := owner(t, "app-weights")
	keys := object(t, render.PhasePre, job("keys", "keys"))
	keys.Weight = -2
	res := &render.Result{Objects: []render.Object{keys, object(t, render.PhasePre, job("schema", "schema"))}}

	if out := mustApply(t, a, own, res, nil); out.Waiting != "Job keys" {
		t.Fatalf("first apply: %+v", out)
	}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "schema"}, &batchv1.Job{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the Job of weight 0 started before the one of weight -2 succeeded: %v", err)
	}
	setJobCondition(t, "keys", batchv1.JobComplete, "")
	if out := mustApply(t, a, own, res, nil); out.Waiting != "Job schema" {
		t.Fatalf("second apply: %+v", out)
	}
}

func slicesWithout(objs []render.Object, name string) []render.Object {
	var out []render.Object
	for _, o := range objs {
		if o.GetName() != name {
			out = append(out, o)
		}
	}
	return out
}

// TestARolloutIsOverOnlyWhenNoOldPodIsLeft checks what Available means for a Deployment and a StatefulSet: every pod is of the new
// revision and is available, and no old pod is left beside them. A rollout that is stuck, or that has not finished, is not
// available, so that nothing which reads Available (such as the closure of the HTTP port of Keycloak) takes it for done.
func TestARolloutIsOverOnlyWhenNoOldPodIsLeft(t *testing.T) {
	three := int32(3)
	for name, tc := range map[string]struct {
		generation, observed                    int64
		replicas, updated, available, remaining int32
		want                                    bool
	}{
		"finished":                       {1, 1, 3, 3, 3, 3, true},
		"an old pod is still there":      {1, 1, 3, 3, 3, 4, false},
		"a new pod is not available yet": {1, 1, 3, 3, 2, 3, false},
		"pods that are not new":          {1, 1, 3, 2, 3, 3, false},
		"a spec that was not observed":   {2, 1, 3, 3, 3, 3, false},
		"a stuck rollout, with surge":    {1, 1, 3, 1, 3, 4, false},
	} {
		d := &appsv1.Deployment{Spec: appsv1.DeploymentSpec{Replicas: &three}}
		d.Generation = tc.generation
		d.Status = appsv1.DeploymentStatus{ObservedGeneration: tc.observed, Replicas: tc.remaining, UpdatedReplicas: tc.updated,
			AvailableReplicas: tc.available}
		if got := deploymentAvailable(d); got != tc.want {
			t.Errorf("Deployment, %s: %v, want %v", name, got, tc.want)
		}
		s := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Replicas: &three}}
		s.Generation = tc.generation
		s.Status = appsv1.StatefulSetStatus{ObservedGeneration: tc.observed, Replicas: tc.remaining, UpdatedReplicas: tc.updated,
			AvailableReplicas: tc.available}
		if got := statefulSetAvailable(s); got != tc.want {
			t.Errorf("StatefulSet, %s: %v, want %v", name, got, tc.want)
		}
	}
}

// noExistingCluster is UseExistingCluster false: envtest starts its own API server even when USE_EXISTING_CLUSTER is set, which alone
// would aim these specs at the cluster of the current kube context (S9 of lsn-main's verdict on 9caaabfb).
func noExistingCluster() *bool {
	no := false
	return &no
}
