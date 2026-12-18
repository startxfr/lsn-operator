package apply

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/render"
)

// staleClient serves, for Deployments, the copy that it took before the last apply: what an informer cache that lags the API serves.
type staleClient struct {
	client.Client
	snap *appsv1.Deployment
}

func (c *staleClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if d, ok := obj.(*appsv1.Deployment); ok && c.snap != nil {
		c.snap.DeepCopyInto(d)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// The gate "the apps run with the new Secret" is only as good as this answer: a Deployment that was just changed (its pod template
// carries the new hash of the connections) is not available until its new pods are, whatever a cache that lags still says.
func TestARolloutThatHasNotStartedIsNeverAvailableWhateverTheCacheSays(t *testing.T) {
	ctx := context.Background()
	own := owner(t, "app-stale")
	res := &render.Result{Objects: []render.Object{object(t, render.PhaseMain, deployment)}}
	mustApply(t, &Applier{Client: k8sClient, Reader: k8sClient}, own, res, nil)
	setDeploymentAvailable(t, "web")
	snap := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "web"}, snap); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(deployment, "metadata: {labels: {app: web}}", "metadata: {labels: {app: web}, annotations: {hash: new}}", 1)
	res = &render.Result{Objects: []render.Object{object(t, render.PhaseMain, changed)}}

	stale := &staleClient{Client: k8sClient, snap: snap}
	out := mustApply(t, &Applier{Client: stale, Reader: k8sClient}, own, res, nil)
	if out.Done {
		t.Error("a rollout that has not started looks finished: the Deployment was read from the cache")
	}
	live := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "web"}, live); err != nil {
		t.Fatal(err)
	}
	if live.Generation <= snap.Generation || live.Status.ObservedGeneration >= live.Generation {
		t.Fatalf("the test does not test what it says: generation %d (before %d), observed %d", live.Generation, snap.Generation, live.Status.ObservedGeneration)
	}

}

// An applier with no reader without cache does not run: it would read the rollouts through the cache without anyone noticing.
func TestAnApplierWithNoReaderWithoutCacheDoesNotRun(t *testing.T) {
	own := owner(t, "app-noreader")
	res := &render.Result{Objects: []render.Object{object(t, render.PhaseMain, deployment)}}
	if _, err := (&Applier{Client: k8sClient}).Apply(context.Background(), own, appLabel, res, nil); !errors.Is(err, ErrNoReader) {
		t.Errorf("got %v, want ErrNoReader", err)
	}
}

const statefulSet = `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db}
spec:
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec: {containers: [{name: db, image: nginx}]}
`

// staleSets serves, for StatefulSets, the copy that it took before the last apply.
type staleSets struct {
	client.Client
	snap *appsv1.StatefulSet
}

func (c *staleSets) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if s, ok := obj.(*appsv1.StatefulSet); ok && c.snap != nil {
		c.snap.DeepCopyInto(s)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// The same holds for a StatefulSet: a pod template that was just changed is not rolled out because a cache still holds the old object.
func TestAStatefulSetThatHasNotStartedItsRolloutIsNeverAvailableWhateverTheCacheSays(t *testing.T) {
	ctx := context.Background()
	own := owner(t, "app-stale-sts")
	res := &render.Result{Objects: []render.Object{object(t, render.PhaseMain, statefulSet)}}
	mustApply(t, &Applier{Client: k8sClient, Reader: k8sClient}, own, res, nil)
	s := &appsv1.StatefulSet{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "db"}, s); err != nil {
		t.Fatal(err)
	}
	s.Status = appsv1.StatefulSetStatus{ObservedGeneration: s.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	if err := k8sClient.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	snap := &appsv1.StatefulSet{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "db"}, snap); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(statefulSet, "metadata: {labels: {app: db}}", "metadata: {labels: {app: db}, annotations: {hash: new}}", 1)
	res = &render.Result{Objects: []render.Object{object(t, render.PhaseMain, changed)}}

	if out := mustApply(t, &Applier{Client: &staleSets{Client: k8sClient, snap: snap}, Reader: k8sClient}, own, res, nil); out.Done {
		t.Error("a rollout of a StatefulSet that has not started looks finished: it was read from the cache")
	}
}

// An apply that fails keeps the inventory: it is stored with the error, and an object that a later render drops is pruned only if it is
// still in it.
func TestAnApplyThatFailsKeepsTheInventory(t *testing.T) {
	own := owner(t, "app-inventory")
	a := &Applier{Client: k8sClient, Reader: k8sClient}
	res := &render.Result{Objects: []render.Object{
		object(t, render.PhaseMain, configMap("inv-a", "one")), object(t, render.PhaseMain, configMap("inv-b", "one"))}}
	first := mustApply(t, a, own, res, nil)
	if len(first.Inventory) != 2 {
		t.Fatalf("the inventory after a good apply has %d entries, want 2", len(first.Inventory))
	}

	// A render with one good object and one that the API server refuses (a Deployment with no selector).
	broken := strings.Replace(deployment, "selector: {matchLabels: {app: web}}\n", "", 1)
	res = &render.Result{Objects: []render.Object{
		object(t, render.PhaseMain, configMap("inv-c", "one")), object(t, render.PhaseMain, broken)}}
	out, err := a.Apply(context.Background(), own, appLabel, res, first.Inventory)
	if err == nil {
		t.Fatal("a Deployment with no selector was applied")
	}
	for _, want := range first.Inventory {
		if !slices.Contains(out.Inventory, want) {
			t.Errorf("the inventory lost %v after a failed apply", want)
		}
	}

	// What the pass did apply before it failed is in the inventory (it exists), and what the API server refused is not (it does not).
	var applied, refused bool
	for _, e := range out.Inventory {
		applied = applied || e.Kind == "ConfigMap" && e.Name == "inv-c"
		refused = refused || e.Kind == "Deployment"
	}
	if !applied || refused {
		t.Errorf("the inventory after a failed apply: inv-c present %v, the refused Deployment present %v; want true and false: %v", applied, refused, out.Inventory)
	}

	// And with no reader: nothing is applied, and the inventory is what it was.
	out, err = (&Applier{Client: k8sClient}).Apply(context.Background(), own, appLabel, res, first.Inventory)
	if !errors.Is(err, ErrNoReader) || len(out.Inventory) != len(first.Inventory) {
		t.Errorf("with no reader: %v, %d entries; want ErrNoReader and %d", err, len(out.Inventory), len(first.Inventory))
	}
}
