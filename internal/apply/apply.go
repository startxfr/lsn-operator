/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package apply applies a render in its phases with server-side apply, keeps the
// inventory and prunes what a new render drops (ADR-0006, ADR-0013).
package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/render"
)

// FieldOwner is the server-side apply field manager of the operator.
const FieldOwner = "lsn-operator"

// AnnotationRenderHash holds the hash of the rendered Job, to recreate a Job only when
// its render changes.
const AnnotationRenderHash = "lasuite.startx.fr/render-hash"

var (
	jobKind         = schema.GroupKind{Group: "batch", Kind: "Job"}
	deploymentKind  = schema.GroupKind{Group: "apps", Kind: "Deployment"}
	statefulSetKind = schema.GroupKind{Group: "apps", Kind: "StatefulSet"}
	namespaceKind   = schema.GroupKind{Kind: "Namespace"}
)

// Applier applies renders for one kind of app.
type Applier struct {
	Client client.Client
	// Reader reads the Deployments and StatefulSets that were just applied, without the cache: the cache can still hold the object as it
	// was before the apply (an old generation, fully available), which would make a rollout that has not started look finished. It is
	// required: a nil Reader would fall back to the cache without anyone seeing it, so Apply refuses to run.
	Reader client.Reader
}

// ErrNoReader is what Apply answers when the Applier has no reader without cache.
var ErrNoReader = errors.New("the applier has no reader without cache for the state of the rollouts")

// Outcome of one Apply call. Apply is called again on every reconcile until Done.
type Outcome struct {
	// Phase is the phase the apply reached.
	Phase render.Phase
	// Done means every phase is applied, every Job of the render has succeeded and every
	// Deployment and StatefulSet is available.
	Done bool
	// Waiting says what the apply waits for, when it is not done.
	Waiting string
	// Failed names a Job that failed; the apply stops at its phase.
	Failed string
	// Inventory to store in the app status.
	Inventory []lasuitev1alpha1.InventoryEntry
	// Pruned lists the objects deleted because the render no longer has them.
	Pruned []lasuitev1alpha1.InventoryEntry
}

// Apply applies the objects of res in their phases, owned by owner. Within a phase, the
// objects of a lower weight are applied and waited for first. It stops at the first group
// that is not complete, and prunes the previous inventory once every phase is done.
func (a *Applier) Apply(ctx context.Context, owner client.Object, appLabel string, res *render.Result,
	previous []lasuitev1alpha1.InventoryEntry) (Outcome, error) {
	if a.Reader == nil {
		// Nothing was applied, and what the app owns is still what it owned: an empty inventory would be stored, and an object that a
		// later render drops would never be pruned.
		return Outcome{Inventory: previous}, ErrNoReader
	}
	out := Outcome{}
	applied := map[lasuitev1alpha1.InventoryEntry]bool{}
	// The objects come sorted by phase then weight. Each group of one phase and one weight
	// is applied, then waited for, before the next one starts.
	for _, group := range groups(res.Objects) {
		out.Phase = group[0].Phase
		var waiting []string
		for _, o := range group {
			wait, failed, err := a.applyObject(ctx, owner, o.Unstructured)
			if err != nil {
				// What was applied before the failure, and what the app owned, stay in the inventory: it is stored with the error.
				out.Inventory = merge(previous, applied)
				return out, err
			}
			applied[entry(o.Unstructured)] = true
			if failed != "" {
				out.Failed = failed
				out.Inventory = merge(previous, applied)
				return out, nil
			}
			if wait != "" {
				waiting = append(waiting, wait)
			}
		}
		if len(waiting) > 0 {
			out.Waiting = strings.Join(waiting, ", ")
			out.Inventory = merge(previous, applied)
			return out, nil
		}
	}
	out.Phase = render.PhasePost

	pruned, err := a.prune(ctx, appLabel, previous, applied)
	if err != nil {
		out.Inventory = merge(previous, applied)
		return out, err
	}
	out.Done = true
	out.Pruned = pruned
	out.Inventory = merge(nil, applied)
	return out, nil
}

// applyObject applies one object and says what to wait for. A Job is created once per
// render and never patched: its pod template is immutable.
func (a *Applier) applyObject(ctx context.Context, owner client.Object, u *unstructured.Unstructured) (wait, failed string, err error) {
	obj := u.DeepCopy()
	if err := controllerutil.SetControllerReference(owner, obj, a.Client.Scheme()); err != nil {
		return "", "", err
	}
	gk := obj.GroupVersionKind().GroupKind()
	name := gk.Kind + " " + obj.GetName()

	if gk == jobKind {
		return a.applyJob(ctx, obj, name)
	}
	if err := a.ssa(ctx, obj); err != nil {
		return "", "", fmt.Errorf("apply %s: %w", name, err)
	}
	switch gk {
	case deploymentKind:
		d := &appsv1.Deployment{}
		if err := a.Reader.Get(ctx, client.ObjectKeyFromObject(obj), d); err != nil {
			return "", "", err
		}
		if !deploymentAvailable(d) {
			return name, "", nil
		}
	case statefulSetKind:
		s := &appsv1.StatefulSet{}
		if err := a.Reader.Get(ctx, client.ObjectKeyFromObject(obj), s); err != nil {
			return "", "", err
		}
		if !statefulSetAvailable(s) {
			return name, "", nil
		}
	}
	return "", "", nil
}

// ssa applies obj with the operator field manager, taking over fields that another
// manager changed: that is how drift is corrected.
func (a *Applier) ssa(ctx context.Context, obj *unstructured.Unstructured) error {
	return a.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj),
		client.FieldOwner(FieldOwner), client.ForceOwnership)
}

func (a *Applier) applyJob(ctx context.Context, obj *unstructured.Unstructured, name string) (wait, failed string, err error) {
	// The operator keeps a finished Job, so that it does not run again while its render
	// is unchanged: the chart TTL would delete it.
	unstructured.RemoveNestedField(obj.Object, "spec", "ttlSecondsAfterFinished")
	hash, err := renderHash(obj)
	if err != nil {
		return "", "", err
	}
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations[AnnotationRenderHash] = hash
	obj.SetAnnotations(annotations)

	current := &batchv1.Job{}
	err = a.Client.Get(ctx, client.ObjectKeyFromObject(obj), current)
	switch {
	case apierrors.IsNotFound(err):
		if err := a.ssa(ctx, obj); err != nil {
			return "", "", fmt.Errorf("create %s: %w", name, err)
		}
		return name, "", nil
	case err != nil:
		return "", "", err
	}
	if current.DeletionTimestamp != nil {
		return name + " (being deleted)", "", nil
	}
	if current.Annotations[AnnotationRenderHash] != hash {
		// A new render: recreate the Job, as the charts ask Argo CD to do with
		// Replace=true,Force=true.
		if err := a.Client.Delete(ctx, current, client.PropagationPolicy("Background")); client.IgnoreNotFound(err) != nil {
			return "", "", fmt.Errorf("delete %s: %w", name, err)
		}
		return name + " (recreated)", "", nil
	}
	for _, c := range current.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete:
			return "", "", nil
		case batchv1.JobFailed:
			return "", fmt.Sprintf("%s: %s", name, c.Message), nil
		}
	}
	return name, "", nil
}

// prune deletes the objects of the previous inventory that the render no longer has. It
// only deletes an object that carries the label of this app, and never a namespace.
func (a *Applier) prune(ctx context.Context, appLabel string, previous []lasuitev1alpha1.InventoryEntry,
	applied map[lasuitev1alpha1.InventoryEntry]bool) ([]lasuitev1alpha1.InventoryEntry, error) {
	var pruned []lasuitev1alpha1.InventoryEntry
	for _, e := range previous {
		if applied[e] || (schema.GroupKind{Group: e.Group, Kind: e.Kind}) == namespaceKind {
			continue
		}
		mapping, err := a.Client.RESTMapper().RESTMapping(schema.GroupKind{Group: e.Group, Kind: e.Kind})
		if err != nil {
			// The kind is no longer served: nothing left to delete.
			continue
		}
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(mapping.GroupVersionKind)
		err = a.Client.Get(ctx, client.ObjectKey{Namespace: e.Namespace, Name: e.Name}, u)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return pruned, err
		}
		if u.GetLabels()[lasuitev1alpha1.LabelApp] != appLabel {
			continue
		}
		if err := a.Client.Delete(ctx, u, client.PropagationPolicy("Background")); client.IgnoreNotFound(err) != nil {
			return pruned, fmt.Errorf("prune %s %s: %w", e.Kind, e.Name, err)
		}
		pruned = append(pruned, e)
	}
	return pruned, nil
}

// groups splits objects sorted by phase and weight into runs of one phase and one weight.
func groups(objs []render.Object) [][]render.Object {
	var out [][]render.Object
	for i, o := range objs {
		if i == 0 || o.Phase != objs[i-1].Phase || o.Weight != objs[i-1].Weight {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], o)
	}
	return out
}

func entry(u *unstructured.Unstructured) lasuitev1alpha1.InventoryEntry {
	gvk := u.GroupVersionKind()
	return lasuitev1alpha1.InventoryEntry{Group: gvk.Group, Kind: gvk.Kind, Namespace: u.GetNamespace(), Name: u.GetName()}
}

// merge returns the previous inventory and the applied objects, sorted, without
// duplicates.
func merge(previous []lasuitev1alpha1.InventoryEntry, applied map[lasuitev1alpha1.InventoryEntry]bool) []lasuitev1alpha1.InventoryEntry {
	set := map[lasuitev1alpha1.InventoryEntry]bool{}
	for _, e := range previous {
		set[e] = true
	}
	for e := range applied {
		set[e] = true
	}
	out := make([]lasuitev1alpha1.InventoryEntry, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b lasuitev1alpha1.InventoryEntry) int {
		return strings.Compare(a.Group+"/"+a.Kind+"/"+a.Namespace+"/"+a.Name, b.Group+"/"+b.Kind+"/"+b.Namespace+"/"+b.Name)
	})
	return out
}

func renderHash(u *unstructured.Unstructured) (string, error) {
	data, err := json.Marshal(u.Object)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8]), nil
}

func deploymentAvailable(d *appsv1.Deployment) bool {
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	// The rollout is over: every pod is of the new revision (no old pod is left beside the new ones) and is available.
	return d.Status.ObservedGeneration >= d.Generation &&
		d.Status.UpdatedReplicas >= want && d.Status.Replicas <= d.Status.UpdatedReplicas && d.Status.AvailableReplicas >= want
}

func statefulSetAvailable(s *appsv1.StatefulSet) bool {
	want := int32(1)
	if s.Spec.Replicas != nil {
		want = *s.Spec.Replicas
	}
	return s.Status.ObservedGeneration >= s.Generation &&
		s.Status.UpdatedReplicas >= want && s.Status.Replicas <= s.Status.UpdatedReplicas && s.Status.AvailableReplicas >= want
}

// maxLabelValue is the longest label value Kubernetes accepts.
const maxLabelValue = 63

// AppLabelValue is the value of the lasuite.startx.fr/app label of the objects of one app:
// <kind>.<namespace>.<name>, shortened with a hash when longer than a label value may be.
func AppLabelValue(kind, namespace, name string) string {
	v := kind + "." + namespace + "." + name
	if len(v) <= maxLabelValue {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return v[:maxLabelValue-11] + "-" + hex.EncodeToString(sum[:])[:10]
}
