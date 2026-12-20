/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Reviewer A, round 10 (threat model). Offline: the field manager of apimachinery (the code that the API server runs on every write of a custom
// resource) applied to a stored Equal Grist, to measure the size of the object as etcd would store it after the withdrawal write.

import (
	"encoding/json"
	"os"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/kube-openapi/pkg/validation/spec"
	sigsyaml "sigs.k8s.io/yaml"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/managedfields"
	"sigs.k8s.io/structured-merge-diff/v6/fieldpath"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

type ra10Conv struct{}

func (ra10Conv) Convert(in, out, _ any) error {
	return runtime.DefaultUnstructuredConverter.FromUnstructured(in.(*unstructured.Unstructured).Object, out)
}
func (ra10Conv) ConvertToVersion(in runtime.Object, _ runtime.GroupVersioner) (runtime.Object, error) {
	return in, nil
}
func (ra10Conv) ConvertFieldLabel(_ schema.GroupVersionKind, l, v string) (string, string, error) {
	return l, v, nil
}

type ra10Def struct{}

func (ra10Def) Default(runtime.Object) {}

type ra10Creater struct{}

func (ra10Creater) New(gvk schema.GroupVersionKind) (runtime.Object, error) {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	return u, nil
}

func ra10FM(t *testing.T, sub string, reset string) *managedfields.FieldManager {
	t.Helper()
	gvk := lasuitev1alpha1.GroupVersion.WithKind("Grist")
	rf := map[fieldpath.APIVersion]fieldpath.Filter{}
	set := fieldpath.NewSet()
	for _, p := range []string{reset} {
		set.Insert(fieldpath.MakePathOrDie(p))
	}
	if sub == "status" {
		set.Insert(fieldpath.MakePathOrDie("metadata"))
	}
	rf[fieldpath.APIVersion(gvk.GroupVersion().String())] = fieldpath.NewExcludeSetFilter(set)
	fm, err := managedfields.NewDefaultCRDFieldManager(managedfields.NewDeducedTypeConverter(), ra10Conv{}, ra10Def{}, ra10Creater{}, gvk, gvk.GroupVersion(), sub, rf)
	if err != nil {
		t.Fatal(err)
	}
	return fm
}

func ra10U(t *testing.T, obj runtime.Object) *unstructured.Unstructured {
	t.Helper()
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{Object: m}
	u.SetGroupVersionKind(lasuitev1alpha1.GroupVersion.WithKind("Grist"))
	return u
}

func ra10Len(t *testing.T, u *unstructured.Unstructured) int {
	t.Helper()
	b, err := json.Marshal(u.Object)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// statusWrite is what the API server does on a write of /status of a custom resource: the field manager on the patched object, then the status
// strategy (the stored metadata and spec, the managedFields of the field manager, the status of the request).
func ra10StatusWrite(t *testing.T, fm *managedfields.FieldManager, live *unstructured.Unstructured, status map[string]any) *unstructured.Unstructured {
	const manager = "manager" // the field manager of the operator in these tests
	t.Helper()
	patched := live.DeepCopy()
	patched.Object["status"] = status
	out, err := fm.Update(live, patched, manager)
	if err != nil {
		t.Fatal(err)
	}
	res := live.DeepCopy()
	res.SetManagedFields(out.(*unstructured.Unstructured).GetManagedFields())
	res.Object["status"] = status
	return res
}

// teamWrite is a write of the main resource by the team: spec and metadata (annotations, managedFields) as the team sends them, the status as stored.
func ra10TeamWrite(t *testing.T, fm *managedfields.FieldManager, live, sent *unstructured.Unstructured) *unstructured.Unstructured {
	t.Helper()
	sent = sent.DeepCopy()
	sent.Object["status"] = live.Object["status"]
	out, err := fm.Update(live, sent, "kubectl-edit")
	if err != nil {
		t.Fatal(err)
	}
	return out.(*unstructured.Unstructured)
}

// TestRa10WithdrawalDoesNotGrowThroughManagedFields (renamed in R11: it now asserts the opposite of its first name): the object that etcd stores
// holds managedFields too, and the team writes them. Even when the team drops the entry of the operator, the withdrawal by removals shrinks the object.
func TestRa10WithdrawalDoesNotGrowThroughManagedFields(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	if r, err := f.ra9Pass("a"); r != lasuitev1alpha1.ReasonReconciled || err != nil {
		t.Fatalf("setup Equal: %q %v", r, err)
	}
	f.reload()
	if f.g.Status.LiveState != lasuitev1alpha1.LiveEqual {
		t.Fatalf("not Equal: %q", f.g.Status.LiveState)
	}
	main, status := ra10FM(t, "", "status"), ra10FM(t, "status", "spec")
	const op = "manager"

	stored := ra10U(t, f.g)
	stored.SetUID("u1")
	stored.SetManagedFields(nil)
	equalStatus := stored.Object["status"]
	// The team creates the object, the operator writes its Equal verdict.
	created := stored.DeepCopy()
	delete(created.Object, "status")
	empty := &unstructured.Unstructured{}
	empty.SetGroupVersionKind(created.GroupVersionKind())
	c, err := main.Update(empty, created, "kubectl-create")
	if err != nil {
		t.Fatal(err)
	}
	live := c.(*unstructured.Unstructured)
	live.SetUID("u1")
	live = ra10StatusWrite(t, status, live, equalStatus.(map[string]any))
	t.Logf("managedFields after the Equal write: %d entries", len(live.GetManagedFields()))

	shrunk := ra10U(t, withdrawVerdict(f.g.DeepCopy())).Object["status"].(map[string]any)
	st0, _ := json.Marshal(equalStatus)
	st1, _ := json.Marshal(shrunk)
	t.Logf("status JSON: stored %d, withdrawal %d", len(st0), len(st1))

	// Baseline: the team only pads; the withdrawal does not grow the object.
	padded := live.DeepCopy()
	padded.SetAnnotations(map[string]string{"pad": "x"})
	base := ra10TeamWrite(t, main, live, padded)
	after := ra10StatusWrite(t, status, base, shrunk)
	t.Logf("baseline: stored object %d bytes, after the withdrawal %d (%+d)", ra10Len(t, base), ra10Len(t, after), ra10Len(t, after)-ra10Len(t, base))
	if d := ra10Len(t, after) - ra10Len(t, base); d > 0 {
		t.Errorf("baseline: the withdrawal grows the object by %d bytes", d)
	}

	// Attack: the same write of the team, with managedFields where the entry of the operator for /status is gone (only the team's own entry kept).
	var keep []metav1.ManagedFieldsEntry
	for _, e := range base.GetManagedFields() {
		if e.Manager != op {
			keep = append(keep, e)
		}
	}
	tampered := base.DeepCopy()
	tampered.SetManagedFields(keep)
	tampered.SetAnnotations(map[string]string{"pad": "xy"})
	attacked := ra10TeamWrite(t, main, base, tampered)
	t.Logf("after the team's write: %d managedFields entries", len(attacked.GetManagedFields()))
	after = ra10StatusWrite(t, status, attacked, shrunk)
	grow := ra10Len(t, after) - ra10Len(t, attacked)
	t.Logf("attack: stored object %d bytes, after the withdrawal %d (%+d)", ra10Len(t, attacked), ra10Len(t, after), grow)
	for _, e := range after.GetManagedFields() {
		if e.Manager == op {
			t.Logf("entry added by the withdrawal: %s", e.FieldsV1.GetRawString())
		}
	}
	if grow > 0 {
		t.Errorf("the withdrawal (status JSON %d -> %d bytes) grows the stored object by %d bytes: at a slack under %d it fails for size and the stored Equal stays", len(st0), len(st1), grow, grow)
	}

	// The reset [{}] does not work for the team: the field manager then stops tracking on update.
	reset := base.DeepCopy()
	reset.SetManagedFields([]metav1.ManagedFieldsEntry{{}})
	r := ra10TeamWrite(t, main, base, reset)
	after = ra10StatusWrite(t, status, r, shrunk)
	t.Logf("reset [{}]: stored %d, after the withdrawal %d (%+d)", ra10Len(t, r), ra10Len(t, after), ra10Len(t, after)-ra10Len(t, r))
}

// ra10SchemaTC is the type converter of the Grist CRD as shipped (conditions a map list keyed by type), as the API server builds one for a CRD.
func ra10SchemaTC(t *testing.T) managedfields.TypeConverter {
	t.Helper()
	raw, err := os.ReadFile("../../config/crd/bases/lasuite.startx.fr_grists.yaml")
	if err != nil {
		t.Fatal(err)
	}
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := sigsyaml.Unmarshal(raw, crd); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(crd.Spec.Versions[0].Schema.OpenAPIV3Schema)
	if err != nil {
		t.Fatal(err)
	}
	s := &spec.Schema{}
	if err := json.Unmarshal(b, s); err != nil {
		t.Fatal(err)
	}
	gv := lasuitev1alpha1.GroupVersion
	s.AddExtension("x-kubernetes-group-version-kind", []any{map[string]any{"group": gv.Group, "version": gv.Version, "kind": "Grist"}})
	tc, err := managedfields.NewTypeConverter(map[string]*spec.Schema{"grist": s}, false)
	if err != nil {
		t.Fatal(err)
	}
	return tc
}

func ra10FMWith(t *testing.T, tc managedfields.TypeConverter, sub string) *managedfields.FieldManager {
	t.Helper()
	gvk := lasuitev1alpha1.GroupVersion.WithKind("Grist")
	set := fieldpath.NewSet(fieldpath.MakePathOrDie("status"))
	if sub == "status" {
		set = fieldpath.NewSet(fieldpath.MakePathOrDie("metadata"), fieldpath.MakePathOrDie("spec"))
	}
	rf := map[fieldpath.APIVersion]fieldpath.Filter{fieldpath.APIVersion(gvk.GroupVersion().String()): fieldpath.NewExcludeSetFilter(set)}
	fm, err := managedfields.NewDefaultCRDFieldManager(tc, ra10Conv{}, ra10Def{}, ra10Creater{}, gvk, gvk.GroupVersion(), sub, rf)
	if err != nil {
		t.Fatal(err)
	}
	return fm
}

// ra10RemoveOnly: a withdrawal that only removes (live state, the Available condition), changes no value.
func ra10RemoveOnly(stored appObject) appObject {
	c := stored.DeepCopyObject().(appObject)
	st := c.GetAppStatus()
	st.LiveState = ""
	meta.RemoveStatusCondition(&st.Conditions, lasuitev1alpha1.ConditionAvailable)
	return c
}

// TestRa10WithdrawalGrowthWithCRDSchema: the same attack with the type converter of the shipped CRD; and a withdrawal that only removes.
func TestRa10WithdrawalGrowthWithCRDSchema(t *testing.T) {
	tc := ra10SchemaTC(t)
	for _, variant := range []string{"withdrawVerdict", "remove-only"} {
		t.Run(variant, func(t *testing.T) {
			f := newRolloutFixture(t, false)
			f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
			if r, err := f.ra9Pass("a"); r != lasuitev1alpha1.ReasonReconciled || err != nil {
				t.Fatalf("setup Equal: %q %v", r, err)
			}
			f.reload()
			main, status := ra10FMWith(t, tc, ""), ra10FMWith(t, tc, "status")
			const op = "manager"
			stored := ra10U(t, f.g)
			stored.SetUID("u1")
			stored.SetManagedFields(nil)
			equalStatus := stored.Object["status"].(map[string]any)
			created := stored.DeepCopy()
			delete(created.Object, "status")
			empty := &unstructured.Unstructured{}
			empty.SetGroupVersionKind(created.GroupVersionKind())
			c, err := main.Update(empty, created, "kubectl-create")
			if err != nil {
				t.Fatal(err)
			}
			live := c.(*unstructured.Unstructured)
			live.SetUID("u1")
			live = ra10StatusWrite(t, status, live, equalStatus)
			w := withdrawVerdict(f.g.DeepCopy())
			if variant == "remove-only" {
				w = ra10RemoveOnly(f.g.DeepCopy())
			}
			withdrawn := ra10U(t, w).Object["status"].(map[string]any)
			var keep []metav1.ManagedFieldsEntry
			for _, e := range live.GetManagedFields() {
				if e.Manager != op {
					keep = append(keep, e)
				}
			}
			tampered := live.DeepCopy()
			tampered.SetManagedFields(keep)
			tampered.SetAnnotations(map[string]string{"pad": "x"})
			attacked := ra10TeamWrite(t, main, live, tampered)
			after := ra10StatusWrite(t, status, attacked, withdrawn)
			grow := ra10Len(t, after) - ra10Len(t, attacked)
			for _, e := range after.GetManagedFields() {
				if e.Manager == op {
					t.Logf("entry added: %d bytes of fieldsV1: %s", len(e.FieldsV1.GetRawBytes()), e.FieldsV1.GetRawString())
				}
			}
			t.Logf("%s: stored %d -> %d bytes (%+d)", variant, ra10Len(t, attacked), ra10Len(t, after), grow)
			if grow > 0 {
				t.Errorf("%s grows the stored object by %d bytes", variant, grow)
			}
		})
	}
}
