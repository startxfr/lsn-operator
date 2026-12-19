/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// On a Suite-managed app, every input that decides what the pods reach or who administers them comes from the Suite only (user
// decision P4, v0.11). An app resource is Suite-managed when the Suite enables it (the same name and kind), controls it by UID,
// and recorded its UID in status.createdApps, which no role of a team can write. The Suite records a resource that it creates,
// and a resource that it controls whose owned fields all equal what it computes (record-on-equal: the upgrade from v0.10, a crash
// between the create and the status write, a restore). A difference on an owned field is never recorded.

// freeAppFields are the fields of the spec of an app resource that a Suite-managed app keeps from the resource, by JSON name. Every
// other field, one added to the API later included, is owned by the Suite.
var freeAppFields = []string{"values"}

// suiteAppFor is the app of a Suite that a resource of the given name and kind would be, or false.
func suiteAppFor(name, kind string) (suiteApp, bool) {
	for _, app := range suiteApps {
		if app.name == name && app.kind.releaseApp() == kind {
			return app, true
		}
	}
	return suiteApp{}, false
}

// recordedBy tells whether the Suite recorded this app resource, by its UID, as the one it manages.
func recordedBy(s *lasuitev1alpha1.Suite, a appObject) bool {
	uid, ok := s.Status.CreatedApps[a.GetName()]
	return ok && uid != "" && uid == a.GetUID()
}

// recordApp records the UID of an app resource as the one that the Suite manages. The caller writes the status before it counts
// the app as recorded.
func recordApp(s *lasuitev1alpha1.Suite, name string, uid types.UID) bool {
	if s.Status.CreatedApps[name] == uid {
		return false
	}
	if s.Status.CreatedApps == nil {
		s.Status.CreatedApps = map[string]types.UID{}
	}
	s.Status.CreatedApps[name] = uid
	return true
}

// suiteOwnedDiff lists, by JSON path, the owned fields of the spec of have that are not what the Suite computes (want, from
// suiteAppObject). Field names only, never a value. Two owned inputs are not one value, and are aligned on have when have holds what
// the Suite could have written:
//   - spec.version: a release that the Suite stands by for this app (trustedRelease), since the Suite moves its apps one at a time;
//   - the connections that the Suite gives according to its state, not its spec (the apps Secret of Docs and Drive once the file
//     scanner is up, the search Secret of Messages once SearchReady): absent, or exactly the name that the Suite writes.
//
// want is changed in place.
func suiteOwnedDiff(s *lasuitev1alpha1.Suite, app suiteApp, want, have appObject) []string {
	w, h := want.GetAppSpec(), have.GetAppSpec()
	if trustedRelease(s, app.name, h.Version) {
		w.Version = h.Version
	}
	exact := func(w **corev1.LocalObjectReference, h *corev1.LocalObjectReference, connection string) {
		if h == nil || h.Name == infra.SecretName(s.Name, app.name, connection) {
			*w = h.DeepCopy()
		}
	}
	switch app.name {
	case release.AppDocs, release.AppDrive:
		exact(&w.Connections.Apps, h.Connections.Apps, connectionApps)
	case release.AppMessages:
		exact(&w.Connections.Search, h.Connections.Search, infra.ConnectionSearch)
	}
	return specDiff(want, have)
}

// specDiff lists the fields of the spec of have that differ from want, outside freeAppFields, by JSON path. Embedded structs are
// flattened as JSON inlines them, and a struct field is compared field by field.
func specDiff(want, have appObject) []string {
	return fieldsDiff("spec", specOf(want), specOf(have))
}

func specOf(a appObject) reflect.Value { return reflect.ValueOf(a).Elem().FieldByName("Spec") }

func fieldsDiff(path string, want, have reflect.Value) []string {
	var out []string
	t := want.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		name, inline := jsonField(f)
		switch {
		case inline:
			out = append(out, fieldsDiff(path, want.Field(i), have.Field(i))...)
		case name == "" || slices.Contains(freeAppFields, name) && path == "spec":
		case f.Type.Kind() == reflect.Struct:
			out = append(out, fieldsDiff(path+"."+name, want.Field(i), have.Field(i))...)
		case !equality.Semantic.DeepEqual(want.Field(i).Interface(), have.Field(i).Interface()):
			out = append(out, path+"."+name)
		}
	}
	return out
}

// jsonField is the JSON name of a struct field, or inline for an embedded one. An unexported field or a "-" has no name.
func jsonField(f reflect.StructField) (name string, inline bool) {
	if !f.IsExported() {
		return "", false
	}
	tag := f.Tag.Get("json")
	name, opts, _ := strings.Cut(tag, ",")
	if name == "-" {
		return "", false
	}
	if name == "" && (f.Anonymous || strings.Contains(opts, "inline")) {
		return "", true
	}
	if name == "" {
		name = f.Name
	}
	return name, false
}

// takeSuiteSpec puts the spec that the Suite computes in an app resource, in memory, keeping its free fields: a Suite-managed
// app renders from the Suite's inputs by construction, whatever its resource says.
func takeSuiteSpec(a, want appObject) {
	keep := specOf(a.DeepCopyObject().(appObject))
	spec := specOf(a)
	spec.Set(specOf(want))
	setFreeFields(spec, keep)
}

func setFreeFields(dst, src reflect.Value) {
	t := dst.Type()
	for i := range t.NumField() {
		name, inline := jsonField(t.Field(i))
		switch {
		case inline:
			setFreeFields(dst.Field(i), src.Field(i))
		case slices.Contains(freeAppFields, name):
			dst.Field(i).Set(src.Field(i))
		}
	}
}

// operatorGroups are the API groups of the objects that make the Secrets of a Suite: the resources of the operator, and the operands
// that own the Secrets of what they run (CloudNativePG, OpenSearch, Keycloak). A Secret that one of them owns is not one that a
// team wrote.
var operatorGroups = []string{lasuitev1alpha1.GroupVersion.Group, "postgresql.cnpg.io", "opensearch.org", "k8s.keycloak.org"}

// madeByTheOperator tells whether a Secret is one that the operator, or an operand of the operator, made: its labels, or an owner
// reference (controller or not) to an object of the operator or of an operand. The labels alone are not enough: a writer can strip
// them.
func madeByTheOperator(s *corev1.Secret) bool {
	if s.Labels[lasuitev1alpha1.LabelManagedBy] == lasuitev1alpha1.ManagedByValue || s.Labels[infra.LabelSuite] != "" {
		return true
	}
	for _, o := range s.OwnerReferences {
		if gv, err := schema.ParseGroupVersion(o.APIVersion); err != nil || slices.Contains(operatorGroups, gv.Group) || o.Kind == kindSuite {
			return true
		}
	}
	return false
}
