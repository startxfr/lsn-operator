/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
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
// suiteAppObject). Field names only, never a value. Two owned inputs are not one value, and are aligned on have, for the comparison
// only, when have holds what the Suite could have written:
//   - spec.version: a release that the Suite stands by for this app (trustedRelease), since the Suite moves its apps one at a time;
//   - the connections that the Suite gives according to its state, not its spec (the apps Secret of Docs and Drive once the file
//     scanner is up, the search Secret of Messages once SearchReady): absent, or exactly the name that the Suite writes, so that the
//     moment between a change of that state and the next apply of the Suite is not a refusal. The render never takes them from the
//     resource: it takes want, computed from the state (suiteManagedStep).
//
// want is not changed.
func suiteOwnedDiff(s *lasuitev1alpha1.Suite, app suiteApp, want, have appObject) []string {
	want = want.DeepCopyObject().(appObject)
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
		case f.Type == reflect.TypeFor[*apiextensionsv1.JSON]():
			// Free-form values are compared as JSON, not as bytes: the API server may write the same object another way.
			if !jsonEqual(want.Field(i).Interface().(*apiextensionsv1.JSON), have.Field(i).Interface().(*apiextensionsv1.JSON)) {
				out = append(out, path+"."+name)
			}
		case !equality.Semantic.DeepEqual(want.Field(i).Interface(), have.Field(i).Interface()):
			out = append(out, path+"."+name)
		}
	}
	return out
}

// jsonEqual tells whether two free-form values hold the same JSON; nil, empty and null are the same, and a value that does not
// parse is equal only to the same bytes.
func jsonEqual(a, b *apiextensionsv1.JSON) bool {
	parse := func(j *apiextensionsv1.JSON) (any, bool) {
		if j == nil || len(j.Raw) == 0 {
			return nil, true
		}
		var v any
		return v, json.Unmarshal(j.Raw, &v) == nil
	}
	av, aok := parse(a)
	bv, bok := parse(b)
	if !aok || !bok {
		return aok == bok && a != nil && b != nil && string(a.Raw) == string(b.Raw)
	}
	return reflect.DeepEqual(av, bv)
}

// recordableDiff is suiteOwnedDiff for the record of a resource that the Suite controls and has not recorded (record-on-equal). It
// also accepts what the operator v0.10 wrote: the Drive picker values of Messages in spec.suiteValues of Drive (driveSDKValues of
// v0.10.0, now defaults of the operator), so that the Drive of a Suite that runs Messages is recorded at the upgrade.
func recordableDiff(s *lasuitev1alpha1.Suite, app suiteApp, want, have appObject) []string {
	diff := suiteOwnedDiff(s, app, want, have)
	if app.name == release.AppDrive && slices.Equal(diff, []string{"spec.suiteValues"}) &&
		jsonEqual(have.GetAppSpec().SuiteValues, v010DriveSDKValues(s, want.GetAppSpec().SuiteValues)) {
		return nil
	}
	return diff
}

// v010DriveSDKValues is what the operator v0.10 wrote in spec.suiteValues of the Drive of a Suite that also runs Messages
// (driveSDKValues of v0.10.0): the values of the Suite, with backend.envVars SDK_ENABLED and SDK_CORS_ALLOWED_ORIGINS added
// where the values did not set them.
func v010DriveSDKValues(s *lasuitev1alpha1.Suite, values *apiextensionsv1.JSON) *apiextensionsv1.JSON {
	m := s.Spec.Apps.Messages
	if m == nil || !m.Enabled {
		return values
	}
	host := m.Hostname
	if host == "" {
		host = release.AppMessages + "." + s.Spec.Domain
	}
	v := map[string]any{}
	if values != nil && len(values.Raw) > 0 {
		if err := json.Unmarshal(values.Raw, &v); err != nil || v == nil {
			return values
		}
	}
	child := func(parent map[string]any, key string) (map[string]any, bool) {
		if parent[key] == nil {
			parent[key] = map[string]any{}
		}
		c, ok := parent[key].(map[string]any)
		return c, ok
	}
	backend, ok := child(v, "backend")
	if !ok {
		return values
	}
	env, ok := child(backend, "envVars")
	if !ok {
		return values
	}
	for k, val := range map[string]string{"SDK_ENABLED": "true", "SDK_CORS_ALLOWED_ORIGINS": "https://" + host} {
		if _, set := env[k]; !set {
			env[k] = val
		}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return values
	}
	return &apiextensionsv1.JSON{Raw: raw}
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
