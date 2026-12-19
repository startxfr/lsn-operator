/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1_test

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	v1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The requirements of lsn-operator ADR-0031 that the API can carry from the first commit, and the named tests of the others, which are
// skipped with the task that fills them (WP-0014, "Named tests"): a requirement that nobody can see is a requirement that is forgotten.

func loadSchema(t *testing.T, file string) map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../config/crd/bases/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	versions := crd["spec"].(map[string]any)["versions"].([]any)
	return versions[0].(map[string]any)["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)
}

func child(n map[string]any, names ...string) map[string]any {
	for _, name := range names {
		n = n["properties"].(map[string]any)[name].(map[string]any)
	}
	return n
}

// walk calls fn on every property below n, with its path relative to n (arrays and maps as []).
func walk(n map[string]any, path string, fn func(path, name string, node map[string]any)) {
	if props, ok := n["properties"].(map[string]any); ok {
		for name, v := range props {
			node := v.(map[string]any)
			fn(path+"."+name, name, node)
			walk(node, path+"."+name, fn)
		}
	}
	for _, key := range []string{"items", "additionalProperties"} {
		if sub, ok := n[key].(map[string]any); ok {
			walk(sub, path+"[]", fn)
		}
	}
}

func isFreeForm(node map[string]any) bool {
	if v, _ := node["x-kubernetes-preserve-unknown-fields"].(bool); v {
		return true
	}
	_, hasProps := node["properties"]
	_, hasAdditional := node["additionalProperties"]
	return node["type"] == "object" && !hasProps && hasAdditional
}

// grists returns the two places where a Grist is described: the kind, and Suite.spec.apps.grist (paths relative to the spec of each).
func grists(t *testing.T) map[string]map[string]any {
	t.Helper()
	return map[string]map[string]any{
		"Grist.spec":            child(loadSchema(t, "lasuite.startx.fr_grists.yaml"), "spec"),
		"Suite.spec.apps.grist": child(loadSchema(t, "lasuite.startx.fr_suites.yaml"), "spec", "apps", "grist"),
	}
}

var bootKeyName = regexp.MustCompile(`(?i)boot|admin.?key|admin.?pass|^grist_`)

// TestGristCRDCannotCarryABootKey is the schema part of the blocking requirement of ADR-0031: nothing in the Grist API can carry a boot key.
// No property is named for one, the only free-form properties are the ones that the allowlist of ADR-0029 and the effect assertion of the
// controller (T4) guard, and the status of a Grist has exactly the fields of an app status.
func TestGristCRDCannotCarryABootKey(t *testing.T) {
	freeAllowed := map[string]bool{
		".values": true, ".suiteValues": true, ".components": true, ".placement.nodeSelector": true,
		".components[].placement.nodeSelector": true,
	}
	for place, schema := range grists(t) {
		walk(schema, "", func(path, name string, node map[string]any) {
			if bootKeyName.MatchString(name) {
				t.Errorf("%s: the property %s looks like a boot key or an admin secret", place, path)
			}
			if isFreeForm(node) && !freeAllowed[path] {
				t.Errorf("%s: the free-form property %s is not one that the allowlist and the effect assertion guard: review it for the boot key", place, path)
			}
		})
	}
	status := child(loadSchema(t, "lasuite.startx.fr_grists.yaml"), "status")
	statusProps := status["properties"].(map[string]any)
	got := make([]string, 0, len(statusProps))
	for name := range statusProps {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"chartVersion", "conditions", "inventory", "observedGeneration", "oidcSecretVersion", "releaseDigest", "releaseVersion", "url", "valuesSecret"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the status of a Grist changed: %v, want %v; a new field must be reviewed against the boot key requirement", got, want)
	}
}

// TestGristActivationKeyIsNeverAValue: the activation key is a reference by name, nowhere a value. The schema has no string field that is
// named like a key, a secret, a password or a token except the names and versions that are listed here.
func TestGristActivationKeyIsNeverAValue(t *testing.T) {
	secretLike := regexp.MustCompile(`(?i)key|secret|password|token`)
	allowed := []string{
		".auth.activationKeySecretRef.name",                 // the name of a Secret
		".tolerations[].key",                                // a node taint key
		".status.oidcSecretVersion", ".status.valuesSecret", // a version and a Secret name, in the status of the app
	}
	for place, schema := range grists(t) {
		ref := child(schema, "auth", "activationKeySecretRef")
		props := ref["properties"].(map[string]any)
		if len(props) != 1 || props["name"] == nil {
			t.Errorf("%s: activationKeySecretRef must hold a name and nothing else, it has %v", place, props)
		}
		walk(schema, "", func(path, name string, node map[string]any) {
			if node["type"] != "string" || !secretLike.MatchString(name) {
				return
			}
			for _, a := range allowed {
				if strings.HasSuffix(path, a) {
					return
				}
			}
			t.Errorf("%s: the string property %s is named like a secret value: a key is a reference to a Secret, never a value", place, path)
		})
	}
	// the Secret itself is in the namespace of the app: a LocalObjectReference has no namespace field
	if _, ok := child(grists(t)["Grist.spec"], "auth", "activationKeySecretRef")["properties"].(map[string]any)["namespace"]; ok {
		t.Error("activationKeySecretRef names a namespace: it must be read in the namespace of the app only")
	}
}

// TestGristImagesAreByDigest: the image of the full edition is refused with a tag, in the app and in the list of the platform.
func TestGristImagesAreByDigest(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	pattern := func(node map[string]any) *regexp.Regexp {
		p, _ := node["pattern"].(string)
		if p == "" {
			t.Fatal("no pattern on an image field")
		}
		return regexp.MustCompile(p)
	}
	app := pattern(child(grists(t)["Grist.spec"], "fullEditionImage"))
	suite := pattern(child(grists(t)["Suite.spec.apps.grist"], "fullEditionImage"))
	platform := loadSchema(t, "lasuite.startx.fr_suiteplatforms.yaml")
	list := child(platform, "spec", "allowedGristFullEditionImages")["items"].(map[string]any)
	allowedList := pattern(list)
	good := "registry.example.com/team/grist@sha256:" + digest
	bad := []string{
		"registry.example.com/team/grist:latest", "registry.example.com/team/grist:1.0@sha256:" + digest[:60],
		"registry.example.com/team/grist@sha256:" + strings.ToUpper(digest), "registry.example.com/team/grist", "registry.example.com/team/grist@sha256:" + digest + " x",
		"grist@sha256:" + digest, "/team/grist@sha256:" + digest, "library/grist@sha256:" + digest, "localhost/team/grist@sha256:" + digest,
		"registry.example.com//grist@sha256:" + digest, "registry.example.com/../grist@sha256:" + digest, "registry.example.com/team/./grist@sha256:" + digest, "",
	}
	for name, re := range map[string]*regexp.Regexp{"Grist": app, "Suite": suite, "platform": allowedList} {
		if !re.MatchString(good) {
			t.Errorf("%s: an image by digest is refused", name)
		}
		for _, b := range bad {
			if re.MatchString(b) {
				t.Errorf("%s: %q is accepted", name, b)
			}
		}
	}
	for _, ok := range []string{"registry.example.com/team/", "registry.example.com:5000/team/sub/", "quay.example/x/"} {
		if !allowedList.MatchString(ok) {
			t.Errorf("the list of the platform refuses the registry path %q", ok)
		}
	}
	// a bare host, a bare "a/", a path that does not end with a slash, and a path without a host must not allow a whole registry or a partial name
	for _, no := range []string{"a/", "registry.example.com/", "registry.example.com", "registry.example.com/team", "/team/", "//", "registry.example.com//", "docker.io/", "library/", "localhost/team/", "registry.example.com/org/../x/",
		"registry.example.com/org//", "registry.example.com/./", "registry.example.com/org-evil", "REGISTRY.example.com/org/"} {
		if allowedList.MatchString(no) {
			t.Errorf("the list of the platform accepts %q, which would allow more than a path of a registry", no)
		}
	}
}

// TestGristValidationRulesAreTheSameInBothPlaces: the two CEL rules of the settings are written on GristSpec and on SuiteGristApp (a rule on an
// inlined type lands on the parent), and they must stay the same text, as the settings are the same type.
func TestGristValidationRulesAreTheSameInBothPlaces(t *testing.T) {
	rules := func(n map[string]any) []string {
		list := n["x-kubernetes-validations"].([]any)
		out := make([]string, 0, len(list))
		for _, v := range list {
			m := v.(map[string]any)
			out = append(out, m["rule"].(string)+" | "+m["message"].(string))
		}
		return out
	}
	g := grists(t)
	a, b := rules(g["Grist.spec"]), rules(g["Suite.spec.apps.grist"])
	if len(a) < 2 {
		t.Fatalf("the settings must carry their CEL rules, found %d", len(a))
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("the validation rules differ between Grist and Suite.spec.apps.grist:\n%v\n%v", a, b)
	}
}

// TestGristSettingsAreOneType is the conversion test of WP-0014 T3: Suite.spec.apps.grist and a Grist resource carry the same settings,
// one Go type, so that the Suite hands them to its Grist without a field-by-field copy that could drift.
func TestGristSettingsAreOneType(t *testing.T) {
	spec, _ := reflect.TypeOf(v1alpha1.GristSpec{}).FieldByName("GristSettings")
	suite, _ := reflect.TypeOf(v1alpha1.SuiteGristApp{}).FieldByName("GristSettings")
	if spec.Type != suite.Type || !spec.Anonymous || !suite.Anonymous {
		t.Fatal("GristSpec and SuiteGristApp must embed the same GristSettings type")
	}
	in := v1alpha1.SuiteGristApp{GristSettings: v1alpha1.GristSettings{
		Edition: v1alpha1.GristEditionFull, FullEditionImage: "registry.example.com/team/grist@sha256:" + strings.Repeat("0f", 32),
		Auth:       &v1alpha1.GristAuth{Mode: v1alpha1.GristAuthOIDC},
		DocWorkers: &v1alpha1.GristDocWorkers{Replicas: 3},
	}}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out v1alpha1.GristSpec
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.GristSettings, out.GristSettings) {
		t.Errorf("the settings changed on the way from the Suite to the app: %+v, want %+v", out.GristSettings, in.GristSettings)
	}
}

// The named tests below are filled by the task in their skip message (lsn-operator WP-0014, "Named tests").

func TestGristNoResourceEventOrConditionHoldsTheBootKey(t *testing.T) {
	t.Skip("T5: no rendered resource, event, condition or status holds the boot key; the key is random per Suite and rotatable")
}

func TestGristValkeyIsolatedPerSuite(t *testing.T) {
	t.Skip("T5: a client of one Suite cannot reach the Valkey data of another")
}

func TestGristRouteRefusesBoot(t *testing.T) {
	t.Skip("T6: the public route refuses /boot and what is under it")
}

func TestGristForceLoginAndNoAnonymous(t *testing.T) {
	t.Skip("T6 and T10: GRIST_FORCE_LOGIN is true and an anonymous request creates and reads nothing")
}

func TestGristFullEditionNeedsAnImageOfThePlatformList(t *testing.T) {
	t.Skip("T6: edition full with an empty list on the SuitePlatform, or an image that is not on it, gets a condition and no workload; never the community image; a tenant cannot edit the list")
}

func TestGristActivationKeySecretIsUsedOnlyHere(t *testing.T) {
	t.Skip("T6: the activation key Secret is in the namespace of the Suite, is refused when something else uses it, and is never in a status, condition, event, log or rendered env (secretKeyRef only)")
}

func TestGristFullEditionIsRefusedEvenWithAListedImage(t *testing.T) {
	t.Skip("T6: until the user confirms the licence (decision of 2026-12-19), edition full is refused with a condition that names the reason only, with an image on the list too")
}

func TestGristImageListMatchesWholePathSegments(t *testing.T) {
	t.Skip("T6: an image matches a registry path of the list by whole path segments: registry/a/b is allowed by registry/a/, registry/a/bc is not allowed by registry/a/b/")
}

func TestGristFullEditionConditionNamesNoImageNorRegistry(t *testing.T) {
	t.Skip("T6: the condition of a refused full edition names only the reason, never the image or the registry, which other tenants can read")
}

func TestGristWorkersHoldNoClientSecretNorToken(t *testing.T) {
	t.Skip("T7: no Keycloak client secret and no service account token on the doc workers")
}

func TestGristBootKeyInServiceWithOIDC(t *testing.T) {
	t.Skip("T10 and T12: the answer to the open question, in the cluster: does the boot key still give admin in service with OIDC active")
}

func TestGristAdminEmailIsInNoStatusConditionOrEvent(t *testing.T) {
	t.Skip("T4: the address of spec.adminEmail is in the pod env only; the status shows the condition GristAdmin with the reason Configured or NoAdmin, and no event, condition or log holds the address")
}
