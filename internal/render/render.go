/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package render turns a chart of a suite release into the objects of one app (ADR-0006,
// ADR-0013): values merged in order, placement injected, the Helm engine run in-process
// without cluster access, then each object checked, labelled and given its apply phase.
package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/engine"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// Phase of an object in the apply (ADR-0006).
type Phase string

const (
	PhasePre  Phase = "pre"
	PhaseMain Phase = "main"
	PhasePost Phase = "post"
)

var phaseOrder = map[Phase]int{PhasePre: 0, PhaseMain: 1, PhasePost: 2}

var (
	jobKind    = schema.GroupKind{Group: batchGroup, Kind: "Job"}
	secretKind = schema.GroupKind{Kind: kindSecret}
)

const (
	appsGroup       = "apps"
	batchGroup      = "batch"
	kindSecret      = "Secret"
	kindDeployment  = "Deployment"
	kindStatefulSet = "StatefulSet"
	kindCronJob     = "CronJob"
)

// Annotations that place objects in phases.
const (
	helmHook       = "helm.sh/hook"
	helmHookWeight = "helm.sh/hook-weight"
	argoHook       = "argocd.argoproj.io/hook"
	argoSyncWave   = "argocd.argoproj.io/sync-wave"
)

// Supported kinds, the ones the operator's ClusterRole lets it apply (ADR-0013). NetworkPolicy is not one on purpose:
// policies add up, so an egress rule that allows every destination, or the metadata address, would undo the policy of
// the operator. If it ever becomes one, or a field of an API takes a CIDR or an egress peer, a check by CIDR containment
// of the metadata addresses comes first (WP-0013 B1).
var supported = map[schema.GroupKind]bool{
	{Group: appsGroup, Kind: kindDeployment}:      true,
	{Group: appsGroup, Kind: kindStatefulSet}:     true,
	{Group: "", Kind: "Service"}:                  true,
	{Group: "networking.k8s.io", Kind: "Ingress"}: true,
	{Group: "route.openshift.io", Kind: "Route"}:  true,
	jobKind:                                                  true,
	{Group: batchGroup, Kind: kindCronJob}:                   true,
	{Group: "", Kind: "ConfigMap"}:                           true,
	{Group: "", Kind: kindSecret}:                            true,
	{Group: "", Kind: kindServiceAccount}:                    true,
	{Group: "policy", Kind: "PodDisruptionBudget"}:           true,
	{Group: rbacGroup, Kind: kindRole}:                       true,
	{Group: rbacGroup, Kind: kindRoleBinding}:                true,
	{Group: "monitoring.coreos.com", Kind: "ServiceMonitor"}: true,
	{Group: "monitoring.coreos.com", Kind: "PodMonitor"}:     true,
}

const (
	rbacGroup       = "rbac.authorization.k8s.io"
	kindRole        = "Role"
	kindRoleBinding = "RoleBinding"
)

// kindOrder applies, within a phase and a weight, the objects that others depend on first.
var kindOrder = []string{
	"ServiceAccount", kindSecret, "ConfigMap", "Role", kindRoleBinding, "Service",
	kindDeployment, kindStatefulSet, jobKind.Kind, kindCronJob, "PodDisruptionBudget",
	"Ingress", "Route", "ServiceMonitor", "PodMonitor",
}

// Input is what one render needs.
type Input struct {
	// RefuseNotAllowed makes a value that the list of App does not allow an error (NotAllowedError) instead of a dropped value:
	// the list that the operator holds for an app of a Suite on a release without one (release.BuiltinAllowedValues).
	RefuseNotAllowed bool
	Chart            *chartv2.Chart
	// App is the entry of the app in the suite release.
	App release.App
	// Name is the release name given to the chart: the app resource name.
	Name string
	// Namespace receives every object.
	Namespace string
	// AppLabel is the value of the lasuite.startx.fr/app label: <kind>.<namespace>.<name>.
	AppLabel string
	// AppKind is the kind of the app resource, such as Docs.
	AppKind string
	// SuiteValues are spec.suiteValues of the app: the values of its Suite (ADR-0017).
	SuiteValues map[string]any
	// SuiteValuesField names the field of the Suite that SuiteValues come from, such as spec.apps.drive.values, in the paths
	// of NotAllowedError. Empty means "the values".
	SuiteValuesField string
	// UserValues are spec.values of the app. They override SuiteValues.
	UserValues map[string]any
	// OperatorValues are the values the operator owns: connections, hostnames, platform.
	OperatorValues map[string]any
	// OperatorDefaults are values the operator sets as defaults, such as the session
	// engine of an app: the values of the suite release and the user values win over them.
	OperatorDefaults map[string]any
	// Placements are the effective placements of the components, already inherited from
	// the SuitePlatform, the Suite and the app (ADR-0010).
	Placements map[string]lasuitev1alpha1.Placement
	// Capabilities of the cluster. Nil means the Helm defaults, for tests.
	Capabilities *common.Capabilities
}

// Object is a rendered object with its place in the apply.
type Object struct {
	*unstructured.Unstructured
	// Template is the chart path that rendered it, such as templates/backend_job_migrate.yaml.
	Template string
	Phase    Phase
	// Weight orders the objects within a phase: the Helm hook weight or the Argo CD
	// sync wave.
	Weight int
}

// Refusal is a rendered object that the operator will not apply.
type Refusal struct {
	Template string
	Kind     schema.GroupVersionKind
	Name     string
	Reason   string
	// Policy is true when the object is of a supported kind and breaks the policy of the
	// operator for rendered workloads (ADR-0023), not when its kind is unsupported.
	Policy bool
}

func (r Refusal) String() string {
	return fmt.Sprintf("%s %s from %s: %s", r.Kind.GroupKind(), r.Name, r.Template, r.Reason)
}

// Result of a render. Objects are sorted in apply order.
type Result struct {
	Objects []Object
	// Conflicts are the user value paths dropped because the operator owns them.
	Conflicts []string
	// NotAllowed are the user value paths dropped because the release does not allow them, sorted.
	NotAllowed []string
	// Overridden are the paths of SuiteValues that UserValues replace, sorted.
	Overridden []string
	// Values are the merged values given to the chart, without its own defaults.
	Values map[string]any
	// Refused objects make the app report Supported=False, reason UnsupportedKind.
	Refused []Refusal
	// UnlistedJobs are Jobs that neither the release nor an annotation places in a phase;
	// they go to the main phase and the app reports a warning event.
	UnlistedJobs []string
	// Skipped are hooks that the operator does not run, such as Helm test or delete hooks.
	Skipped []string
}

// Render renders the chart of one app.
func Render(ctx context.Context, in Input) (*Result, error) {
	placement, atomic, err := PlacementValues(in.App.Components, in.Placements)
	if err != nil {
		return nil, err
	}
	operator := deepCopy(in.OperatorValues)
	if operator == nil {
		operator = map[string]any{}
	}
	mergeInto(operator, placement)
	base := deepCopy(in.OperatorDefaults)
	if base == nil {
		base = map[string]any{}
	}
	mergeInto(base, deepCopy(in.App.Values))
	// The values of the Suite and of the app resource are both the user's: the app ones
	// win, and the operator-owned values win over both. When the release lists the values
	// that a user may set, each of the two goes through the list, against the values that
	// they replace, before they are merged (ADR-0029).
	suiteValues, userValues := deepCopy(in.SuiteValues), deepCopy(in.UserValues)
	var notAllowed []string
	if in.App.Restricts() {
		existing := deepCopy(in.Chart.Values)
		if existing == nil {
			existing = map[string]any{}
		}
		mergeInto(existing, deepCopy(base))
		suitePrefix := "the values of the Suite: "
		if in.SuiteValuesField != "" {
			suitePrefix = in.SuiteValuesField + " of the Suite: "
		}
		notAllowed = prefixedPaths(suitePrefix, DropNotAllowed(suiteValues, in.App.AllowedValues, existing))
		// An empty map of the app resource over a map that the values of the Suite hold (those that the list kept) sets nothing
		// either: the app ones are merged over them.
		DropEmptyMaps(userValues, ExistingValues(existing, suiteValues))
		notAllowed = append(notAllowed, prefixedPaths("spec.values.", DropNotAllowed(userValues, in.App.AllowedValues, existing))...)
		slices.Sort(notAllowed)
		notAllowed = slices.Compact(notAllowed)
		if in.RefuseNotAllowed && len(notAllowed) > 0 {
			// Refused before the chart renders: a value off the list may make the templates fail, or worse.
			return nil, &NotAllowedError{Paths: notAllowed}
		}
		if !in.RefuseNotAllowed {
			notAllowed = unprefixed(notAllowed, suitePrefix)
		}
	}
	// Each of the two loses the paths that the operator owns before the merge: a value of the app resource there must not take
	// with it, in the merge, what the Suite set under that path.
	if suiteValues == nil {
		suiteValues = map[string]any{}
	}
	if userValues == nil {
		userValues = map[string]any{}
	}
	conflicts := append(DropOwned(suiteValues, operator, atomic...), DropOwned(userValues, operator, atomic...)...)
	user := deepCopy(suiteValues)
	mergeInto(user, userValues)
	values, more := MergeValues(base, user, operator, atomic...)
	conflicts = append(conflicts, more...)
	slices.Sort(conflicts)
	conflicts = slices.Compact(conflicts)

	top, err := util.ToRenderValues(in.Chart, values, common.ReleaseOptions{
		Name: in.Name, Namespace: in.Namespace, Revision: 1, IsInstall: true,
	}, in.Capabilities)
	if err != nil {
		return nil, fmt.Errorf("values of chart %s: %w", in.Chart.Name(), err)
	}
	// No cluster access: lookup returns nothing, so a render depends only on its input.
	files, err := engine.Engine{}.RenderWithContext(ctx, in.Chart, top)
	if err != nil {
		return nil, fmt.Errorf("render chart %s: %w", in.Chart.Name(), err)
	}

	res := &Result{Conflicts: conflicts, NotAllowed: notAllowed, Overridden: OverriddenPaths(suiteValues, userValues), Values: values}
	for _, name := range slicesSortedKeys(files) {
		template, ok := templatePath(name)
		if !ok {
			continue
		}
		objs, err := decode(files[name])
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", template, err)
		}
		for _, u := range objs {
			res.add(in, template, u)
		}
	}
	res.dropUnsoundBindings()
	slices.SortStableFunc(res.Objects, compareObjects)
	return res, nil
}

func (res *Result) add(in Input, template string, u *unstructured.Unstructured) {
	gvk := u.GroupVersionKind()
	refuse := func(reason string) {
		res.Refused = append(res.Refused, Refusal{Template: template, Kind: gvk, Name: u.GetName(), Reason: reason})
	}
	if !supported[gvk.GroupKind()] {
		refuse("kind not supported")
		return
	}
	if gvk.GroupKind() == secretKind {
		// A token Secret of a ServiceAccount hands out the credentials of that account to
		// whoever reads it: a chart, or a release source, must not be able to ask for one.
		if t, _, _ := unstructured.NestedString(u.Object, "type"); t == string(corev1.SecretTypeServiceAccountToken) {
			refuse("Secret of type " + t + " is not allowed")
			return
		}
	}
	if gvk.Group == rbacGroup && gvk.Kind == kindRoleBinding {
		// The RoleBinding that gives the operator its right to write in a namespace is the cluster admin's: no chart, no
		// value and no release can replace it or take it over (ADR-0028). A RoleBinding to a ClusterRole is refused
		// unless the operator was told to accept that role (none by default): the roles of the operator, under OLM,
		// carry a generated name, so a name test would not do.
		if reason := roleBindingRefusal(u, in.Namespace); reason != "" {
			refuse(reason)
			return
		}
	}
	if gvk.Group == rbacGroup && gvk.Kind == kindRole {
		if reason := roleRefusal(u, jwtKeysRole(in.AppKind, in.Name)); reason != "" {
			refuse(reason)
			return
		}
	}
	if violations := podViolations(u); len(violations) > 0 {
		res.Refused = append(res.Refused, Refusal{Template: template, Kind: gvk, Name: u.GetName(), Policy: true,
			Reason: "policy: " + strings.Join(violations, ", ")})
		return
	}
	switch ns := u.GetNamespace(); ns {
	case "", in.Namespace:
		u.SetNamespace(in.Namespace)
	default:
		refuse("namespace " + ns + " is not the app namespace")
		return
	}

	phase, weight, skip, err := placeInPhase(in.App, template, u)
	if err != nil {
		refuse(err.Error())
		return
	}
	if skip != "" {
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s %s: %s", gvk.Kind, u.GetName(), skip))
		return
	}
	if phase == "" {
		phase = PhaseMain
		if gvk.GroupKind() == jobKind {
			res.UnlistedJobs = append(res.UnlistedJobs, template)
		}
	}

	labels := u.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels[lasuitev1alpha1.LabelApp] = in.AppLabel
	labels[lasuitev1alpha1.LabelManagedBy] = lasuitev1alpha1.ManagedByValue
	u.SetLabels(labels)

	res.Objects = append(res.Objects, Object{Unstructured: u, Template: template, Phase: phase, Weight: weight})
}

// placeInPhase reads the release Job list, then the Helm and Argo CD annotations. An empty
// phase means none was given. skip names a hook that is never applied.
func placeInPhase(app release.App, template string, u *unstructured.Unstructured) (phase Phase, weight int, skip string, err error) {
	a := u.GetAnnotations()
	if v, ok := a[helmHookWeight]; ok {
		if weight, err = strconv.Atoi(strings.TrimSpace(v)); err != nil {
			return "", 0, "", fmt.Errorf("annotation %s: %w", helmHookWeight, err)
		}
	}
	if v, ok := a[argoSyncWave]; ok {
		if weight, err = strconv.Atoi(strings.TrimSpace(v)); err != nil {
			return "", 0, "", fmt.Errorf("annotation %s: %w", argoSyncWave, err)
		}
		if weight < 0 {
			phase = PhasePre
		}
	}
	if u.GroupVersionKind().GroupKind() == jobKind {
		if p, ok := app.JobPhase(template); ok {
			return Phase(p), weight, "", nil
		}
	}
	if v, ok := a[helmHook]; ok {
		hooks := strings.Split(v, ",")
		for i := range hooks {
			hooks[i] = strings.TrimSpace(hooks[i])
		}
		switch {
		case slices.Contains(hooks, "pre-install") || slices.Contains(hooks, "pre-upgrade"):
			return PhasePre, weight, "", nil
		case slices.Contains(hooks, "post-install") || slices.Contains(hooks, "post-upgrade"):
			return PhasePost, weight, "", nil
		default:
			return "", 0, "Helm hook " + v, nil
		}
	}
	switch a[argoHook] {
	case "":
	case "PreSync":
		return PhasePre, weight, "", nil
	case "Sync":
		return PhaseMain, weight, "", nil
	case "PostSync":
		return PhasePost, weight, "", nil
	default:
		return "", 0, "Argo CD hook " + a[argoHook], nil
	}
	return phase, weight, "", nil
}

func compareObjects(a, b Object) int {
	if d := phaseOrder[a.Phase] - phaseOrder[b.Phase]; d != 0 {
		return d
	}
	if d := a.Weight - b.Weight; d != 0 {
		return d
	}
	if d := kindRank(a.GetKind()) - kindRank(b.GetKind()); d != 0 {
		return d
	}
	return strings.Compare(a.GetName(), b.GetName())
}

func kindRank(kind string) int {
	if i := slices.Index(kindOrder, kind); i >= 0 {
		return i
	}
	return len(kindOrder)
}

// templatePath turns an engine file name, <chart>/templates/x.yaml, into templates/x.yaml.
// Partials, notes and empty names are not objects.
func templatePath(name string) (string, bool) {
	_, rest, ok := strings.Cut(name, "/")
	if !ok || strings.HasSuffix(rest, "NOTES.txt") {
		return "", false
	}
	base := rest[strings.LastIndex(rest, "/")+1:]
	if strings.HasPrefix(base, "_") {
		return "", false
	}
	return rest, true
}

// decode reads a YAML stream. Empty documents are skipped, and *List objects, such as the
// CronJobList of the Docs chart, are expanded into their items.
func decode(data string) ([]*unstructured.Unstructured, error) {
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader([]byte(data)), 4096)
	for {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, err
		}
		if len(obj) == 0 {
			continue
		}
		u := &unstructured.Unstructured{Object: obj}
		if u.GetKind() == "" || u.GetAPIVersion() == "" {
			return nil, fmt.Errorf("object without apiVersion or kind")
		}
		if u.IsList() {
			list, err := u.ToList()
			if err != nil {
				return nil, err
			}
			for i := range list.Items {
				out = append(out, &list.Items[i])
			}
			continue
		}
		out = append(out, u)
	}
}

func slicesSortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// dropUnsoundBindings refuses a RoleBinding that binds more than the chart owns: a Role that the same render did not make (a
// Role of the namespace that a user or the cluster admin made), or a ServiceAccount that it did not render either (the
// default ServiceAccount of the namespace, which every pod without one runs as).
func (res *Result) dropUnsoundBindings() {
	roles, accounts := map[string]bool{}, map[string]bool{}
	for _, o := range res.Objects {
		switch {
		case o.GetKind() == kindRole && o.GroupVersionKind().Group == rbacGroup:
			roles[o.GetName()] = true
		case o.GetKind() == kindServiceAccount && o.GroupVersionKind().Group == "":
			accounts[o.GetName()] = true
		}
	}
	kept := res.Objects[:0]
	for _, o := range res.Objects {
		if o.GetKind() == kindRoleBinding && o.GroupVersionKind().Group == rbacGroup {
			if reason := unsoundBinding(o.Unstructured, roles, accounts); reason != "" {
				res.Refused = append(res.Refused, Refusal{Template: o.Template, Kind: o.GroupVersionKind(), Name: o.GetName(),
					Reason: reason})
				continue
			}
		}
		kept = append(kept, o)
	}
	res.Objects = kept
}

func unsoundBinding(o *unstructured.Unstructured, roles, accounts map[string]bool) string {
	kind, _, _ := unstructured.NestedString(o.Object, "roleRef", "kind")
	name, _, _ := unstructured.NestedString(o.Object, "roleRef", "name")
	if kind == kindRole && !roles[name] {
		return "a RoleBinding to the Role " + name + ", which this chart does not render, is not allowed"
	}
	subjects, _, _ := unstructured.NestedSlice(o.Object, "subjects")
	for _, sub := range subjects {
		subject, _ := sub.(map[string]any)
		if subjectName, _ := subject["name"].(string); !accounts[subjectName] {
			return "a RoleBinding to the ServiceAccount " + subjectName + ", which this chart does not render, is not allowed"
		}
	}
	return ""
}

// NotAllowedError lists the values that the list of an app does not allow, when the render refuses them (Input.RefuseNotAllowed):
// the paths, sorted, never a value.
type NotAllowedError struct{ Paths []string }

func (e *NotAllowedError) Error() string {
	return "values that the list does not allow: " + strings.Join(e.Paths, ", ")
}

// prefixedPaths puts prefix before each path.
func prefixedPaths(prefix string, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = prefix + p
	}
	return out
}

// unprefixed takes back the prefixes of prefixedPaths: a dropped value is reported by its path alone, as before.
func unprefixed(paths []string, suitePrefix string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimPrefix(strings.TrimPrefix(p, suitePrefix), "spec.values.")
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}
