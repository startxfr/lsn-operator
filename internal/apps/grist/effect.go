/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package grist holds what the operator knows about Grist as an app of the Suite (ADR-0031).
package grist

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Environment variables of Grist that the operator owns (ADR-0031, requirements 1, 3, 5, 9, 11, 12).
const (
	EnvSandbox        = "GRIST_SANDBOX_FLAVOR"
	EnvBootKey        = "GRIST_BOOT_KEY"
	EnvDefaultEmail   = "GRIST_DEFAULT_EMAIL"
	EnvSupportEmail   = "GRIST_SUPPORT_EMAIL"
	EnvAdminEmail     = "GRIST_ADMIN_EMAIL"
	EnvWidgetList     = "GRIST_WIDGET_LIST_URL"
	EnvForceLogin     = "GRIST_FORCE_LOGIN"
	EnvAnonPlayground = "GRIST_ANON_PLAYGROUND"
	EnvInService      = "GRIST_IN_SERVICE"
	EnvTelemetry      = "GRIST_TELEMETRY_LEVEL"
	EnvIgnoreEmail    = "GRIST_OIDC_SP_IGNORE_EMAIL_VERIFIED"
	EnvRequestFunc    = "GRIST_ENABLE_REQUEST_FUNCTION"
	EnvHomeURL        = "APP_HOME_URL"
	EnvLoginSystem    = "GRIST_LOGIN_SYSTEM_TYPE"
	EnvServerEdition  = "GRIST_SERVER_EDITION"
	EnvOrgCreation    = "GRIST_ORG_CREATION_ANYONE"
	EnvPersonalOrgs   = "GRIST_PERSONAL_ORGS"
	EnvGetGristSecret = "GRIST_GETGRISTCOM_SECRET"
	EnvExtEditionURL  = "GRIST_EXT_FULL_EDITION_BASE_URL"
	EnvMCP            = "GRIST_MCP_ENABLED"
	EnvSessionSecret  = "GRIST_SESSION_SECRET"
	// The image can set these three, and the environment of the pod wins over the ENV of the image: the full-edition image sets the switch of the edition, which wins over
	// GRIST_SERVER_EDITION; the version check comes from a build argument (true for the image of the full edition).
	EnvForceEnterprise = "GRIST_FORCE_ENABLE_ENTERPRISE"
	EnvVersionCheck    = "GRIST_ALLOW_AUTOMATIC_VERSION_CHECKING"
	EnvNodeEnv         = "NODE_ENV"

	// SandboxFlavor is the only sandbox of the first version: it needs no privilege ([ADR-0023]).
	SandboxFlavor = "pyodide"

	valFalse = "false"

	// The reserved addresses (RFC 2606, .invalid) that nobody can hold: the administrator when no address is configured, the support user
	// and the default e-mail. They are three different addresses on purpose: the support user may add or remove everyone on a resource, so
	// it must never be the administrator.
	SentinelAdmin   = "no-admin@grist.invalid"
	SentinelSupport = "no-support@grist.invalid"
	SentinelDefault = "no-default@grist.invalid"
)

// EffectParams says what the operator expects of the pods of a Grist app. The check reads the EFFECT, the container specs of the objects as
// they are (rendered, or read back from the cluster after the apply), whatever layer wrote them: a chart value, a user value, a patch, a
// later edit.
type EffectParams struct {
	// Images are the images that run Grist, by digest: the community image, or the image of the full edition of the platform list.
	Images []string
	// HelperImages are the images of the containers that are not Grist (a wait for a dependency, say). A container whose image is in
	// neither list is refused: it is a sidecar or an extra container that nothing planned.
	HelperImages []string
	// BootKeySecret is the Secret, made by the operator, that GRIST_BOOT_KEY may be read from. Empty: the variable is refused.
	BootKeySecret string
	// Expect, when set, is the whole of what the pods are (ExpectedFor): the check then compares the set, and not only the rules below.
	Expect *Expected
	// HomeURL is the https URL of the main host, the value of APP_HOME_URL: it must be the host of the route.
	HomeURL string
	// DatabaseSSLMode is the value of PGSSLMODE that the operator decided (verify-full or disable). Empty counts as verify-full, the strict one; PGSSLROOTCERT is pinned with verify-full only.
	DatabaseSSLMode string
	// AdminEmail is the address of the first administrator, or empty for the reserved address.
	AdminEmail string
	// WidgetListURL is a pinned internal widget list. Empty: GRIST_WIDGET_LIST_URL must be absent or empty.
	WidgetListURL string
	// EnvFromNames are the Secrets and ConfigMaps, made by the operator, that envFrom may name. Everything else is refused: an envFrom
	// can set any variable, the boot key and the sandbox included.
	EnvFromNames []string
	// GristCommand and GristArgs are the only command and args that a Grist container may carry. Empty: the entrypoint of the image.
	GristCommand []string
	GristArgs    []string
	// Rendered are the Deployment and the StatefulSet of the render that the objects read from the cluster are compared with, for what the render decides from the values (the replicas, the
	// resources) and for what the chart renders as it is (the probes, the labels, the selector, the claims): review C-3 of lsn-security. Nil for the check of the render itself.
	Rendered []*unstructured.Unstructured
}

// isGristImage: the image is one of the images that run Grist. An empty image is never one, whatever the list holds: a container with no image field would count as Grist (review S-C).
func (p EffectParams) isGristImage(image string) bool {
	return image != "" && slices.Contains(p.Images, image)
}

const (
	kindPod         = "Pod"
	keyArgs         = "args"
	keyImage        = "image"
	keyLiveness     = "livenessProbe"
	keyTermPath     = "terminationMessagePath"
	keyTermPolicy   = "terminationMessagePolicy"
	keyCommand      = "command"
	keyReadiness    = "readinessProbe"
	keyStartup      = "startupProbe"
	keyHost         = "host"
	keyPort         = "port"
	kindStatefulSet = "StatefulSet"
	kindReplicaSet  = "ReplicaSet"
	valTrue         = "true"
	keyName         = "name"
	keyFSGroup      = "fsGroup"
	keySpec         = "spec"
	keyTemplate     = "template"
)

var (
	templatePath = []string{keySpec, keyTemplate, keySpec}
	podSpecPaths = map[string][]string{
		kindPod:       {keySpec},
		"Deployment":  templatePath,
		"StatefulSet": templatePath,
		"DaemonSet":   templatePath,
		"ReplicaSet":  templatePath,
		"Job":         templatePath,
		"CronJob":     {keySpec, "jobTemplate", keySpec, keyTemplate, keySpec},
	}
)

var secretLike = regexp.MustCompile(`(?i)secret|password|passwd|token|(^|_)key($|_)|credential|(^|_)(redis|database|db)_url$`)

// LiveFacts is what the operator learned about the Pods and the ReplicaSets that it read, from the workloads of the app.
type LiveFacts struct {
	// Live is true when the Pods were read from the cluster: then a Pod that no workload of the app controls is a refusal.
	Live bool
	// Workloads names, for each Pod and each ReplicaSet that a workload of the app controls (key Kind/name), that workload as Kind/name. A ReplicaSet is matched by UID: its controller reference names
	// the UID of a rendered Deployment, and the Deployment's selector listed it. A Pod is matched through its own controller reference and its pod-template-hash label, which are its writer's: they name
	// a ReplicaSet of that set (by UID, and its hash), or the rendered StatefulSet (by UID) under an ordinal below its replicas. So a Pod that claims a workload is checked as one of its Pods, in full; it
	// never chooses the rules (the role comes from the workload, review Q5).
	Workloads map[string]string
}

// ObjectFindings are the violations of one object that a workload of the app controls, and that workload (Kind/name).
type ObjectFindings struct {
	Workload   string
	Violations []string
}

// Findings sorts what a check of the objects read from the cluster found. Objects holds, by object (Kind/name), the violations of each Pod and ReplicaSet that a workload of the app controls: the reconciler
// decides whether such an object is the render before, inside a rollout that the operator started. Other holds every other violation: a refusal whatever the rollout.
type Findings struct {
	Objects map[string]ObjectFindings
	Other   []string
}

// All lists every violation of the findings, sorted.
func (f Findings) All() []string {
	out := slices.Clone(f.Other)
	for _, o := range f.Objects {
		out = append(out, o.Violations...)
	}
	sort.Strings(out)
	return out
}

// EffectViolations lists what the pods of the objects break. It never prints a value: a message names the object, the container and the
// variable. A list that is empty means the effect is as the operator wants it.
func EffectViolations(objs []*unstructured.Unstructured, p EffectParams) []string {
	return EffectViolationsLive(objs, p, LiveFacts{})
}

// EffectViolationsLive is EffectViolations for objects that were read from the cluster, with what the operator learned from their controllers (see LiveFacts).
func EffectViolationsLive(objs []*unstructured.Unstructured, p EffectParams, facts LiveFacts) []string {
	return LiveFindings(objs, p, facts).All()
}

// LiveFindings checks the objects as EffectViolationsLive does, and sorts the violations (see Findings). A Pod or a ReplicaSet of an older revision is compared with the render in full: nothing is relaxed for it.
func LiveFindings(objs []*unstructured.Unstructured, p EffectParams, facts LiveFacts) Findings {
	f := Findings{Objects: map[string]ObjectFindings{}}
	for _, u := range objs {
		v := objectViolations(u, p, facts)
		key := u.GetKind() + "/" + u.GetName()
		if w := facts.Workloads[key]; facts.Live && w != "" && (u.GetKind() == kindPod || u.GetKind() == kindReplicaSet) {
			if len(v) > 0 {
				sort.Strings(v)
				f.Objects[key] = ObjectFindings{Workload: w, Violations: v}
			}
			continue
		}
		f.Other = append(f.Other, v...)
	}
	if p.Expect != nil {
		f.Other = append(f.Other, RequireWorkloads(objs, p)...)
	}
	f.Other = append(f.Other, exposureViolations(objs, p)...)
	sort.Strings(f.Other)
	return f
}

// objectViolations checks one object: every container of its pod spec, and the pod spec against Expected.
func objectViolations(u *unstructured.Unstructured, p EffectParams, facts LiveFacts) []string {
	path, ok := podSpecPaths[u.GetKind()]
	if !ok {
		return nil
	}
	spec, found, _ := unstructured.NestedMap(u.Object, path...)
	if !found {
		return nil
	}
	where := u.GetKind() + "/" + u.GetName()
	var out []string
	if facts.Live && (u.GetKind() == kindPod || u.GetKind() == kindReplicaSet) && facts.Workloads[where] == "" {
		out = append(out, where+": no workload of the app controls it")
	}
	for _, list := range []string{"containers", keyInit, keyEphemeral} {
		items, _ := spec[list].([]any)
		for _, it := range items {
			c, ok := it.(map[string]any)
			if !ok {
				out = append(out, where+": a "+list+" entry is not an object")
				continue
			}
			out = append(out, containerViolations(where, list, c, p)...)
		}
	}
	if p.Expect != nil {
		out = append(out, expectedObjectViolations(u, p, facts)...)
	}
	return out
}

func containerViolations(where, list string, c map[string]any, p EffectParams) []string {
	name, _ := c["name"].(string)
	who := fmt.Sprintf("%s, %s %s", where, strings.TrimSuffix(list, "s"), name)
	image, _ := c[keyImage].(string)
	isGrist := p.isGristImage(image)
	var out []string
	if list == keyEphemeral {
		out = append(out, who+": an ephemeral container is not part of the app")
	}
	if image == "" {
		out = append(out, who+": the container has no image")
	}
	if !isGrist && (image == "" || !slices.Contains(p.HelperImages, image)) {
		out = append(out, who+": its image is not one of the images that the operator planned for Grist")
	}
	out = append(out, envFromViolations(who, c, p)...)
	env := envByName(c)
	out = append(out, secretViolations(who, c)...)
	out = append(out, expansionViolations(who, c)...)
	out = append(out, commonEnvViolations(who, env, p)...)
	if isGrist {
		out = append(out, gristEnvViolations(who, env, p)...)
		if !equalStrings(stringList(c[keyCommand]), p.GristCommand) {
			out = append(out, who+": command is not the entrypoint of the image")
		}
		if !equalStrings(stringList(c[keyArgs]), p.GristArgs) {
			out = append(out, who+": args are not those of the operator")
		}
	}
	return out
}

// envByName reads the env entries of a container; a name that appears twice is kept as a list, so that a second definition is seen.
func envByName(c map[string]any) map[string][]map[string]any {
	out := map[string][]map[string]any{}
	items, _ := c["env"].([]any)
	for _, it := range items {
		if m, ok := it.(map[string]any); ok {
			n, _ := m["name"].(string)
			out[n] = append(out[n], m)
		}
	}
	return out
}

func envFromViolations(who string, c map[string]any, p EffectParams) []string {
	var out []string
	items, _ := c["envFrom"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		ref := ""
		for _, kind := range []string{"secretRef", "configMapRef"} {
			if r, ok := m[kind].(map[string]any); ok {
				ref, _ = r["name"].(string)
			}
		}
		if ref == "" || !slices.Contains(p.EnvFromNames, ref) {
			out = append(out, fmt.Sprintf("%s: envFrom names %q, which the operator did not make: it could set any variable", who, ref))
		}
	}
	return out
}

// secretViolations: a variable named like a secret is read from a Secret, never written as a literal.
func secretViolations(who string, c map[string]any) []string {
	var out []string
	items, _ := c["env"].([]any)
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		n, _ := m["name"].(string)
		if _, literal := m["value"]; literal && secretLike.MatchString(n) {
			if v, _ := m["value"].(string); v != "" {
				out = append(out, fmt.Sprintf("%s: %s holds a literal value, it must be read from a Secret", who, n))
			}
		}
	}
	return out
}

// docWorkerVariables are the only variables that may carry an expansion, and only of POD_NAME and POD_NAMESPACE (the two fields of the Pod that the doc role defines).
var (
	docWorkerVariables = []string{"GRIST_DOC_WORKER_ID", "APP_DOC_URL", "APP_DOC_INTERNAL_URL"}
	podExpansions      = strings.NewReplacer("$(POD_NAME)", "", "$(POD_NAMESPACE)", "")
)

// expansionViolations: a literal that holds $(NAME) is resolved by Kubernetes from the variables defined before it, a Secret included: through the host of an endpoint it would
// put the boot key in a variable that is not a secret. Refused in every literal, in the command and the args, but the three variables of the doc role (review N1).
func expansionViolations(who string, c map[string]any) []string {
	var out []string
	items, _ := c["env"].([]any)
	// POD_NAME and POD_NAMESPACE may be expanded only when they are the fields of the Pod that the doc role defines (review R3 of lsn-security).
	// Each of the two is defined once, and only by its field: a second definition (a literal after the field) would be what the expansion reads (review C7).
	fields, defined := map[string]string{}, map[string]int{}
	for _, it := range items {
		if m, ok := it.(map[string]any); ok {
			n, _ := m["name"].(string)
			defined[n]++
			if vf, _ := m["valueFrom"].(map[string]any); vf != nil {
				ref, _ := vf["fieldRef"].(map[string]any)
				fields[n], _ = ref["fieldPath"].(string)
			}
		}
	}
	podFields := fields["POD_NAME"] == "metadata.name" && fields["POD_NAMESPACE"] == "metadata.namespace" && defined["POD_NAME"] == 1 && defined["POD_NAMESPACE"] == 1
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		n, _ := m["name"].(string)
		v, _ := m["value"].(string)
		if podFields && slices.Contains(docWorkerVariables, n) {
			v = podExpansions.Replace(v)
		}
		if strings.Contains(v, expansion) {
			out = append(out, who+": "+n+" holds a variable expansion, which Kubernetes would resolve from another variable")
		}
	}
	for _, it := range asList(c["volumeMounts"]) {
		if m, _ := it.(map[string]any); strings.Contains(fmt.Sprint(m["subPathExpr"]), expansion) {
			out = append(out, who+": a volume mount holds a variable expansion in subPathExpr")
		}
	}
	for _, list := range []string{keyCommand, keyArgs} {
		for _, a := range stringList(c[list]) {
			if strings.Contains(a, expansion) {
				out = append(out, who+": "+list+" holds a variable expansion")
				break
			}
		}
	}
	return out
}

// commonEnvViolations are the rules of every container of a Grist app, the helpers included.
func commonEnvViolations(who string, env map[string][]map[string]any, p EffectParams) []string {
	var out []string
	if entries := env[EnvBootKey]; len(entries) > 0 {
		if len(entries) != 1 || !fromSecret(entries[0], p.BootKeySecret, KeyBootKey) {
			out = append(out, who+": "+EnvBootKey+" is not read from the Secret that the operator made for it")
		}
	}
	if entries := env[EnvSessionSecret]; len(entries) > 0 {
		if len(entries) != 1 || !fromSecret(entries[0], p.BootKeySecret, KeySession) {
			out = append(out, who+": "+EnvSessionSecret+" is not read from the Secret that the operator made for it")
		}
	}
	// A container that is not a Grist container may carry a pinned variable only with the pinned value.
	for _, pin := range pinTable(p) {
		if entries := env[pin.name]; len(entries) > 0 && (len(entries) != 1 || pin.differs(entries[0])) {
			out = append(out, who+": "+pin.name+" is not the value that the operator pins")
		}
	}
	for _, n := range []string{EnvAnonPlayground, EnvRequestFunc} {
		if entries := env[n]; len(entries) > 0 && (len(entries) != 1 || literal(entries[0]) != valFalse) {
			out = append(out, who+": "+n+" is not false")
		}
	}
	if entries := env[EnvWidgetList]; len(entries) > 0 {
		if len(entries) != 1 || literal(entries[0]) != p.WidgetListURL {
			out = append(out, who+": "+EnvWidgetList+" is not empty or the pinned list of the operator")
		}
	}
	return out
}

// pin is a setting that Grist also reads from its database: the operator renders it in the env of every Grist container, with this value.
// The environment wins over the database, and a setting that is absent from it is open to the install administrator (requirement 16).
type pin struct{ name, want string }

// differs: the entry is not the pinned literal (an entry that reads its value from somewhere never is).
func (pn pin) differs(entry map[string]any) bool {
	v := literal(entry)
	return v == fromMarker || v != pn.want
}

// pinTable is the table of ADR-0031 (requirement 16), but for the boot key, which is read from a Secret. An empty value is a pin.
func pinTable(p EffectParams) []pin {
	admin := p.AdminEmail
	if admin == "" {
		admin = SentinelAdmin
	}
	pins := []pin{
		{EnvHomeURL, p.HomeURL},
		{EnvForceLogin, "true"},
		{EnvLoginSystem, "oidc"},
		{EnvSandbox, SandboxFlavor},
		{EnvServerEdition, "community"},
		{EnvAnonPlayground, valFalse},
		{EnvInService, "true"},
		{EnvAdminEmail, admin},
		{EnvOrgCreation, valFalse},
		{EnvPersonalOrgs, valFalse},
		{EnvGetGristSecret, ""},
		{EnvExtEditionURL, ""},
		{EnvIgnoreEmail, valFalse},
		{EnvSupportEmail, SentinelSupport},
		{EnvDefaultEmail, SentinelDefault},
		{EnvTelemetry, "off"},
		{EnvMCP, valFalse},
		{EnvForceEnterprise, valFalse},
		{EnvVersionCheck, valFalse},
		{EnvNodeEnv, "production"},
	}
	mode := p.DatabaseSSLMode
	if mode == "" {
		mode = SSLVerifyFull
	}
	pins = append(pins, pin{EnvSSLMode, mode})
	if mode == SSLVerifyFull {
		pins = append(pins, pin{EnvSSLRootCert, DatabaseCADir + "/ca.crt"})
	}
	return pins
}

// PinnedNames lists the variables that the operator pins, the boot key included: the table that a check of the settings list of the fork reads.
func PinnedNames() []string {
	pins := pinTable(EffectParams{})
	out := make([]string, 0, len(pins)+1)
	out = append(out, EnvBootKey)
	for _, pin := range pins {
		out = append(out, pin.name)
	}
	sort.Strings(out)
	return out
}

// gristEnvViolations are the rules of the containers that run Grist: every pin is present once with its value (a name with no value and no
// valueFrom is the empty value: an applied empty value is read back like that), and the boot key is read from the Secret of the operator.
func gristEnvViolations(who string, env map[string][]map[string]any, p EffectParams) []string {
	var out []string
	for _, pin := range pinTable(p) {
		entries := env[pin.name]
		switch {
		case len(entries) == 0:
			out = append(out, who+": "+pin.name+" is missing; the operator pins it")
		case len(entries) != 1 || pin.differs(entries[0]):
			out = append(out, who+": "+pin.name+" is not set once, as a literal, to the value that the operator pins")
		}
	}
	if len(env[EnvBootKey]) == 0 {
		out = append(out, who+": "+EnvBootKey+" is missing; it is read from the Secret that the operator made for it")
	}
	return out
}

// fromMarker is what literal says for an entry that reads its value from somewhere (valueFrom): never equal to a value.
const fromMarker = "\x00from"

func literal(m map[string]any) string {
	if _, from := m["valueFrom"]; from {
		return fromMarker
	}
	v, _ := m["value"].(string)
	return v
}

// fromSecret: the variable is read from the key of the Secret that the operator made for it, and the reference is not optional (an optional reference to a missing key gives an
// empty variable, which is how a key that is not the one asked for would pass).
func fromSecret(m map[string]any, secret, key string) bool {
	if secret == "" {
		return false
	}
	if _, lit := m["value"]; lit {
		return false
	}
	vf, _ := m["valueFrom"].(map[string]any)
	ref, _ := vf["secretKeyRef"].(map[string]any)
	name, _ := ref["name"].(string)
	k, _ := ref["key"].(string)
	opt, _ := ref["optional"].(bool)
	return name == secret && k == key && !opt
}

func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, _ := it.(string)
		out = append(out, s)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return slices.Equal(a, b)
}
