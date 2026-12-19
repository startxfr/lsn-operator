/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	c "github.com/startxfr/lsn-operator/internal/apps/connection"
)

// Expected is what the pods of a Grist app are, whole: the operator writes it from the Params, not from the chart, so the check is not the chart agreeing with itself. A pod
// that has more (another variable, volume, container, hook, host namespace) or less (a pin missing) than this is refused: the rule is the set, not a list of what is forbidden.
type Expected struct {
	Name      string
	OpenShift bool
	// CASecret is the Secret of the CA of Keycloak mounted for Node: empty when there is none.
	CASecret string
	// Env of the container of each role: home servers (a Deployment <Name>-home) and doc workers (a StatefulSet <Name>-doc).
	Env map[string]map[string]envWant
}

// envWant is one variable: a literal (an empty value is one too), a key of a Secret, or a field of the pod.
type envWant struct {
	value     string
	secret    string
	key       string
	fieldPath string
}

const (
	// field names of a pod and of a volume that the checks read more than once
	keyEphemeral  = "ephemeralContainers"
	keyInit       = "initContainers"
	volPersist    = "persist"
	keyRunAsUser  = "runAsUser"
	keyRunAsGroup = "runAsGroup"

	roleHome = "home"
	roleDoc  = "doc"
	// the name of the one container of each workload
	containerName = "grist"
)

func litVal(v string) envWant           { return envWant{value: v} }
func refVal(secret, key string) envWant { return envWant{secret: secret, key: key} }
func fieldVal(path string) envWant      { return envWant{fieldPath: path} }
func (w envWant) isSecret() bool        { return w.secret != "" }
func (w envWant) isField() bool         { return w.fieldPath != "" }
func (w envWant) isLiteral() bool       { return !w.isSecret() && !w.isField() }

// ExpectedFor computes the pods of a Grist app from its Params.
func ExpectedFor(p Params) *Expected {
	conn := p.Connections
	gen := GeneratedSecretName(p.Name)
	host, port, ssl, _ := storageParts(p.Storage.Endpoint)
	common := map[string]envWant{
		EnvBootKey:                  refVal(gen, KeyBootKey),
		"GRIST_SESSION_SECRET":      refVal(gen, KeySession),
		"ALLOWED_WEBHOOK_DOMAINS":   litVal(""),
		"APP_UNTRUSTED_URL":         litVal("https://" + p.UntrustedHostname),
		"GRIST_SINGLE_ORG":          litVal(p.SingleOrg),
		EnvRequestFunc:              litVal(valFalse),
		EnvWidgetList:               litVal(""),
		"TYPEORM_TYPE":              litVal("postgres"),
		"TYPEORM_LOGGING":           litVal(valFalse),
		"GRIST_DOCS_MINIO_ENDPOINT": litVal(host),
		"GRIST_DOCS_MINIO_PORT":     litVal(port),
		"GRIST_DOCS_MINIO_USE_SSL":  litVal(map[bool]string{true: "1", false: "0"}[ssl]),
	}
	if conn.Database != nil {
		for name, key := range map[string]string{"TYPEORM_HOST": c.KeyHost, "TYPEORM_PORT": c.KeyPort, "TYPEORM_DATABASE": c.KeyDBName,
			"TYPEORM_USERNAME": c.KeyUsername, "TYPEORM_PASSWORD": c.KeyPassword} {
			common[name] = refVal(conn.Database.Name, key)
		}
	}
	if conn.Cache != nil {
		common["REDIS_URL"] = refVal(conn.Cache.Name, c.KeyURL)
	}
	if conn.ObjectStorage != nil {
		for name, key := range map[string]string{"GRIST_DOCS_MINIO_BUCKET": c.KeyBucket, "GRIST_DOCS_MINIO_ACCESS_KEY": c.KeyAccessKey,
			"GRIST_DOCS_MINIO_SECRET_KEY": c.KeySecretKey} {
			common[name] = refVal(conn.ObjectStorage.Name, key)
		}
	}
	for _, pin := range pinTable(EffectParams{HomeURL: "https://" + p.Hostname, AdminEmail: p.AdminEmail}) {
		common[pin.name] = litVal(pin.want)
	}
	clone := func() map[string]envWant {
		out := make(map[string]envWant, len(common)+8)
		for k, v := range common {
			out[k] = v
		}
		return out
	}
	home, doc := clone(), clone()
	home["GRIST_SERVERS"] = litVal("home,static")
	home["GRIST_OIDC_IDP_ISSUER"] = litVal(p.OIDC.Issuer)
	ca := ""
	if conn.OIDC != nil {
		home["GRIST_OIDC_IDP_CLIENT_ID"] = refVal(conn.OIDC.Name, c.KeyClientID)
		home["GRIST_OIDC_IDP_CLIENT_SECRET"] = refVal(conn.OIDC.Name, c.KeyClientSecret)
		if p.OIDC.CA {
			ca = conn.OIDC.Name
			home["NODE_EXTRA_CA_CERTS"] = litVal(caMountPath + "/" + c.KeyCACert)
		}
	}
	doc["POD_NAME"] = fieldVal("metadata.name")
	doc["POD_NAMESPACE"] = fieldVal("metadata.namespace")
	doc["GRIST_SERVERS"] = litVal("docs")
	doc["GRIST_DOC_WORKER_ID"] = litVal("$(POD_NAME)")
	doc["APP_DOC_URL"] = litVal("https://$(POD_NAME)." + p.WorkersDomain)
	doc["APP_DOC_INTERNAL_URL"] = litVal("http://$(POD_NAME)." + p.Name + "-doc.$(POD_NAMESPACE).svc:8484")
	return &Expected{Name: p.Name, OpenShift: p.OpenShift, CASecret: ca, Env: map[string]map[string]envWant{roleHome: home, roleDoc: doc}}
}

// caMountPath is where the CA of Keycloak is mounted in the home servers.
const caMountPath = "/etc/lsn/oidc-ca"

// workloadRole says which workload of the app an object is, or "" when it is none that the operator renders.
func (e *Expected) workloadRole(kind, name string) string {
	switch {
	case kind == "Deployment" && name == e.Name+"-home":
		return roleHome
	case kind == "StatefulSet" && name == e.Name+"-doc":
		return roleDoc
	}
	return ""
}

// expectedViolations checks the pod of every workload of the app against Expected. Messages name the object, the container, the variable or the field, never a value.
func expectedViolations(objs []*unstructured.Unstructured, p EffectParams) []string {
	e := p.Expect
	var out []string
	seen := map[string]bool{}
	for _, u := range objs {
		path, isPodKind := podSpecPaths[u.GetKind()]
		if !isPodKind {
			continue
		}
		where := u.GetKind() + "/" + u.GetName()
		if u.GetKind() == "Pod" {
			out = append(out, podObjectViolations(where, u, p)...)
			continue
		}
		role := e.workloadRole(u.GetKind(), u.GetName())
		if role == "" {
			out = append(out, where+": a workload that the operator did not render for this app")
			continue
		}
		seen[role] = true
		spec, _, _ := unstructured.NestedMap(u.Object, path...)
		out = append(out, podViolations(where, spec, role, p)...)
		if role == roleDoc {
			out = append(out, claimViolations(where, u)...)
		}
	}
	return out
}

// podObjectViolations checks a Pod of the app as the cluster holds it (read by its labels): what a workload controller, an admission webhook or a person made of it. A Pod has what the
// cluster adds (the user that an SCC gives, the node), so the securityContext fields and the mounts of the template are not compared; the containers, the images, the variables, the volumes
// and the host namespaces are, and a container that an injector added, or an init or ephemeral container, is a refusal.
func podObjectViolations(where string, u *unstructured.Unstructured, p EffectParams) []string {
	e := p.Expect
	role, _, _ := unstructured.NestedString(u.Object, "metadata", "labels", "app.kubernetes.io/component")
	if role != roleHome && role != roleDoc {
		return []string{where + ": a pod of the app that the operator did not render"}
	}
	spec, _, _ := unstructured.NestedMap(u.Object, "spec")
	var out []string
	bad := func(format string, args ...any) { out = append(out, where+": "+fmt.Sprintf(format, args...)) }
	if got, _ := spec["serviceAccountName"].(string); got != e.Name {
		bad("serviceAccountName is not the service account of the app")
	}
	if got, ok := spec["automountServiceAccountToken"].(bool); !ok || got {
		bad("automountServiceAccountToken is not false: the pod holds no token of the cluster")
	}
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"} {
		if v, ok := spec[f].(bool); ok && v {
			bad("%s is true", f)
		}
	}
	for _, f := range []string{keyInit, keyEphemeral, "hostAliases"} {
		if v, set := spec[f]; set && !emptyValue(v) {
			bad("%s is set; the operator renders none", f)
		}
	}
	for _, it := range asList(spec["volumes"]) {
		v, _ := it.(map[string]any)
		name, _ := v["name"].(string)
		switch {
		case name == volPersist && (sourceOnly(v, "emptyDir") || sourceOnly(v, "persistentVolumeClaim")):
		case name == "oidc-ca" && role == roleHome && e.CASecret != "" && sourceOnly(v, "secret") && secretVolumeName(v) == e.CASecret:
		default:
			bad("the volume %s is not one that the operator renders", name)
		}
	}
	containers := asList(spec["containers"])
	if len(containers) != 1 {
		bad("the pod has %d containers, want the one container of Grist", len(containers))
		return out
	}
	ct, _ := containers[0].(map[string]any)
	if name, _ := ct["name"].(string); name != containerName {
		bad("the container is not named %s", containerName)
	}
	out = append(out, envEqualViolations(where+", container "+containerName, ct, e.Env[role])...)
	return out
}

// RequireWorkloads lists the workloads of the app that are missing from the objects, so that a check that sees a part of the app does not pass: the home servers and the doc workers
// must both be there.
func RequireWorkloads(objs []*unstructured.Unstructured, p EffectParams) []string {
	var out []string
	have := map[string]bool{}
	for _, u := range objs {
		have[u.GetKind()+"/"+u.GetName()] = true
	}
	for _, w := range []string{"Deployment/" + p.Expect.Name + "-home", "StatefulSet/" + p.Expect.Name + "-doc"} {
		if !have[w] {
			out = append(out, w+": the workload is missing")
		}
	}
	// A check that saw no container of Grist saw nothing of what it guards.
	seen := false
	for _, u := range objs {
		path, ok := podSpecPaths[u.GetKind()]
		if !ok {
			continue
		}
		spec, _, _ := unstructured.NestedMap(u.Object, path...)
		for _, ct := range asList(spec["containers"]) {
			if image, _ := ct.(map[string]any)["image"].(string); slices.Contains(p.Images, image) {
				seen = true
			}
		}
	}
	if !seen {
		out = append(out, "no container with the image of Grist was found: the check saw nothing")
	}
	return out
}

func podViolations(where string, spec map[string]any, role string, p EffectParams) []string {
	e := p.Expect
	var out []string
	bad := func(format string, args ...any) { out = append(out, where+": "+fmt.Sprintf(format, args...)) }
	if got, _ := spec["serviceAccountName"].(string); got != e.Name {
		bad("serviceAccountName is not the service account of the app")
	}
	if got, ok := spec["automountServiceAccountToken"].(bool); !ok || got {
		bad("automountServiceAccountToken is not false: the pods hold no token of the cluster")
	}
	for _, f := range []string{"hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"} {
		if v, ok := spec[f].(bool); ok && v {
			bad("%s is true", f)
		}
	}
	for _, f := range []string{"hostAliases", "runtimeClassName", "dnsConfig", "overhead", keyEphemeral, keyInit, "resourceClaims", "schedulingGates", "affinity"} {
		if v, set := spec[f]; set && !emptyValue(v) {
			bad("%s is set; the operator renders none", f)
		}
	}
	if sc, _ := spec["securityContext"].(map[string]any); !samePodSecurity(sc, e) {
		bad("the pod securityContext is not the one of the operator")
	}
	out = append(out, volumeViolations(where, spec, role, e)...)
	containers, _ := spec["containers"].([]any)
	if len(containers) != 1 {
		bad("the pod has %d containers, want the one container of Grist", len(containers))
		return out
	}
	ct, _ := containers[0].(map[string]any)
	out = append(out, containerPodViolations(where, ct, role, p)...)
	return out
}

func emptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

// samePodSecurity: on Kubernetes the numeric user (and nothing else but the group 0 that is the default), on OpenShift none: the SCC gives the user.
func samePodSecurity(sc map[string]any, e *Expected) bool {
	for k, v := range sc {
		switch {
		case k == keyRunAsUser && !e.OpenShift && numberIs(v, KubernetesUser):
		case k == keyRunAsGroup && numberIs(v, 0) && !e.OpenShift:
		case k == "fsGroup" && numberIs(v, 0):
		case k == "seccompProfile":
			// the runtime default is what the chart sets on the container; at the pod level it is harmless
		case emptyValue(v):
		default:
			return false
		}
	}
	return true
}

func numberIs(v any, n int64) bool {
	switch t := v.(type) {
	case int64:
		return t == n
	case float64:
		return int64(t) == n
	case int:
		return int64(t) == n
	}
	return false
}

// volumeViolations: the volumes are exactly persist (an empty directory for the home servers, the claim of the StatefulSet for the doc workers, which is not in the pod template) and, when
// there is a CA, the CA of Keycloak from the Secret that the operator names.
func volumeViolations(where string, spec map[string]any, role string, e *Expected) []string {
	var out []string
	vols, _ := spec["volumes"].([]any)
	seen := map[string]bool{}
	for _, it := range vols {
		v, _ := it.(map[string]any)
		name, _ := v["name"].(string)
		seen[name] = true
		switch {
		case name == volPersist && role == roleHome && sourceOnly(v, "emptyDir"):
		case name == "oidc-ca" && role == roleHome && e.CASecret != "" && sourceOnly(v, "secret") && secretVolumeName(v) == e.CASecret:
		default:
			out = append(out, where+": the volume "+name+" is not one that the operator renders")
		}
	}
	if role == roleHome && !seen[volPersist] {
		out = append(out, where+": the volume persist is missing")
	}
	if role == roleHome && e.CASecret != "" && !seen["oidc-ca"] {
		out = append(out, where+": the volume of the CA of Keycloak is missing")
	}
	return out
}

// sourceOnly: the volume has no source but this one (a name, and the one source).
func sourceOnly(v map[string]any, source string) bool {
	if _, ok := v[source]; !ok {
		return false
	}
	for k := range v {
		if k != "name" && k != source {
			return false
		}
	}
	return true
}

func secretVolumeName(v map[string]any) string {
	s, _ := v["secret"].(map[string]any)
	n, _ := s["secretName"].(string)
	return n
}

// claimViolations: the volume claim templates of the doc workers are the one claim persist.
func claimViolations(where string, u *unstructured.Unstructured) []string {
	claims, _, _ := unstructured.NestedSlice(u.Object, "spec", "volumeClaimTemplates")
	if len(claims) != 1 {
		return []string{where + ": the doc workers have " + fmt.Sprint(len(claims)) + " volume claims, want the claim persist"}
	}
	meta, _ := claims[0].(map[string]any)["metadata"].(map[string]any)
	if name, _ := meta["name"].(string); name != volPersist {
		return []string{where + ": the volume claim is not persist"}
	}
	return nil
}

func containerPodViolations(where string, ct map[string]any, role string, p EffectParams) []string {
	e := p.Expect
	who := where + ", container " + containerName
	var out []string
	bad := func(format string, args ...any) { out = append(out, who+": "+fmt.Sprintf(format, args...)) }
	if name, _ := ct["name"].(string); name != containerName {
		bad("the container is not named %s", containerName)
	}
	for _, f := range []string{"lifecycle", "envFrom", "command", "args", "workingDir", "stdin", "tty", "volumeDevices", "resizePolicy", "restartPolicy"} {
		if v, set := ct[f]; set && !emptyValue(v) && v != false {
			bad("%s is set; the operator renders none", f)
		}
	}
	for _, probe := range []string{"readinessProbe", "livenessProbe", "startupProbe"} {
		if pr, ok := ct[probe].(map[string]any); ok {
			for _, handler := range []string{"exec", "tcpSocket", "grpc"} {
				if _, set := pr[handler]; set {
					bad("%s uses %s: only an HTTP probe is allowed", probe, handler)
				}
			}
		}
	}
	for _, it := range asList(ct["ports"]) {
		port, _ := it.(map[string]any)
		for _, f := range []string{"hostPort", "hostIP"} {
			if v, set := port[f]; set && !emptyValue(v) && !numberIs(v, 0) {
				bad("a port sets %s", f)
			}
		}
	}
	if sc, _ := ct["securityContext"].(map[string]any); !containerSecurityOK(sc) {
		bad("the container securityContext is not the unprivileged one of the operator")
	}
	mounts := map[string]string{volPersist: "/persist"}
	if role == roleHome && e.CASecret != "" {
		mounts["oidc-ca"] = caMountPath
	}
	got := map[string]string{}
	for _, it := range asList(ct["volumeMounts"]) {
		m, _ := it.(map[string]any)
		n, _ := m["name"].(string)
		path, _ := m["mountPath"].(string)
		got[n] = path
		if sp, _ := m["subPath"].(string); sp != "" {
			bad("the mount %s has a subPath", n)
		}
	}
	for n, path := range got {
		if mounts[n] != path {
			bad("the mount %s is not one that the operator renders", n)
		}
	}
	for n := range mounts {
		if _, ok := got[n]; !ok {
			bad("the mount %s is missing", n)
		}
	}
	out = append(out, envEqualViolations(who, ct, e.Env[role])...)
	return out
}

func asList(v any) []any { l, _ := v.([]any); return l }

// containerSecurityOK: no privilege, no added capability, no escalation. The chart also drops every capability and sets the runtime seccomp profile; those are not asserted one by one
// (a pod that keeps a capability that the container did not use is not a finding), but a privileged container or an added capability is.
func containerSecurityOK(sc map[string]any) bool {
	if v, ok := sc["privileged"].(bool); ok && v {
		return false
	}
	if v, ok := sc["allowPrivilegeEscalation"].(bool); !ok || v {
		return false
	}
	if caps, _ := sc["capabilities"].(map[string]any); len(asList(caps["add"])) > 0 {
		return false
	}
	for _, f := range []string{"procMount", keyRunAsUser, keyRunAsGroup, "seLinuxOptions", "windowsOptions", "appArmorProfile"} {
		if v, set := sc[f]; set && !emptyValue(v) {
			return false
		}
	}
	return true
}

// envEqualViolations: the variables of the container are exactly the expected ones, each with its value, or its Secret and key, or its field, and a reference to a Secret is not optional.
func envEqualViolations(who string, ct map[string]any, want map[string]envWant) []string {
	var out []string
	seen := map[string]int{}
	for _, it := range asList(ct["env"]) {
		m, _ := it.(map[string]any)
		name, _ := m["name"].(string)
		seen[name]++
		w, known := want[name]
		switch {
		case !known:
			out = append(out, who+": the variable "+name+" is not one that the operator renders")
		case !envMatches(m, w):
			out = append(out, who+": the variable "+name+" is not what the operator renders for it")
		}
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		switch seen[n] {
		case 0:
			out = append(out, who+": the variable "+n+" is missing")
		case 1:
		default:
			out = append(out, who+": the variable "+n+" is set more than once")
		}
	}
	return out
}

func envMatches(m map[string]any, w envWant) bool {
	vf, hasFrom := m["valueFrom"].(map[string]any)
	switch {
	case w.isLiteral():
		v, _ := m["value"].(string)
		return !hasFrom && v == w.value
	case w.isSecret():
		if v, set := m["value"]; set && v != "" {
			return false
		}
		ref, _ := vf["secretKeyRef"].(map[string]any)
		name, _ := ref["name"].(string)
		key, _ := ref["key"].(string)
		opt, _ := ref["optional"].(bool)
		return hasFrom && len(vf) == 1 && name == w.secret && key == w.key && !opt
	default:
		ref, _ := vf["fieldRef"].(map[string]any)
		path, _ := ref["fieldPath"].(string)
		return hasFrom && len(vf) == 1 && path == w.fieldPath
	}
}

// SecretTargetsOf lists the Secrets that the pods of the app read (the connections, the generated Secret, the CA): what a NetworkPolicy, a review or a test reads to know the reach of the
// pods. Names only.
func (e *Expected) SecretTargetsOf(role string) []string {
	set := map[string]bool{}
	for _, w := range e.Env[role] {
		if w.isSecret() {
			set[w.secret] = true
		}
	}
	if role == roleHome && e.CASecret != "" {
		set[e.CASecret] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// String names the roles for a message.
func (e *Expected) String() string {
	return strings.Join([]string{e.Name + "-home", e.Name + "-doc"}, ", ")
}
