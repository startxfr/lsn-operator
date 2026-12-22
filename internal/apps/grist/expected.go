/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"maps"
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
	// DBCASecret is the Secret of the CA of the database mounted in every pod for the connection to PostgreSQL only: empty with an explicit disable.
	DBCASecret string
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
		for name, key := range map[string]string{"TYPEORM_DATABASE": c.KeyDBName, "TYPEORM_USERNAME": c.KeyUsername, "TYPEORM_PASSWORD": c.KeyPassword} {
			common[name] = refVal(conn.Database.Name, key)
		}
		// The server is a literal of the pods, decided with the TLS mode (the chart values database.host and database.port).
		common["TYPEORM_HOST"], common["TYPEORM_PORT"] = litVal(p.DatabaseHost), litVal(p.DatabasePort)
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
	for _, pin := range pinTable(EffectParams{HomeURL: "https://" + p.Hostname, AdminEmail: p.AdminEmail, DatabaseSSLMode: p.DatabaseSSLMode}) {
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
	dbCA := ""
	if p.DatabaseCA && conn.Database != nil {
		dbCA = conn.Database.Name
	}
	return &Expected{Name: p.Name, OpenShift: p.OpenShift, CASecret: ca, DBCASecret: dbCA, Env: map[string]map[string]envWant{roleHome: home, roleDoc: doc}}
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

// expectedObjectViolations checks the pod of one object of the app against Expected: a workload by its template, a Pod as the cluster holds it. Messages name the object, the container, the variable or the
// field, never a value.
func expectedObjectViolations(u *unstructured.Unstructured, p EffectParams, facts LiveFacts) []string {
	e := p.Expect
	path, isPodKind := podSpecPaths[u.GetKind()]
	if !isPodKind {
		return nil
	}
	where := u.GetKind() + "/" + u.GetName()
	if u.GetKind() == kindPod {
		return podObjectViolations(where, u, p, facts)
	}
	if u.GetKind() == kindReplicaSet {
		return replicaSetViolations(where, u, p, facts)
	}
	role := e.workloadRole(u.GetKind(), u.GetName())
	if role == "" {
		return []string{where + ": a workload that the operator did not render for this app"}
	}
	out := rolloutViolations(where, u)
	if r := p.renderedWorkload(role); r != nil {
		out = append(out, workloadRenderViolations(where, u, r)...)
	}
	spec, _, _ := unstructured.NestedMap(u.Object, path...)
	tmpl, ok := stringMap(u.Object, "spec", "template", "metadata", "annotations")
	if !ok {
		out = append(out, where+": the annotations of the pod template are not a map of strings")
	}
	out = append(out, podViolations(where, spec, role, p, podCtx{annotations: tmpl})...)
	out = append(out, templateMetadataViolations(where, u)...)
	if role == roleDoc {
		out = append(out, claimViolations(where, u)...)
	}
	return out
}

// replicaSetViolations checks the pod template of a ReplicaSet that a Deployment of the app controls (an older revision that still has replicas, read from the cluster): it is checked as the template of
// that Deployment, in full (review condition 5 of lsn-security on D1). Its role is the one of the Deployment.
func replicaSetViolations(where string, u *unstructured.Unstructured, p EffectParams, facts LiveFacts) []string {
	kind, name, _ := strings.Cut(facts.Workloads[where], "/")
	role := p.Expect.workloadRole(kind, name)
	if role != roleHome {
		return []string{where + ": a ReplicaSet that no Deployment of the app controls"}
	}
	spec, _, _ := unstructured.NestedMap(u.Object, templatePath...)
	tmpl, okA := stringMap(u.Object, "spec", "template", "metadata", "annotations")
	labels, okL := stringMap(u.Object, "spec", "template", "metadata", "labels")
	out := podViolations(where, spec, role, p, podCtx{annotations: tmpl})
	out = append(out, templateMetadataViolations(where, u)...)
	if !okA || !okL {
		out = append(out, where+": the annotations or the labels of the pod template are not a map of strings")
	}
	if r := p.renderedWorkload(role); r != nil {
		out = append(out, podLabelViolations(where, labels, r, role, "")...)
	}
	return out
}

// templateMetadataViolations: the metadata of a pod template holds the labels and the annotations, which other rules compare, and nothing else (review C-3 of lsn-security): a finalizer or an owner
// reference in a template would be copied to every Pod.
func templateMetadataViolations(where string, u *unstructured.Unstructured) []string {
	meta, _, _ := unstructured.NestedMap(u.Object, keySpec, keyTemplate, "metadata")
	var out []string
	for _, k := range slices.Sorted(maps.Keys(meta)) {
		if k != "labels" && k != "annotations" && !emptyValue(meta[k]) {
			out = append(out, where+": the pod template has metadata."+k+"; the operator renders only labels and annotations")
		}
	}
	return out
}

// podObjectViolations checks a Pod of the app as the cluster holds it (read by its labels): what a workload controller, an admission webhook or a person made of it. It is the same check as the one of the
// template (podViolations), in its live form: the fields that the cluster itself sets are not compared (the user, the group, the fsGroup, the SELinux options and the supplemental groups that an SCC gives, the
// tolerations and the node that the scheduler adds), and the volume persist is the claim of the doc worker, by its name. Everything else is compared, on a Pod of an older revision too: a container that an
// injector added, a privileged one, a capability, a hook, a probe, a host port, a mount, a sub path, a claim of another app (review S-A of lsn-security).
//
// The role of a live Pod is the one of the workload that controls it by UID (facts), never its label (review Q5): a Pod that no workload controls is already refused, and a component label that is not that
// role is refused too. Objects that were not read from the cluster (a test) take the role from the label.
func podObjectViolations(where string, u *unstructured.Unstructured, p EffectParams, facts LiveFacts) []string {
	label, _, _ := unstructured.NestedString(u.Object, "metadata", "labels", "app.kubernetes.io/component")
	role := label
	if facts.Live {
		w := facts.Workloads[where]
		if w == "" {
			return nil // refused by objectViolations
		}
		kind, name, _ := strings.Cut(w, "/")
		role = p.Expect.workloadRole(kind, name)
		if role != label {
			return []string{where + ": the component label of the pod is not the role of the workload that controls it"}
		}
	}
	if role != roleHome && role != roleDoc {
		return []string{where + ": a pod of the app that the operator did not render"}
	}
	spec, _, _ := unstructured.NestedMap(u.Object, keySpec)
	annotations, okA := stringMap(u.Object, "metadata", "annotations")
	labels, okL := stringMap(u.Object, "metadata", "labels")
	out := podViolations(where, spec, role, p, podCtx{name: u.GetName(), annotations: annotations})
	if !okA || !okL {
		out = append(out, where+": the annotations or the labels of the pod are not a map of strings")
	}
	if r := p.renderedWorkload(role); r != nil {
		out = append(out, podLabelViolations(where, labels, r, role, u.GetName())...)
	}
	return out
}

// rolloutViolations: the fields of a workload that hold a rollout are the ones that the chart renders (the fork renders each of them, so that the apply owns them), or the value that the API server gives
// when the field is absent. A workload that never finishes a rollout keeps Pods of an older revision for ever: a paused Deployment, a StatefulSet updated by hand (OnDelete) or held by a partition, a minimum
// ready time or a progress deadline that keeps a rollout open, an update strategy that keeps every old Pod (reviews P1 and Q10 of lsn-security). The workload spec itself is an allow-list too: a key that is
// not listed here is refused.
func rolloutViolations(where string, u *unstructured.Unstructured) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, where+": "+fmt.Sprintf(format, args...)) }
	spec, _, _ := unstructured.NestedMap(u.Object, keySpec)
	isSet := u.GetKind() == kindStatefulSet
	for k, v := range spec {
		switch k {
		case "replicas", "selector", keyTemplate:
		case "revisionHistoryLimit":
			if !numberIs(v, 10) {
				bad("revisionHistoryLimit is not the one that the operator renders")
			}
		case "minReadySeconds":
			if !numberIs(v, 0) {
				bad("minReadySeconds is set: a rollout would stay open")
			}
		case "paused":
			if b, _ := v.(bool); b {
				bad("the rollout is paused: an old revision would stay for ever")
			}
		case "progressDeadlineSeconds":
			if isSet || !numberIs(v, 600) {
				bad("progressDeadlineSeconds is not the one that the operator renders")
			}
		case "strategy":
			if isSet || !deploymentStrategyOK(v) {
				bad("the strategy is not the rolling update that the operator renders")
			}
		case "updateStrategy":
			if !isSet || !setStrategyOK(v) {
				bad("updateStrategy is not the rolling update with no partition that the operator renders: an old revision would stay for ever")
			}
		case "serviceName", "podManagementPolicy", "persistentVolumeClaimRetentionPolicy", "volumeClaimTemplates":
			if !isSet || !setFieldOK(k, v, u.GetName()) {
				bad("%s is not the one that the operator renders", k)
			}
		default:
			if !emptyValue(v) {
				bad("%s is set; the operator renders none", k)
			}
		}
	}
	if _, ok := spec["persistentVolumeClaimRetentionPolicy"]; isSet && !ok {
		// A cluster that drops the field (an old API server, a feature gate off) would keep the claims when the Grist goes (review A-3).
		bad("persistentVolumeClaimRetentionPolicy is missing: the claims of the doc workers would outlive their Grist")
	}
	return out
}

// deploymentStrategyOK: RollingUpdate, a surge and an unavailability of 25 %, as the chart renders them (and as the API server would default them).
func deploymentStrategyOK(v any) bool {
	m, _ := v.(map[string]any)
	ru, _ := m["rollingUpdate"].(map[string]any)
	return len(m) == 2 && m["type"] == "RollingUpdate" && len(ru) == 2 && ru["maxSurge"] == "25%" && ru["maxUnavailable"] == "25%"
}

// setStrategyOK: RollingUpdate with the partition 0 and one unavailable Pod, as the chart renders them; each may be absent, its default (the API server drops maxUnavailable where the feature gate
// MaxUnavailableStatefulSet is off). Nothing else: a partition keeps old Pods, a larger unavailability takes the doc workers down together.
func setStrategyOK(v any) bool {
	m, _ := v.(map[string]any)
	if m["type"] != "RollingUpdate" || len(m) > 2 {
		return false
	}
	ru, set := m["rollingUpdate"].(map[string]any)
	if !set {
		return len(m) == 1
	}
	for k, v := range ru {
		if (k != "partition" || !numberIs(v, 0)) && (k != "maxUnavailable" || !numberIs(v, 1)) {
			return false
		}
	}
	return true
}

// setFieldOK checks the fields of the StatefulSet of the doc workers that the chart renders: its headless Service, the parallel start, the claims deleted with it and kept
// over a scale down (decision of the user on residual 19 of ADR-0031: a claim that outlived its Grist would be mounted by the next one of that name).
func setFieldOK(k string, v any, name string) bool {
	switch k {
	case "serviceName":
		return v == name
	case "podManagementPolicy":
		return v == "Parallel"
	case "persistentVolumeClaimRetentionPolicy":
		m, _ := v.(map[string]any)
		return len(m) == 2 && m["whenDeleted"] == "Delete" && m["whenScaled"] == "Retain"
	}
	return true // volumeClaimTemplates: claimViolations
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
			cm, _ := ct.(map[string]any)
			if image, _ := cm[keyImage].(string); p.isGristImage(image) {
				seen = true
			}
		}
	}
	if !seen {
		out = append(out, "no container with the image of Grist was found: the check saw nothing")
	}
	return out
}

// podCtx says that the pod spec is the one of a Pod that the cluster made (name): the fields that the cluster sets are skipped (see podObjectViolations).
type podCtx struct {
	name string
	// annotations are those of the Pod, or of the pod template of a workload.
	annotations map[string]string
}

func (pc podCtx) live() bool { return pc.name != "" }

// podViolations checks the pod spec of a workload.
func podViolations(where string, spec map[string]any, role string, p EffectParams, pc podCtx) []string {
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
	if sc, _ := spec["securityContext"].(map[string]any); !samePodSecurity(sc, e, pc.live()) {
		bad("the pod securityContext is not the one of the operator")
	}
	if v, ok := spec["enableServiceLinks"].(bool); !ok || v {
		bad("enableServiceLinks is not false: every Service of the namespace would add variables to the environment of Grist")
	}
	for k, v := range spec {
		if !podKeyOK(k, v, e, pc) {
			bad("%s is set; the operator renders none", k)
		}
	}
	out = append(out, placementViolations(where, spec, role, e, pc)...)
	out = append(out, annotationViolations(where, pc, e.OpenShift)...)
	out = append(out, connectionsHashViolations(where, pc, p.renderedWorkload(role))...)
	out = append(out, volumeViolations(where, spec, role, e, pc)...)
	containers, _ := spec["containers"].([]any)
	if len(containers) != 1 {
		bad("the pod has %d containers, want the one container of Grist", len(containers))
		return out
	}
	ct, _ := containers[0].(map[string]any)
	out = append(out, containerPodViolations(where, ct, role, p, pc)...)
	return out
}

// podKeyChecked are the keys of a pod spec that another rule of podViolations checks. podKeyOK lists every other key that the chart renders or that the cluster sets on a Pod, each with its only accepted
// value; any key that is in neither list is refused when it holds a value (review Q7 of lsn-security: an allow-list, so that a field added to the API later is refused until someone lists it). Not verified on a
// real cluster: the values that the cluster sets are known from the documentation, and the lab gate (T12) is where a missing one shows up, as a refusal.
var podKeyChecked = []string{"serviceAccountName", "automountServiceAccountToken", "securityContext", "enableServiceLinks", "containers", "volumes", "hostNetwork", "hostPID", "hostIPC",
	"shareProcessNamespace", "hostAliases", "runtimeClassName", "dnsConfig", "overhead", keyEphemeral, keyInit, "resourceClaims", "schedulingGates", "affinity", "nodeSelector", "priorityClassName",
	"hostUsers", "topologySpreadConstraints", "os", "setHostnameAsFQDN", "dnsPolicy", "tolerations", "nodeName", keyHostname, "subdomain"}

func podKeyOK(k string, v any, e *Expected, pc podCtx) bool {
	if slices.Contains(podKeyChecked, k) || emptyValue(v) {
		return true // false is accepted only for the keys that a rule checks (review C-2 of lsn-security): a later field whose false weakens the pod is refused
	}
	switch k {
	case "restartPolicy":
		return v == "Always"
	case "schedulerName":
		return v == "default-scheduler"
	case "terminationGracePeriodSeconds":
		return numberIs(v, 30)
	case "serviceAccount": // the deprecated alias that the API server fills in
		return v == e.Name
	case "priority": // the Priority admission plugin, for a pod with no priority class
		return pc.live() && numberIs(v, 0)
	case "preemptionPolicy":
		return pc.live() && v == "PreemptLowerPriority"
	case "imagePullSecrets": // OpenShift adds the dockercfg Secret of the service account of the pod, and only that one
		return pc.live() && e.OpenShift && dockercfgOnly(v, e.Name)
	}
	return false
}

// dockercfgOnly: the one pull Secret that OpenShift makes for a service account, <account>-dockercfg-<suffix>.
func dockercfgOnly(v any, account string) bool {
	list := asList(v)
	if len(list) != 1 {
		return false
	}
	m, _ := list[0].(map[string]any)
	name, _ := m[keyName].(string)
	suffix := strings.TrimPrefix(name, account+"-dockercfg-")
	return len(m) == 1 && suffix != name && suffix != "" && !strings.ContainsAny(suffix, "-.")
}

// The pod fields that place or reach a pod, and that the operator renders none of (review Q3 of lsn-security). On a Pod of the cluster the fields that the cluster itself sets are accepted, and no others: the node,
// the two tolerations that the admission adds, the default DNS policy, the name and the subdomain that the StatefulSet gives. Not verified on a real cluster: the test reads values that are known from the
// documentation, and the lab gate (T12) is where a missing one shows up, as a refusal.
func placementViolations(where string, spec map[string]any, role string, e *Expected, pc podCtx) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, where+": "+fmt.Sprintf(format, args...)) }
	for _, f := range []string{"nodeSelector", "priorityClassName", "hostUsers", "topologySpreadConstraints", "os", "setHostnameAsFQDN"} {
		if v, set := spec[f]; set && !emptyValue(v) {
			bad("%s is set; the operator renders none", f)
		}
	}
	// The API server gives a workload and a Pod the default DNS policy; a workload read from the cluster has it too.
	if v, _ := spec["dnsPolicy"].(string); v != "" && v != "ClusterFirst" {
		bad("dnsPolicy is not the default")
	}
	if !pc.live() {
		for _, f := range []string{"tolerations", "nodeName", keyHostname, "subdomain"} {
			if v, set := spec[f]; set && !emptyValue(v) {
				bad("%s is set; the operator renders none", f)
			}
		}
		return out
	}
	for _, it := range asList(spec["tolerations"]) {
		if !defaultToleration(it) {
			bad("a toleration is not one of the two that the admission adds")
		}
	}
	if v, _ := spec[keyHostname].(string); v != "" && v != pc.name {
		bad("hostname is not the name of the pod")
	}
	want := ""
	if role == roleDoc {
		want = e.Name + "-doc"
	}
	if v, _ := spec["subdomain"].(string); v != "" && v != want {
		bad("subdomain is not the headless Service of the doc workers")
	}
	return out
}

// defaultToleration: node.kubernetes.io/not-ready and node.kubernetes.io/unreachable, Exists, NoExecute, 300 seconds: what the DefaultTolerationSeconds admission plugin adds to every pod.
func defaultToleration(v any) bool {
	t, _ := v.(map[string]any)
	key, _ := t["key"].(string)
	op, _ := t["operator"].(string)
	effect, _ := t["effect"].(string)
	if key != "node.kubernetes.io/not-ready" && key != "node.kubernetes.io/unreachable" {
		return false
	}
	return op == "Exists" && effect == "NoExecute" && numberIs(t["tolerationSeconds"], 300) && len(t) == 4
}

// clusterPodAnnotations are the annotations that the cluster sets on a Pod of the app, by the component that sets them. A Pod with another key, or a workload template with any key but the connections hash of
// the operator, is refused: an annotation is how a pod asks for a network attachment, for a sidecar, for an AppArmor profile or for a device. Not verified on a real cluster (checked against the documentation of
// each component): a key that is missing shows up as a refusal in the lab gate.
var clusterPodAnnotations = []string{
	"k8s.v1.cni.cncf.io/network-status", // Multus: the networks attached to the pod, written by the CNI after the start
}

// openShiftPodAnnotations are set on a Pod by OpenShift only, and accepted on OpenShift only (review C-4 of lsn-security; the SCC subject type is from the documentation of recent OpenShift releases, to be
// confirmed read-only on the lab before the gate T12).
var openShiftPodAnnotations = []string{
	"openshift.io/scc", // the SCC under which the pod was admitted
	"security.openshift.io/validated-scc-subject-type", // whose rights the SCC was validated against (user or service account)
	"k8s.ovn.org/pod-networks",                         // OVN-Kubernetes: the addresses that the network plugin gave to the pod
}

// annotationViolations: a template carries the connections hash of the operator and nothing else; a Pod of the cluster also carries what the cluster sets (clusterPodAnnotations).
func annotationViolations(where string, pc podCtx, openshift bool) []string {
	var out []string
	for k := range pc.annotations {
		if k == connectionsHashAnnotation || (pc.live() && (slices.Contains(clusterPodAnnotations, k) || (openshift && slices.Contains(openShiftPodAnnotations, k)))) {
			continue
		}
		out = append(out, where+": the annotation "+k+" is not one that the operator renders"+map[bool]string{true: " or that the cluster sets", false: ""}[pc.live()])
	}
	return out
}

// connectionsHashViolations: the connections hash of a Pod or a template is the value of the render (review C-3 of lsn-security), not only a key that is allowed. With no render (the check of the
// render itself) there is nothing to compare with.
func connectionsHashViolations(where string, pc podCtx, r *unstructured.Unstructured) []string {
	if r == nil {
		return nil
	}
	want, _, _ := unstructured.NestedString(r.Object, keySpec, keyTemplate, "metadata", "annotations", connectionsHashAnnotation)
	if got, set := pc.annotations[connectionsHashAnnotation]; set != (want != "") || got != want {
		return []string{where + ": the connections hash is not the one of the render"}
	}
	return nil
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

// samePodSecurity: on Kubernetes the numeric user (and nothing else but the group 0 that is the default), on OpenShift none: the SCC gives the user. A live Pod holds what the cluster adds, and no more: on
// Kubernetes exactly the rendered user and group; on OpenShift a user, a group, an fsGroup and supplemental groups that are not root's (the range of the project), and SELinux options that are a level (review Q2).
func samePodSecurity(sc map[string]any, e *Expected, live bool) bool {
	if !e.OpenShift && !numberIs(sc[keyRunAsUser], KubernetesUser) {
		return false // the numeric user is required: the image starts as root (review Q6 of lsn-security)
	}
	for k, v := range sc {
		switch {
		case k == keyRunAsUser && !e.OpenShift && numberIs(v, KubernetesUser):
		case k == keyRunAsGroup && numberIs(v, 0) && !e.OpenShift:
		case live && e.OpenShift && (k == keyRunAsUser || k == keyRunAsGroup || k == keyFSGroup) && nonZero(v):
		case live && e.OpenShift && k == "supplementalGroups" && allNonZero(v):
		case live && e.OpenShift && k == "seLinuxOptions" && levelOnly(v):
		case k == "seccompProfile" && seccompIsRuntimeDefault(v):
		case emptyValue(v):
		default:
			return false
		}
	}
	return true
}

// liveIdentityOK: the user or the group that the cluster gave the container: on Kubernetes the rendered one, on OpenShift one of the range of the project (not root).
func liveIdentityOK(field string, v any, e *Expected) bool {
	if e.OpenShift {
		return nonZero(v)
	}
	return (field == keyRunAsUser && numberIs(v, KubernetesUser)) || (field == keyRunAsGroup && numberIs(v, 0))
}

// levelAllowed: SELinux options are the level that OpenShift gives, and nothing on Kubernetes.
func levelAllowed(v any, e *Expected) bool { return e.OpenShift && levelOnly(v) }

// nonZero: a number that is not 0 (root); allNonZero: a list of them.
func nonZero(v any) bool { return !numberIs(v, 0) && isNumber(v) }

func isNumber(v any) bool {
	switch v.(type) {
	case int64, float64, int, int32:
		return true
	}
	return false
}

func allNonZero(v any) bool {
	for _, it := range asList(v) {
		if !nonZero(it) {
			return false
		}
	}
	return true
}

// levelOnly: SELinux options that set the level of the project and nothing else (no type such as spc_t, no user, no role).
func levelOnly(v any) bool {
	m, _ := v.(map[string]any)
	for k := range m {
		if k != "level" {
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
		return t == float64(n) // 420.5 is no mode (review C7)
	case int:
		return int64(t) == n
	}
	return false
}

// volumeViolations: the volumes are exactly persist (an empty directory for the home servers; for the doc workers the claim of the StatefulSet, which is not in the pod template, and which a live Pod
// holds by the name persist-<pod>) and, when there is a CA, the CA of Keycloak from the Secret that the operator names. pod is the name of a live Pod, empty for a template.
func volumeViolations(where string, spec map[string]any, role string, e *Expected, pc podCtx) []string {
	pod := pc.name
	var out []string
	vols, _ := spec["volumes"].([]any)
	seen := map[string]bool{}
	for _, it := range vols {
		v, _ := it.(map[string]any)
		name, _ := v["name"].(string)
		seen[name] = true
		switch {
		case name == volPersist && role == roleHome && sourceOnly(v, "emptyDir") && emptyValue(v["emptyDir"]):
		case name == volPersist && role == roleDoc && pod != "" && strings.HasPrefix(pod, e.Name+"-doc-") && sourceOnly(v, "persistentVolumeClaim") && claimOnly(v, volPersist+"-"+pod):
		case name == "oidc-ca" && role == roleHome && sourceOnly(v, "secret") && caVolumeOK(v) && e.CASecret != "" && secretVolumeName(v) == e.CASecret:
		case name == "db-ca" && databaseCAVolumeOK(v, e):
		default:
			out = append(out, where+": the volume "+name+" is not one that the operator renders")
		}
	}
	if (role == roleHome || pod != "") && !seen[volPersist] {
		out = append(out, where+": the volume persist is missing")
	}
	if role == roleHome && e.CASecret != "" && !seen["oidc-ca"] {
		out = append(out, where+": the volume of the CA of Keycloak is missing")
	}
	if e.DBCASecret != "" && !seen["db-ca"] {
		out = append(out, where+": the volume of the CA of the database is missing")
	}
	return out
}

// databaseCAVolumeOK: the volume of the CA of the database is the key ca.crt of the Secret that the operator names, and nothing else.
func databaseCAVolumeOK(v map[string]any, e *Expected) bool {
	return sourceOnly(v, "secret") && caVolumeOK(v) && e.DBCASecret != "" && secretVolumeName(v) == e.DBCASecret
}

// caVolumeOK: the Secret of the CA is mounted as the chart does, the one key ca.crt under its own name, with the default mode and no more: another key mounted as ca.crt, or no list of items (which mounts the
// whole Secret), is refused (review R4 of lsn-security).
func caVolumeOK(v map[string]any) bool {
	sec, _ := v["secret"].(map[string]any)
	for k, val := range sec {
		switch k {
		case "secretName":
		case "defaultMode":
			if !numberIs(val, 420) {
				return false
			}
		case "items":
			items := asList(val)
			if len(items) != 1 {
				return false
			}
			it, _ := items[0].(map[string]any)
			key, _ := it["key"].(string)
			path, _ := it["path"].(string)
			if key != c.KeyCACert || path != c.KeyCACert || len(it) != 2 {
				return false
			}
		default:
			return false
		}
	}
	_, hasItems := sec["items"]
	return hasItems
}

// stringMap reads a map of strings (annotations, labels); ok is false when the field holds anything else, which the caller refuses: unstructured.Unstructured.GetAnnotations gives an empty map then,
// and a check that reads it would see nothing (review of lsn-security: a read error fails closed).
func stringMap(obj map[string]any, path ...string) (map[string]string, bool) {
	m, _, err := unstructured.NestedStringMap(obj, path...)
	return m, err == nil
}

// claimOnly: the volume is the claim of that name, with no readOnly (an empty directory has no medium and no size limit either: the volume persist is exactly what the chart renders, review Q7).
func claimOnly(v map[string]any, want string) bool {
	claim, _ := v["persistentVolumeClaim"].(map[string]any)
	n, _ := claim["claimName"].(string)
	return n == want && len(claim) == 1
}

// sourceOnly: the volume has no source but this one (a name, and the one source).
func sourceOnly(v map[string]any, source string) bool {
	if _, ok := v[source]; !ok {
		return false
	}
	for k := range v {
		if k != keyName && k != source {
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
	claim, _ := claims[0].(map[string]any)
	meta, _ := claim["metadata"].(map[string]any)
	if name, _ := meta["name"].(string); name != volPersist {
		return []string{where + ": the volume claim is not persist"}
	}
	return nil
}

func containerPodViolations(where string, ct map[string]any, role string, p EffectParams, pc podCtx) []string {
	e := p.Expect
	who := where + ", container " + containerName
	var out []string
	bad := func(format string, args ...any) { out = append(out, who+": "+fmt.Sprintf(format, args...)) }
	if name, _ := ct["name"].(string); name != containerName {
		bad("the container is not named %s", containerName)
	}
	for _, f := range []string{"lifecycle", "envFrom", keyCommand, keyArgs, "workingDir", "stdin", "tty", "volumeDevices", "resizePolicy", "restartPolicy"} {
		if v, set := ct[f]; set && !emptyValue(v) && v != false {
			bad("%s is set; the operator renders none", f)
		}
	}
	for k, v := range ct {
		if !slices.Contains(containerKeys, k) && !emptyValue(v) { // false too, but for the keys listed above (review C-2)
			bad("%s is set; the operator renders none", k)
		}
	}
	for _, probe := range []string{keyReadiness, keyLiveness} {
		if _, ok := ct[probe].(map[string]any); !ok {
			bad("%s is missing: the operator renders it", probe)
		}
	}
	out = append(out, probeViolations(who, ct)...)
	ports := asList(ct["ports"])
	if len(ports) != 1 {
		bad("the container has %d ports, want the one port http", len(ports))
	}
	for _, it := range ports {
		port, _ := it.(map[string]any)
		for k, v := range port {
			switch {
			case k == keyName && v == probePort, k == "containerPort" && numberIs(v, 8484), k == "protocol" && (v == "TCP" || v == ""):
			case (k == "hostPort" || k == "hostIP") && (emptyValue(v) || numberIs(v, 0)):
			default:
				bad("the port %s is not the one that the operator renders", k)
			}
		}
	}
	for _, f := range []string{keyTermPath, keyTermPolicy} {
		if v, _ := ct[f].(string); v != "" && v != terminationDefaults[f] {
			bad("%s is not the default", f)
		}
	}
	if sc, _ := ct["securityContext"].(map[string]any); !containerSecurityOK(sc, pc.live(), e) {
		bad("the container securityContext is not the unprivileged one of the operator")
	}
	out = append(out, mountViolations(who, ct, role, e)...)
	out = append(out, envEqualViolations(who, ct, e.Env[role])...)
	if r := p.renderedWorkload(role); r != nil {
		out = append(out, containerRenderViolations(who, ct, renderedContainer(r), pc.live())...)
	}
	return out
}

// mountViolations compares the volume mounts of the container as a whole: each entry has the keys name and mountPath only (readOnly may be set, it only narrows), every expected mount is there exactly once, and
// nothing else. A key that the kubelet reads is refused whatever its value: subPath, and subPathExpr, which expands $(VARIABLE) from the environment of the container (review P2 and P3 of lsn-security). The fields of a
// pod that the kubelet expands are the command, the args, the value of an env entry and subPathExpr: the first three are checked in expansionViolations, the last here.
func mountViolations(who string, ct map[string]any, role string, e *Expected) []string {
	var out []string
	bad := func(format string, args ...any) { out = append(out, who+": "+fmt.Sprintf(format, args...)) }
	want := map[string]string{volPersist: "/persist"}
	if role == roleHome && e.CASecret != "" {
		want["oidc-ca"] = caMountPath
	}
	if e.DBCASecret != "" {
		want["db-ca"] = DatabaseCADir
	}
	seen := map[string]bool{}
	for _, it := range asList(ct["volumeMounts"]) {
		m, _ := it.(map[string]any)
		n, _ := m["name"].(string)
		path, _ := m["mountPath"].(string)
		for k := range m {
			if k != keyName && k != "mountPath" && k != "readOnly" {
				bad("the mount %s sets %s: the operator renders none (the kubelet reads it)", n, k)
			}
		}
		if seen[n] {
			bad("the volume %s is mounted more than once", n)
		}
		seen[n] = true
		if want[n] != path {
			bad("the mount %s is not one that the operator renders", n)
		}
	}
	for n := range want {
		if !seen[n] {
			bad("the mount %s is missing", n)
		}
	}
	return out
}

// containerKeys are the keys of the container of Grist that the chart renders or that the API server defaults, each checked by a rule of containerPodViolations or containerViolations (resources are the
// requests and limits of the values). Any other key that holds a value is refused (review Q7 of lsn-security).
var containerKeys = []string{keyName, keyImage, "imagePullPolicy", "ports", "env", keyReadiness, keyLiveness, keyStartup, "securityContext", "resources", "volumeMounts",
	keyTermPath, keyTermPolicy, keyCommand, keyArgs}

// terminationDefaults are the values that the API server gives to the fields of the termination message when a container sets none.
var terminationDefaults = map[string]string{keyTermPath: "/dev/termination-log", keyTermPolicy: "File"}

// probePath and probePort are the one HTTP probe of the chart: the status page of Grist, on the port named http.
const (
	connectionsHashAnnotation = c.AnnotationConnectionsHash
	probePath                 = "/status"
	probePort                 = "http"
)

// probeViolations: a probe is an HTTP GET of the status page on the port of the container: no command, no TCP or gRPC probe, no host (the kubelet would call it: a blind request from the node), no
// header, no other path or port, no other scheme (review S-B of lsn-security).
func probeViolations(who string, ct map[string]any) []string {
	var out []string
	for _, probe := range []string{keyReadiness, keyLiveness, keyStartup} {
		pr, ok := ct[probe].(map[string]any)
		if !ok {
			continue
		}
		for _, handler := range []string{"exec", "tcpSocket", "grpc"} {
			if _, set := pr[handler]; set {
				out = append(out, who+": "+probe+" uses "+handler+": only an HTTP probe is allowed")
			}
		}
		for k := range pr {
			if !slices.Contains(probeKeys, k) {
				out = append(out, who+": "+probe+" sets "+k+": the operator renders none")
			}
		}
		get, _ := pr["httpGet"].(map[string]any)
		for k := range get {
			if k != "path" && k != keyPort && k != "scheme" && k != keyHost && k != "httpHeaders" {
				out = append(out, who+": the HTTP GET of "+probe+" sets "+k+": the operator renders none")
			}
		}
		path, _ := get["path"].(string)
		scheme, _ := get["scheme"].(string)
		host, _ := get[keyHost].(string)
		if get == nil || path != probePath || !portIs(get[keyPort], probePort) || (scheme != "" && scheme != "HTTP") || host != "" || !emptyValue(get["httpHeaders"]) {
			out = append(out, who+": "+probe+" is not an HTTP GET of "+probePath+" on the port "+probePort+", with no host and no header")
		}
	}
	return out
}

// probeKeys are the keys of a probe that the chart renders or that the API server defaults; their values are compared with the render.
var probeKeys = []string{"httpGet", "exec", "tcpSocket", "grpc", "initialDelaySeconds", "timeoutSeconds", "periodSeconds", "successThreshold", "failureThreshold"}

func portIs(v any, name string) bool { s, ok := v.(string); return ok && s == name }

func asList(v any) []any { l, _ := v.([]any); return l }

// containerSecurityOK: no privilege, no escalation, every capability dropped and none added, the runtime seccomp profile, no other process mount (review S-B). A live Pod skips what an SCC sets in the container: the user, the group and the SELinux options.
func containerSecurityOK(sc map[string]any, live bool, e *Expected) bool {
	for k := range sc {
		if !slices.Contains(containerSecurityKeys, k) {
			return false // a key that no rule lists (review C-2)
		}
	}
	caps, _ := sc["capabilities"].(map[string]any)
	for k := range caps {
		if k != "add" && k != "drop" {
			return false
		}
	}
	if seccomp, _ := sc["seccompProfile"].(map[string]any); len(seccomp) != 1 {
		return false // the type, and nothing else
	}
	if v, set := sc["procMount"]; set && v != "Default" {
		return false
	}
	if v, ok := sc["privileged"].(bool); ok && v {
		return false
	}
	if v, ok := sc["allowPrivilegeEscalation"].(bool); !ok || v {
		return false
	}
	caps, _ = sc["capabilities"].(map[string]any)
	if len(asList(caps["add"])) > 0 || !dropsAll(caps) || !seccompIsRuntimeDefault(sc["seccompProfile"]) {
		return false
	}
	if v, set := sc["runAsNonRoot"]; set && v != true {
		return false // runAsNonRoot false lets an image run as root (review Q6)
	}
	fields := []string{"windowsOptions", "appArmorProfile"}
	if !live {
		fields = append(fields, keyRunAsUser, keyRunAsGroup, "seLinuxOptions")
	}
	for _, f := range fields {
		if v, set := sc[f]; set && !emptyValue(v) {
			return false
		}
	}
	if live {
		// what the cluster sets in the container, and no more (review Q2)
		for _, f := range []string{keyRunAsUser, keyRunAsGroup} {
			if v, set := sc[f]; set && !emptyValue(v) && !liveIdentityOK(f, v, e) {
				return false
			}
		}
		if v, set := sc["seLinuxOptions"]; set && !emptyValue(v) && !levelAllowed(v, e) {
			return false
		}
	}
	return true
}

// containerSecurityKeys are the keys of the securityContext of a container that a rule of containerSecurityOK reads (readOnlyRootFilesystem is compared with the render).
var containerSecurityKeys = []string{"privileged", "allowPrivilegeEscalation", "capabilities", "seccompProfile", "procMount", "windowsOptions", "appArmorProfile", keyRunAsUser, keyRunAsGroup,
	"seLinuxOptions", "runAsNonRoot", "readOnlyRootFilesystem"}

// dropsAll: the container drops ALL the capabilities (an SCC may name more in the list: that drops nothing back).
func dropsAll(caps map[string]any) bool { return slices.Contains(stringList(caps["drop"]), "ALL") }

// seccompIsRuntimeDefault: the profile of the container runtime, the one that the chart sets. Unconfined and a profile of the node are refused.
func seccompIsRuntimeDefault(v any) bool {
	m, _ := v.(map[string]any)
	t, _ := m["type"].(string)
	_, hasPath := m["localhostProfile"]
	return t == "RuntimeDefault" && !hasPath
}

// envEqualViolations: the variables of the container are exactly the expected ones, each with its value, or its Secret and key, or its field, and a reference to a Secret is not optional.
func envEqualViolations(who string, ct map[string]any, want map[string]envWant) []string {
	var out []string
	seen := map[string]int{}
	for _, it := range asList(ct["env"]) {
		m, _ := it.(map[string]any)
		name, _ := m["name"].(string)
		seen[name]++
		for k := range m {
			if k != keyName && k != "value" && k != "valueFrom" {
				out = append(out, who+": the variable "+name+" sets "+k+": the operator renders none")
			}
		}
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
		return hasFrom && len(vf) == 1 && name == w.secret && key == w.key && !opt && onlyKeys(ref, keyName, "key", "optional")
	default:
		ref, _ := vf["fieldRef"].(map[string]any)
		path, _ := ref["fieldPath"].(string)
		version, hasVersion := ref["apiVersion"]
		return hasFrom && len(vf) == 1 && path == w.fieldPath && onlyKeys(ref, "fieldPath", "apiVersion") && (!hasVersion || version == "v1")
	}
}

// onlyKeys: the map holds no key but these (review C-2: the nested objects are allow-lists too).
func onlyKeys(m map[string]any, keys ...string) bool {
	for k := range m {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return true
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
	if e.DBCASecret != "" {
		set[e.DBCASecret] = true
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
