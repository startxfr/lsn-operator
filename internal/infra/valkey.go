/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// The Valkey instances of a Suite (ADR-0005, ADR-0015, ADR-0031).
const (
	// ValkeyDurable keeps what must survive a restart: the Celery task queues of the apps
	// and the live state of collaborative documents. Append-only file, no eviction.
	ValkeyDurable = "durable"
	// ValkeyCache holds caches and sessions only, without persistence, and evicts the
	// least recently used keys when it is full.
	ValkeyCache = "cache"
	// ValkeyGrist is the instance of Grist alone (ADR-0031, requirement 10). Grist records in Valkey which worker serves which document, so
	// whoever can write there redirects every document of the Suite: Docs, Drive and Messages never get a credential of this instance, and
	// it is not a database index of another one, nor an ACL user (a client with the password may SELECT another index). It keeps its data
	// on a volume, as the durable instance does, because the sessions of the users of Grist are in it (connect-redis): a restart does not
	// log everybody out. It evicts nothing: a silently evicted routing key is a document that nobody serves.
	ValkeyGrist = "grist"

	ValkeyPort           = 6379
	DefaultValkeyStorage = "1Gi"
	// valkeyUID is the user of the Valkey image; OpenShift picks its own.
	valkeyUID = 999
	// AnnotationConfigHash restarts Valkey when its configuration changes.
	AnnotationConfigHash = "lasuite.startx.fr/config-hash"

	keyValkeyConf = "valkey.conf"
	keyPassword   = "password"
	// valkeyPortName is the container port and the Service port; dataVolume the data dir.
	valkeyPortName = "valkey"
	dataVolume     = "data"
)

// Connection names of the caches (connection Secret layout).
const (
	ConnectionCache        = "cache"
	ConnectionDurableCache = "durableCache"
)

// cacheDatabases gives each app its own database number in each Valkey instance. In the
// durable instance, Docs keeps database 0, which its collaboration server already used,
// and the file scanner keeps its queue in database 4 (ADR-0018).
var (
	cacheDatabases   = map[string]int{release.AppDocs: 1, release.AppDrive: 2, release.AppMessages: 3}
	durableDatabases = map[string]int{release.AppDocs: 0, release.AppDrive: 2, release.AppMessages: 3,
		release.AppFileScanner: 4}
)

// ValkeyName is the StatefulSet, Service and Secret of a Valkey instance.
func ValkeyName(suite, instance string) string {
	return ShortName(suite, "valkey-"+instance, 52)
}

// ValkeyHost is the Service of a Valkey instance.
func ValkeyHost(namespace, suite, instance string) string {
	return ValkeyName(suite, instance) + "." + namespace + ".svc"
}

// CacheApps are the enabled apps that use the Valkey cache, in order.
func CacheApps(apps lasuitev1alpha1.SuiteApps) []string {
	var out []string
	if enabled(apps.Docs) {
		out = append(out, release.AppDocs)
	}
	if enabled(apps.Drive) {
		out = append(out, release.AppDrive)
	}
	if apps.Messages != nil && apps.Messages.Enabled {
		out = append(out, release.AppMessages)
	}
	return out
}

// StorageApps are the enabled apps that have a bucket of their own in the object storage, in order: the apps of the caches, then Grist.
func StorageApps(apps lasuitev1alpha1.SuiteApps) []string {
	out := CacheApps(apps)
	if GristEnabled(apps) {
		out = append(out, release.AppGrist)
	}
	return out
}

// ValkeyNeeded tells whether a Suite runs Valkey: for the caches of its apps, or for the
// queue of its file scanner, which only uses the durable instance, or for Grist.
func ValkeyNeeded(apps lasuitev1alpha1.SuiteApps) bool {
	return SharedValkeyNeeded(apps) || GristEnabled(apps)
}

// SharedValkeyNeeded tells whether a Suite runs the cache and durable instances, which Docs, Drive, Messages and the file scanner share.
// Grist is not one of them: it only uses its own instance.
func SharedValkeyNeeded(apps lasuitev1alpha1.SuiteApps) bool {
	return len(CacheApps(apps)) > 0 || enabled(apps.FileScanner)
}

// GristEnabled tells whether the Suite runs Grist.
func GristEnabled(apps lasuitev1alpha1.SuiteApps) bool {
	return apps.Grist != nil && apps.Grist.Enabled
}

// CacheDatabase is the database number of an app in a Valkey instance. Grist has an instance of its own and uses its database 0.
func CacheDatabase(instance, app string) int {
	if instance == ValkeyGrist {
		return 0
	}
	if instance == ValkeyDurable {
		return durableDatabases[app]
	}
	return cacheDatabases[app]
}

// ValkeyConfig is the configuration file of a Valkey instance. maxMemory is in bytes, 0
// for no limit.
func ValkeyConfig(instance, password string, maxMemory int64) string {
	lines := []string{
		fmt.Sprintf("port %d", ValkeyPort),
		"bind * -::*",
		"protected-mode no",
		"dir /data",
		"save \"\"",
		"requirepass " + password,
	}
	switch instance {
	case ValkeyDurable, ValkeyGrist:
		lines = append(lines, "appendonly yes", "appendfsync everysec", "maxmemory-policy noeviction")
	default:
		lines = append(lines, "appendonly no", "maxmemory-policy allkeys-lru")
	}
	if maxMemory > 0 {
		lines = append(lines, fmt.Sprintf("maxmemory %d", maxMemory))
	}
	return strings.Join(lines, "\n") + "\n"
}

// The memory of the Valkey of Grist is the operator's (D3, the user, 2026-12-22), as its volume is: the instance keeps noeviction and an append-only file on a volume of DefaultValkeyStorage, so
// a memory that grows without a limit fills the volume (the file) and then the node. 256Mi of limit gives maxmemory at 205Mi (ValkeyMaxMemory); the file, with its rewrite, stays well under
// the volume (twice the data, plus the file that the rewrite writes), and Grist keeps in it the sessions of its users and which doc worker serves which document: a few kilobytes.
const (
	GristValkeyMemoryLimit   = "256Mi"
	GristValkeyMemoryRequest = "128Mi"
)

// GristValkeySized is the component that the Valkey of Grist is made from: the memory limit and the memory request are the operator's whatever the component says, the shared one (managed
// or external: an external component has no resources, and the instance of Grist is always the built-in one) included; the other resources that a team gave (the processor) are kept. The
// maxmemory of the configuration follows the limit (ValkeyMaxMemory), so the limit and the configuration cannot differ.
func GristValkeySized(c lasuitev1alpha1.Component) lasuitev1alpha1.Component {
	out := *c.DeepCopy()
	if out.Resources == nil {
		out.Resources = &corev1.ResourceRequirements{}
	}
	if out.Resources.Limits == nil {
		out.Resources.Limits = corev1.ResourceList{}
	}
	if out.Resources.Requests == nil {
		out.Resources.Requests = corev1.ResourceList{}
	}
	out.Resources.Limits[corev1.ResourceMemory] = resource.MustParse(GristValkeyMemoryLimit)
	out.Resources.Requests[corev1.ResourceMemory] = resource.MustParse(GristValkeyMemoryRequest)
	return out
}

// ValkeyMaxMemory leaves a fifth of the memory limit to Valkey itself, or 0 without limit.
func ValkeyMaxMemory(c lasuitev1alpha1.Component) int64 {
	if c.Resources == nil {
		return 0
	}
	limit, ok := c.Resources.Limits[corev1.ResourceMemory]
	if !ok {
		return 0
	}
	return limit.Value() * 4 / 5
}

// ValkeySecret holds the password and the configuration of a Valkey instance.
func ValkeySecret(namespace, suite, instance, password string, maxMemory int64) *corev1.Secret {
	return &corev1.Secret{
		TypeMeta:   metaType("v1", "Secret"),
		ObjectMeta: objectMeta(namespace, ValkeyName(suite, instance), Labels(suite)),
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			keyPassword:   []byte(password),
			keyValkeyConf: []byte(ValkeyConfig(instance, password, maxMemory)),
		},
	}
}

// ValkeyService is the Service of a Valkey instance.
func ValkeyService(namespace, suite, instance string) *corev1.Service {
	name := ValkeyName(suite, instance)
	return &corev1.Service{
		TypeMeta:   metaType("v1", "Service"),
		ObjectMeta: objectMeta(namespace, name, Labels(suite)),
		Spec: corev1.ServiceSpec{
			Selector: valkeySelector(suite, instance),
			Ports: []corev1.ServicePort{{Name: valkeyPortName, Port: ValkeyPort,
				TargetPort: intstr.FromString(valkeyPortName), Protocol: corev1.ProtocolTCP}},
		},
	}
}

func valkeySelector(suite, instance string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":     "valkey",
		"app.kubernetes.io/instance": ValkeyName(suite, instance),
	}
}

// ValkeyParams is what a Valkey StatefulSet depends on.
type ValkeyParams struct {
	Namespace, Suite, Instance, Image string
	Component                         lasuitev1alpha1.Component
	// Config is the configuration file, hashed into the pod template.
	Config string
	// OpenShift lets the restricted SCC pick the user and the fsGroup.
	OpenShift bool
	// DeletePVC deletes the data volume with the StatefulSet (deletionPolicy Delete).
	DeletePVC bool
	// Placement of the pod, inherited from the platform and the Suite.
	Placement *lasuitev1alpha1.Placement
}

// ValkeyStatefulSet runs one Valkey pod, with a data volume for the durable instance.
func ValkeyStatefulSet(p ValkeyParams) (*appsv1.StatefulSet, error) {
	name := ValkeyName(p.Suite, p.Instance)
	labels := Labels(p.Suite)
	selector := valkeySelector(p.Suite, p.Instance)
	podLabels := map[string]string{}
	for k, v := range labels {
		podLabels[k] = v
	}
	for k, v := range selector {
		podLabels[k] = v
	}
	if p.Instance == ValkeyGrist {
		// The policies select this instance by its component: the namespace does not reach it, only the pods of Grist do.
		podLabels[labelComponent] = GristValkeyComponent
	}
	sum := sha256.Sum256([]byte(p.Config))

	pod := corev1.PodSpec{
		AutomountServiceAccountToken: new(false),
		EnableServiceLinks:           new(false),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot:   new(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:    "valkey",
			Image:   p.Image,
			Command: []string{"valkey-server", "/etc/valkey/" + keyValkeyConf},
			Ports:   []corev1.ContainerPort{{Name: valkeyPortName, ContainerPort: ValkeyPort, Protocol: corev1.ProtocolTCP}},
			ReadinessProbe: &corev1.Probe{
				ProbeHandler:  corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString(valkeyPortName)}},
				PeriodSeconds: 5,
			},
			LivenessProbe: &corev1.Probe{
				ProbeHandler:        corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString(valkeyPortName)}},
				InitialDelaySeconds: 10, PeriodSeconds: 10,
			},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false),
				ReadOnlyRootFilesystem:   new(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: dataVolume, MountPath: "/data"},
				{Name: keyConfig, MountPath: "/etc/valkey", ReadOnly: true},
			},
		}},
		Volumes: []corev1.Volume{{
			Name: keyConfig,
			VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
				SecretName: name, Items: []corev1.KeyToPath{{Key: keyValkeyConf, Path: keyValkeyConf}},
			}},
		}},
	}
	if !p.OpenShift {
		uid := int64(valkeyUID)
		pod.SecurityContext.RunAsUser, pod.SecurityContext.RunAsGroup, pod.SecurityContext.FSGroup = &uid, &uid, &uid
	}
	if p.Component.Resources != nil {
		pod.Containers[0].Resources = *p.Component.Resources.DeepCopy()
	}
	if pl := p.Placement; pl != nil {
		pod.NodeSelector = pl.NodeSelector
		pod.Tolerations = pl.Tolerations
		pod.Affinity = pl.Affinity
		pod.TopologySpreadConstraints = pl.TopologySpreadConstraints
		pod.PriorityClassName = pl.PriorityClassName
	}

	sts := &appsv1.StatefulSet{
		TypeMeta:   metaType("apps/v1", "StatefulSet"),
		ObjectMeta: objectMeta(p.Namespace, name, labels),
		Spec: appsv1.StatefulSetSpec{
			Replicas:    new(int32(1)),
			ServiceName: name,
			Selector:    &metav1.LabelSelector{MatchLabels: selector},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: podLabels,
					Annotations: map[string]string{AnnotationConfigHash: hex.EncodeToString(sum[:8])}},
				Spec: pod,
			},
		},
	}
	if p.Instance != ValkeyDurable && p.Instance != ValkeyGrist {
		sts.Spec.Template.Spec.Volumes = append(sts.Spec.Template.Spec.Volumes,
			corev1.Volume{Name: dataVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		return sts, nil
	}
	size := resource.MustParse(DefaultValkeyStorage)
	pvc := corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}}
	// The volume of the Valkey of Grist is the operator's: a size and a storage class that a team writes for the volume of the durable instance
	// are not given to it (the sessions of the users of Grist are in it, and the volume is small).
	if p.Component.Storage != nil && p.Instance != ValkeyGrist {
		if p.Component.Storage.Size != nil {
			size = p.Component.Storage.Size.DeepCopy()
		}
		if p.Component.Storage.StorageClassName != "" {
			pvc.StorageClassName = new(p.Component.Storage.StorageClassName)
		}
	}
	pvc.Resources.Requests = corev1.ResourceList{corev1.ResourceStorage: size}
	sts.Spec.VolumeClaimTemplates = []corev1.PersistentVolumeClaim{{
		ObjectMeta: metav1.ObjectMeta{Name: dataVolume, Labels: labels},
		Spec:       pvc,
	}}
	policy := appsv1.RetainPersistentVolumeClaimRetentionPolicyType
	if p.DeletePVC {
		policy = appsv1.DeletePersistentVolumeClaimRetentionPolicyType
	}
	sts.Spec.PersistentVolumeClaimRetentionPolicy = &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
		WhenDeleted: policy, WhenScaled: appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
	}
	return sts, nil
}

// StatefulSetReady tells whether a StatefulSet runs its current revision, ready.
func StatefulSetReady(sts *appsv1.StatefulSet) (bool, string) {
	want := int32(1)
	if sts.Spec.Replicas != nil {
		want = *sts.Spec.Replicas
	}
	st := sts.Status
	if st.ObservedGeneration < sts.Generation || st.ReadyReplicas < want || st.UpdatedReplicas < want ||
		(st.UpdateRevision != "" && st.CurrentRevision != st.UpdateRevision) {
		return false, fmt.Sprintf("%s: %d of %d ready", sts.Name, st.ReadyReplicas, want)
	}
	return true, ""
}

// CacheSecret is a cache connection Secret: one url key (connection Secret layout).
func CacheSecret(namespace, name, suite, valkeyURL string) *corev1.Secret {
	return &corev1.Secret{
		TypeMeta:   metaType("v1", "Secret"),
		ObjectMeta: objectMeta(namespace, name, Labels(suite)),
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"url": []byte(valkeyURL)},
	}
}

// ValkeyURL is the URL of a database of a Valkey server, with its credentials.
func ValkeyURL(host string, port int, username, password string, db int) string {
	u := url.URL{
		Scheme: "redis",
		User:   url.UserPassword(username, password),
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
		Path:   "/" + strconv.Itoa(db),
	}
	return u.String()
}
