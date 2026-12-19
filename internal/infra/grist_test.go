/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

func gristOnly() lasuitev1alpha1.SuiteApps {
	return lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
}

// Grist has a database and a role of its own, a bucket of its own and an instance of Valkey of its own, and it alone: it never makes the
// cache or the durable instance exist, and it is not one of the apps that use them (ADR-0031).
func TestGristHasItsOwnDatabaseBucketAndValkey(t *testing.T) {
	apps := gristOnly()
	dbs := Databases(apps, nil)
	if len(dbs) != 1 || dbs[0].App != release.AppGrist || dbs[0].Role != "grist" || dbs[0].Database != "grist" ||
		dbs[0].Connection != ConnectionDatabase {
		t.Errorf("databases of a Suite with Grist alone: %+v", dbs)
	}
	if got := Databases(apps, map[string]string{"database.grist": "documents"}); got[0].Database != "documents" {
		t.Errorf("an external server names the database: %+v", got)
	}
	if !GristEnabled(apps) || !ValkeyNeeded(apps) || SharedValkeyNeeded(apps) {
		t.Errorf("Grist alone: enabled %v, valkey %v, shared valkey %v; want true, true, false", GristEnabled(apps), ValkeyNeeded(apps),
			SharedValkeyNeeded(apps))
	}
	if len(CacheApps(apps)) != 0 {
		t.Errorf("Grist is one of the apps of the shared caches: %v", CacheApps(apps))
	}
	if !slices.Equal(StorageApps(apps), []string{release.AppGrist}) {
		t.Errorf("storage apps: %v", StorageApps(apps))
	}
	want := []lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentPostgreSQL, lasuitev1alpha1.ComponentValkey,
		lasuitev1alpha1.ComponentObjectStorage}
	if got := Needed(apps); !slices.Equal(got, want) {
		t.Errorf("components of Grist alone: %v, want %v", got, want)
	}
	// With Docs, the shared instances are there for Docs, and Grist is still not one of its apps.
	apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true}
	if !SharedValkeyNeeded(apps) || !slices.Equal(CacheApps(apps), []string{release.AppDocs}) ||
		!slices.Equal(StorageApps(apps), []string{release.AppDocs, release.AppGrist}) {
		t.Errorf("Docs and Grist: shared %v, cache apps %v, storage apps %v", SharedValkeyNeeded(apps), CacheApps(apps), StorageApps(apps))
	}
	names := GristConnectionNames("acme")
	if names.Database != "acme-grist-database" || names.Cache != "acme-grist-cache" || names.ObjectStorage != "acme-grist-object-storage" {
		t.Errorf("connection names: %+v", names)
	}
	if names.Cache == SecretName("acme", release.AppDocs, ConnectionCache) {
		t.Error("the cache Secret of Grist is the one of Docs")
	}
}

// The Valkey of Grist keeps its sessions on a volume, evicts nothing, requires its password, and has no other instance's database.
func TestTheValkeyOfGristIsOfItsOwn(t *testing.T) {
	cfg := ValkeyConfig(ValkeyGrist, "s3cr3t-pw", 0)
	for _, line := range []string{"requirepass s3cr3t-pw", "appendonly yes", "maxmemory-policy noeviction", "save \"\""} {
		if !strings.Contains(cfg, line+"\n") {
			t.Errorf("the configuration of the Valkey of Grist has no %q:\n%s", line, cfg)
		}
	}
	if strings.Contains(cfg, "allkeys-lru") {
		t.Error("the Valkey of Grist evicts keys")
	}
	if CacheDatabase(ValkeyGrist, release.AppGrist) != 0 {
		t.Error("Grist uses a database index other than 0")
	}
	if ValkeyName("acme", ValkeyGrist) == ValkeyName("acme", ValkeyCache) || ValkeyName("acme", ValkeyGrist) == ValkeyName("acme", ValkeyDurable) ||
		ValkeyName("acme", ValkeyGrist) == ValkeyName("other", ValkeyGrist) {
		t.Error("the Valkey of Grist shares a name with another instance or another Suite")
	}
	sts, err := ValkeyStatefulSet(ValkeyParams{Namespace: "ns", Suite: "acme", Instance: ValkeyGrist, Image: "img", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if len(sts.Spec.VolumeClaimTemplates) != 1 {
		t.Error("the Valkey of Grist keeps nothing on a volume: its sessions are lost at each restart")
	}
	if got := sts.Spec.Template.Labels[labelComponent]; got != GristValkeyComponent {
		t.Errorf("the pods of the Valkey of Grist have the component %q", got)
	}
	if sts.Spec.Selector.MatchLabels[labelComponent] != "" {
		t.Error("the component is in the selector of the StatefulSet, which cannot change")
	}
	cache, _ := ValkeyStatefulSet(ValkeyParams{Namespace: "ns", Suite: "acme", Instance: ValkeyCache, Image: "img", Config: ValkeyConfig(ValkeyCache, "p", 0)})
	if cache.Spec.Template.Labels[labelComponent] != "" {
		t.Error("the pods of the cache carry the component of the Valkey of Grist")
	}
}

func selects(sel metav1.LabelSelector, labels map[string]string) bool {
	for k, v := range sel.MatchLabels {
		if labels[k] != v {
			return false
		}
	}
	for _, e := range sel.MatchExpressions {
		v, has := labels[e.Key]
		switch e.Operator {
		case metav1.LabelSelectorOpIn:
			if !has || !slices.Contains(e.Values, v) {
				return false
			}
		case metav1.LabelSelectorOpNotIn:
			if has && slices.Contains(e.Values, v) {
				return false
			}
		case metav1.LabelSelectorOpExists:
			if !has {
				return false
			}
		case metav1.LabelSelectorOpDoesNotExist:
			if has {
				return false
			}
		}
	}
	return true
}

// ingressPeersOf lists, for a pod with these labels, every peer that the policies of the namespace let in, with its ports.
func ingressPeersOf(policies []*networkingv1.NetworkPolicy, labels map[string]string) (peers []networkingv1.NetworkPolicyPeer, ports []string) {
	for _, np := range policies {
		if !selects(np.Spec.PodSelector, labels) {
			continue
		}
		for _, rule := range np.Spec.Ingress {
			peers = append(peers, rule.From...)
			if len(rule.From) == 0 {
				peers = append(peers, networkingv1.NetworkPolicyPeer{}) // every source
			}
			for _, p := range rule.Ports {
				ports = append(ports, p.Port.String())
			}
			if len(rule.Ports) == 0 {
				ports = append(ports, "all")
			}
		}
	}
	return peers, ports
}

// Only the pods of Grist reach the Valkey of Grist, on 6379: the namespace as a whole does not, though it reaches the other instances.
func TestOnlyTheGristPodsReachTheValkeyOfGrist(t *testing.T) {
	p := SuitePolicyParams{Namespace: "ns", Suite: "acme", Grist: release.AppGrist}
	policies := SuitePolicies(p)
	valkeyPod := map[string]string{labelName: "valkey", labelInstance: ValkeyName("acme", ValkeyGrist), labelComponent: GristValkeyComponent}
	gristPod := map[string]string{labelName: release.AppGrist, labelInstance: release.AppGrist, labelComponent: "home"}
	otherPod := map[string]string{labelName: "docs", labelInstance: "docs"}

	peers, ports := ingressPeersOf(policies, valkeyPod)
	if len(peers) != 1 || peers[0].PodSelector == nil || peers[0].NamespaceSelector != nil || peers[0].IPBlock != nil {
		t.Fatalf("who reaches the Valkey of Grist: %+v, want one peer, a selector of pods", peers)
	}
	if !selects(*peers[0].PodSelector, gristPod) {
		t.Error("the pods of Grist do not reach their Valkey")
	}
	if selects(*peers[0].PodSelector, otherPod) || len(peers[0].PodSelector.MatchLabels) == 0 && len(peers[0].PodSelector.MatchExpressions) == 0 {
		t.Errorf("a pod of Docs reaches the Valkey of Grist, or the selector is empty: %+v", peers[0].PodSelector)
	}
	if !slices.Equal(ports, []string{"6379"}) {
		t.Errorf("ports: %v, want 6379 only", ports)
	}
	// The same selector protects every instance of Valkey that is not a cache: the other apps reach their own, as before.
	cachePod := map[string]string{labelName: "valkey", labelInstance: ValkeyName("acme", ValkeyCache)}
	if peers, _ := ingressPeersOf(policies, cachePod); len(peers) == 0 {
		t.Error("the pods of the cache are reached by nobody")
	}
	for _, np := range policies {
		if np.Name == ShortName("acme", "grist-valkey", 63) {
			for _, pt := range np.Spec.PolicyTypes {
				if pt != networkingv1.PolicyTypeIngress {
					t.Errorf("policy types: %v", np.Spec.PolicyTypes)
				}
			}
			continue
		}
	}
	// No Grist, no policy for it; and the pods of a namespace with no Grist are not changed by it.
	p.Grist = ""
	for _, np := range SuitePolicies(p) {
		if strings.Contains(np.Name, "grist") {
			t.Errorf("a policy for Grist in a Suite without it: %s", np.Name)
		}
	}
}

// S3Inspect reads the versioning of a bucket when it is asked to, and only then.
func TestS3InspectReadsTheVersioningOfTheBucket(t *testing.T) {
	var asked int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Has("versioning"):
			asked++
			switch {
			case strings.HasPrefix(r.URL.Path, "/bucket-denied"):
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
			case strings.HasPrefix(r.URL.Path, "/bucket-on"):
				_, _ = w.Write([]byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`))
			case strings.HasPrefix(r.URL.Path, "/bucket-suspended"):
				_, _ = w.Write([]byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`))
			default:
				_, _ = w.Write([]byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`))
			}
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	target := S3Target{Endpoint: srv.URL, Region: "eu-west-3", AccessKeyID: "AKIA", SecretAccessKey: "the-secret-key", AllowLocal: true}

	if b, err := S3Inspect(ctx, target, "bucket-on", false); err != nil || !b.Exists || b.Versioning != VersioningNotAsked || asked != 0 {
		t.Fatalf("versioning not asked: %+v, %v, asked %d", b, err, asked)
	}
	target.CheckVersioning = true
	for bucket, want := range map[string]Versioning{
		"bucket-on": VersioningEnabled, "bucket-suspended": VersioningOff, "bucket-never": VersioningOff, "bucket-denied": VersioningUnreadable,
	} {
		b, err := S3Inspect(ctx, target, bucket, false)
		if err != nil || !b.Exists || b.Versioning != want {
			t.Errorf("%s: %+v, %v; want versioning %d", bucket, b, err, want)
		}
	}
	// A bucket that is not there is no verdict on versioning.
	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer missing.Close()
	target.Endpoint = missing.URL
	if b, err := S3Inspect(ctx, target, "bucket-gone", false); err != nil || b.Exists || b.Versioning != VersioningNotAsked {
		t.Errorf("missing bucket: %+v, %v", b, err)
	}
}

// The volume of the Valkey of Grist is the operator's: the size and the storage class that a team writes for the volume of the durable instance
// are given to the durable instance only.
func TestTheVolumeOfTheValkeyOfGristIsTheOperators(t *testing.T) {
	size := resource.MustParse("20Gi")
	component := lasuitev1alpha1.Component{Storage: &lasuitev1alpha1.DatabaseStorage{Size: &size, StorageClassName: "fast"}}
	for instance, want := range map[string]string{ValkeyDurable: "20Gi", ValkeyGrist: DefaultValkeyStorage} {
		sts, err := ValkeyStatefulSet(ValkeyParams{Namespace: "ns", Suite: "acme", Instance: instance, Image: "img", Component: component,
			Config: ValkeyConfig(instance, "p", 0)})
		if err != nil {
			t.Fatal(err)
		}
		pvc := sts.Spec.VolumeClaimTemplates[0].Spec
		got := pvc.Resources.Requests[corev1.ResourceStorage]
		if got.String() != want {
			t.Errorf("%s: volume of %s, want %s", instance, got.String(), want)
		}
		if (pvc.StorageClassName != nil) != (instance == ValkeyDurable) {
			t.Errorf("%s: storage class %v", instance, pvc.StorageClassName)
		}
	}
}
