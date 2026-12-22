/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"bufio"
	"context"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func TestValkeyConfig(t *testing.T) {
	durable := ValkeyConfig(ValkeyDurable, "pw", 0)
	for _, want := range []string{"requirepass pw", "appendonly yes", "maxmemory-policy noeviction", "dir /data"} {
		if !strings.Contains(durable, want+"\n") {
			t.Errorf("durable config lacks %q:\n%s", want, durable)
		}
	}
	cache := ValkeyConfig(ValkeyCache, "pw", 1000)
	for _, want := range []string{"appendonly no", "maxmemory-policy allkeys-lru", "maxmemory 1000"} {
		if !strings.Contains(cache, want+"\n") {
			t.Errorf("cache config lacks %q:\n%s", want, cache)
		}
	}
	c := lasuitev1alpha1.Component{Resources: &corev1.ResourceRequirements{
		Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("500Mi")}}}
	if got := ValkeyMaxMemory(c); got != 500*1024*1024*4/5 {
		t.Errorf("ValkeyMaxMemory = %d", got)
	}
}

func TestValkeyStatefulSet(t *testing.T) {
	size := resource.MustParse("5Gi")
	c := lasuitev1alpha1.Component{Storage: &lasuitev1alpha1.DatabaseStorage{Size: &size, StorageClassName: "gp3"}}
	durable, err := ValkeyStatefulSet(ValkeyParams{Namespace: "acme", Suite: "acme", Instance: ValkeyDurable,
		Image: "valkey", Component: c, Config: "a", DeletePVC: true})
	if err != nil {
		t.Fatal(err)
	}
	pvc := durable.Spec.VolumeClaimTemplates
	if len(pvc) != 1 || pvc[0].Spec.Resources.Requests.Storage().String() != "5Gi" || *pvc[0].Spec.StorageClassName != "gp3" {
		t.Errorf("volume claim templates = %+v", pvc)
	}
	if durable.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted != "Delete" {
		t.Error("DeletePVC does not delete the volume with the StatefulSet")
	}
	if *durable.Spec.Template.Spec.SecurityContext.RunAsUser != 999 {
		t.Error("Kubernetes: the Valkey user is not set")
	}
	other, _ := ValkeyStatefulSet(ValkeyParams{Namespace: "acme", Suite: "acme", Instance: ValkeyDurable,
		Image: "valkey", Config: "b", OpenShift: true})
	if other.Spec.Template.Spec.SecurityContext.RunAsUser != nil {
		t.Error("OpenShift: the user is left to the SCC")
	}
	if other.Spec.Template.Annotations[AnnotationConfigHash] == durable.Spec.Template.Annotations[AnnotationConfigHash] {
		t.Error("a new configuration does not change the pod template")
	}
	cache, _ := ValkeyStatefulSet(ValkeyParams{Namespace: "acme", Suite: "acme", Instance: ValkeyCache, Image: "valkey"})
	if len(cache.Spec.VolumeClaimTemplates) != 0 || cache.Spec.Template.Spec.Volumes[1].EmptyDir == nil {
		t.Error("the cache keeps no data")
	}
	if cache.Name != "acme-valkey-cache" || ValkeyName(strings.Repeat("a", 63), ValkeyDurable) == "" ||
		len(ValkeyName(strings.Repeat("a", 63), ValkeyDurable)) > 52 {
		t.Errorf("names: %s", cache.Name)
	}
}

func TestValkeyURL(t *testing.T) {
	if got := ValkeyURL("valkey.acme.svc", 6379, "", "p@ss/word", 2); got != "redis://:p%40ss%2Fword@valkey.acme.svc:6379/2" {
		t.Errorf("ValkeyURL = %s", got)
	}
	if got := ValkeyURL("v", 6380, "app", "pw", 0); got != "redis://app:pw@v:6380/0" {
		t.Errorf("ValkeyURL = %s", got)
	}
}

// fakeValkey answers AUTH with the given password, then PING.
func fakeValkey(t *testing.T, password string) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				authed := password == ""
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
					args := make([]string, 0, n)
					for range n {
						_, _ = r.ReadString('\n')
						a, _ := r.ReadString('\n')
						args = append(args, strings.TrimSpace(a))
					}
					switch {
					case args[0] == "AUTH" && args[len(args)-1] == password:
						authed = true
						_, _ = conn.Write([]byte("+OK\r\n"))
					case args[0] == "AUTH":
						_, _ = conn.Write([]byte("-WRONGPASS invalid username-password pair\r\n"))
					case args[0] == "PING" && authed:
						_, _ = conn.Write([]byte("+PONG\r\n"))
					default:
						_, _ = conn.Write([]byte("-NOAUTH Authentication required.\r\n"))
					}
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func TestValkeyPing(t *testing.T) {
	host, port := fakeValkey(t, "right")
	ctx := context.Background()
	if err := ValkeyPing(ctx, ValkeyTarget{Host: host, Port: port, Password: "right"}); err != nil {
		t.Errorf("right password: %v", err)
	}
	err := ValkeyPing(ctx, ValkeyTarget{Host: host, Port: port, Password: "wrong-secret"})
	if err == nil || !strings.Contains(err.Error(), "WRONGPASS") || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("wrong password: %v", err)
	}
	if err := ValkeyPing(ctx, ValkeyTarget{Host: host, Port: port}); err == nil || !strings.Contains(err.Error(), "NOAUTH") {
		t.Errorf("no password: %v", err)
	}
}

// TestGristValkeySizedIsTheOperatorsWhateverTheComponentSays (D3, the user, 2026-12-22): the memory limit and the request of the instance of Grist are fixed, whether the component has no resources, a
// bigger or a smaller memory limit, a memory request above the limit, or is external; the processor that a team gave is kept; the component that was given is not changed; and maxmemory follows the limit.
func TestGristValkeySizedIsTheOperatorsWhateverTheComponentSays(t *testing.T) {
	mem := func(limit, request string) *corev1.ResourceRequirements {
		r := &corev1.ResourceRequirements{Limits: corev1.ResourceList{}, Requests: corev1.ResourceList{}}
		if limit != "" {
			r.Limits[corev1.ResourceMemory] = resource.MustParse(limit)
		}
		if request != "" {
			r.Requests[corev1.ResourceMemory] = resource.MustParse(request)
		}
		return r
	}
	wantLimit, wantRequest := resource.MustParse(GristValkeyMemoryLimit), resource.MustParse(GristValkeyMemoryRequest)
	for name, c := range map[string]lasuitev1alpha1.Component{
		"no resources":              {Kind: lasuitev1alpha1.ComponentValkey, Managed: true},
		"a limit of 8Gi":            {Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Resources: mem("8Gi", "4Gi")},
		"a limit of 16Mi":           {Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Resources: mem("16Mi", "8Mi")},
		"a request above the limit": {Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Resources: mem("128Mi", "2Gi")},
		"only a request":            {Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Resources: mem("", "1Gi")},
		"an external component":     {Kind: lasuitev1alpha1.ComponentValkey, Managed: false, External: &lasuitev1alpha1.ExternalComponent{Endpoint: "valkey.example.com:6379"}},
		"a managed one with a processor": {Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Resources: &corev1.ResourceRequirements{
			Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m")}}},
	} {
		before := c.DeepCopy()
		got := GristValkeySized(c)
		if got.Resources.Limits.Memory().Cmp(wantLimit) != 0 || got.Resources.Requests.Memory().Cmp(wantRequest) != 0 {
			t.Errorf("%s: limit %s, request %s", name, got.Resources.Limits.Memory(), got.Resources.Requests.Memory())
		}
		if want := wantLimit.Value() * 4 / 5; ValkeyMaxMemory(got) != want {
			t.Errorf("%s: maxmemory %d, want %d", name, ValkeyMaxMemory(got), want)
		}
		if !strings.Contains(ValkeyConfig(ValkeyGrist, "x", ValkeyMaxMemory(got)), "maxmemory 214748364\n") || !strings.Contains(ValkeyConfig(ValkeyGrist, "x", ValkeyMaxMemory(got)), "maxmemory-policy noeviction") {
			t.Errorf("%s: the configuration of the instance of Grist has no maxmemory with noeviction", name)
		}
		if !equalComponents(before, &c) {
			t.Errorf("%s: the component that was given was changed", name)
		}
	}
	cpu := GristValkeySized(lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey, Managed: true,
		Resources: &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m")}}})
	if cpu.Resources.Limits.Cpu().String() != "500m" {
		t.Errorf("the processor of the team is lost: %v", cpu.Resources.Limits)
	}
}

func equalComponents(a, b *lasuitev1alpha1.Component) bool {
	return reflect.DeepEqual(a.Resources, b.Resources) && a.Managed == b.Managed && reflect.DeepEqual(a.External, b.External)
}
