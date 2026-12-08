/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func fakeDiscovery(groupVersions ...string) *fakediscovery.FakeDiscovery {
	d := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	for _, gv := range groupVersions {
		d.Resources = append(d.Resources, &metav1.APIResourceList{GroupVersion: gv})
	}
	return d
}

func TestDiscoveryDetector(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		groupVersions []string
		want          lasuitev1alpha1.PlatformType
	}{
		"openshift":  {[]string{"v1", RouteGroupVersion}, lasuitev1alpha1.PlatformOpenShift},
		"kubernetes": {[]string{"v1", "apps/v1"}, lasuitev1alpha1.PlatformKubernetes},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := DiscoveryDetector{Discovery: fakeDiscovery(c.groupVersions...)}.Detect(ctx)
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if got != c.want {
				t.Fatalf("Detect = %q, want %q", got, c.want)
			}
		})
	}
}

func TestDiscoveryDetectorError(t *testing.T) {
	d := fakeDiscovery()
	d.PrependReactor("get", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	if _, err := (DiscoveryDetector{Discovery: d}).Detect(context.Background()); err == nil {
		t.Fatal("Detect succeeded, want the discovery error")
	}
}

func TestResolve(t *testing.T) {
	ctx := context.Background()
	detector := Static(lasuitev1alpha1.PlatformOpenShift)
	for spec, want := range map[lasuitev1alpha1.PlatformType]lasuitev1alpha1.PlatformType{
		"":                                 lasuitev1alpha1.PlatformOpenShift,
		lasuitev1alpha1.PlatformAuto:       lasuitev1alpha1.PlatformOpenShift,
		lasuitev1alpha1.PlatformKubernetes: lasuitev1alpha1.PlatformKubernetes,
		lasuitev1alpha1.PlatformOpenShift:  lasuitev1alpha1.PlatformOpenShift,
	} {
		got, err := Resolve(ctx, detector, spec)
		if err != nil || got != want {
			t.Fatalf("Resolve(%q) = %q, %v; want %q", spec, got, err, want)
		}
	}
}
