/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestCapabilities(t *testing.T) {
	dc := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	dc.FakedServerVersion = &version.Info{GitVersion: "v1.35.2+ocp.4.22"}
	dc.Resources = []*metav1.APIResourceList{
		{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{{Name: "deployments", Kind: "Deployment"}}},
		{GroupVersion: "route.openshift.io/v1", APIResources: []metav1.APIResource{{Name: "routes", Kind: "Route"}}},
	}
	caps, err := Capabilities(dc)
	if err != nil {
		t.Fatal(err)
	}
	if caps.KubeVersion.Major != "1" || caps.KubeVersion.Minor != "35" {
		t.Errorf("KubeVersion = %+v", caps.KubeVersion)
	}
	for _, v := range []string{"apps/v1", "apps/v1/Deployment", "route.openshift.io/v1", "route.openshift.io/v1/Route"} {
		if !caps.APIVersions.Has(v) {
			t.Errorf("APIVersions has no %s: %v", v, caps.APIVersions)
		}
	}
	if caps.APIVersions.Has("monitoring.coreos.com/v1") {
		t.Error("APIVersions lists a group that is not served")
	}
}
