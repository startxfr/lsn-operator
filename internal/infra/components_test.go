/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func TestEffectiveDefaults(t *testing.T) {
	got := Effective(nil, nil)
	want := map[lasuitev1alpha1.ComponentKind]string{
		lasuitev1alpha1.ComponentPostgreSQL:    ProviderCNPG,
		lasuitev1alpha1.ComponentValkey:        ProviderBuiltin,
		lasuitev1alpha1.ComponentObjectStorage: ProviderAuto,
		lasuitev1alpha1.ComponentOpenSearch:    ProviderOpenSearchOperator,
	}
	for k, p := range want {
		if c := got[k]; !c.Managed || c.Provider != p {
			t.Errorf("%s = %+v, want managed by %s", k, c, p)
		}
	}
}

func TestEffectiveOverridesFieldByField(t *testing.T) {
	size := resource.MustParse("10Gi")
	platform := []lasuitev1alpha1.Component{{
		Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: ProviderCNPG,
		Instances: new(int32(1)),
		Storage:   &lasuitev1alpha1.DatabaseStorage{Size: &size, StorageClassName: "gp3"},
		Resources: &corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")}},
	}}
	bigger := resource.MustParse("20Gi")
	suite := []lasuitev1alpha1.Component{{
		Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true,
		Instances: new(int32(2)),
		Storage:   &lasuitev1alpha1.DatabaseStorage{Size: &bigger},
	}}
	got := Effective(platform, suite)[lasuitev1alpha1.ComponentPostgreSQL]
	if got.Provider != ProviderCNPG || *got.Instances != 2 {
		t.Errorf("provider %q, instances %d", got.Provider, *got.Instances)
	}
	if got.Storage.Size.String() != "20Gi" || got.Storage.StorageClassName != "gp3" {
		t.Errorf("storage = %+v, want 20Gi on gp3", got.Storage)
	}
	if got.Resources == nil || got.Resources.Requests.Cpu().String() != "100m" {
		t.Errorf("resources = %+v, want the platform requests", got.Resources)
	}
	if platform[0].Storage.Size.String() != "10Gi" {
		t.Error("Effective changed the platform default")
	}
}

func TestEffectiveExternalOverManaged(t *testing.T) {
	platform := []lasuitev1alpha1.Component{{
		Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: ProviderCNPG, Instances: new(int32(3)),
	}}
	ext := &lasuitev1alpha1.ExternalComponent{Endpoint: "pg:5432",
		CredentialsSecretRef: corev1.LocalObjectReference{Name: "pg"}}
	got := Effective(platform, []lasuitev1alpha1.Component{{
		Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false, External: ext,
	}})[lasuitev1alpha1.ComponentPostgreSQL]
	want := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, External: ext}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// And back: a managed Suite component over an external default drops external.
	got = Effective([]lasuitev1alpha1.Component{want}, []lasuitev1alpha1.Component{{
		Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true,
	}})[lasuitev1alpha1.ComponentPostgreSQL]
	if !got.Managed || got.External != nil || got.Provider != ProviderCNPG {
		t.Errorf("got %+v, want managed by cnpg", got)
	}
}

func TestNeeded(t *testing.T) {
	on := &lasuitev1alpha1.SuiteApp{Enabled: true}
	cases := []struct {
		apps lasuitev1alpha1.SuiteApps
		want []lasuitev1alpha1.ComponentKind
	}{
		{lasuitev1alpha1.SuiteApps{}, nil},
		{lasuitev1alpha1.SuiteApps{FileScanner: on}, nil},
		{lasuitev1alpha1.SuiteApps{Docs: on, Drive: &lasuitev1alpha1.SuiteApp{}}, Kinds[:3]},
		{lasuitev1alpha1.SuiteApps{Messages: &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: *on}}, Kinds},
	}
	for i, c := range cases {
		if got := Needed(c.apps); !reflect.DeepEqual(got, c.want) {
			t.Errorf("case %d: got %v, want %v", i, got, c.want)
		}
	}
}
