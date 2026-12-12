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
		// The file scanner alone keeps its queue in Valkey (ADR-0018).
		{lasuitev1alpha1.SuiteApps{FileScanner: on}, []lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentValkey}},
		{lasuitev1alpha1.SuiteApps{Docs: on, Drive: &lasuitev1alpha1.SuiteApp{}}, Kinds[:3]},
		{lasuitev1alpha1.SuiteApps{Messages: &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: *on}}, Kinds},
	}
	for i, c := range cases {
		if got := Needed(c.apps); !reflect.DeepEqual(got, c.want) {
			t.Errorf("case %d: got %v, want %v", i, got, c.want)
		}
	}
}

func TestMergePlacement(t *testing.T) {
	if MergePlacement(nil, &lasuitev1alpha1.Placement{}) != nil {
		t.Error("an empty placement is not nil")
	}
	tol := []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpExists}}
	platform := &lasuitev1alpha1.Placement{NodeSelector: map[string]string{"a": "1"}, Tolerations: tol, PriorityClassName: "low"}
	got := MergePlacement(platform, &lasuitev1alpha1.Placement{NodeSelector: map[string]string{"b": "2"}})
	if !reflect.DeepEqual(got.NodeSelector, map[string]string{"b": "2"}) || len(got.Tolerations) != 1 || got.PriorityClassName != "low" {
		t.Errorf("got %+v", got)
	}
}

func TestClusterPlacement(t *testing.T) {
	p := &lasuitev1alpha1.Placement{
		Affinity: &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{Weight: 50,
				PodAffinityTerm: corev1.PodAffinityTerm{TopologyKey: "zone"}}}}},
		TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{MaxSkew: 1, TopologyKey: "zone",
			WhenUnsatisfiable: corev1.ScheduleAnyway}},
	}
	u, err := PostgreSQLCluster("acme", "acme", "img", lasuitev1alpha1.Component{}, nil, p)
	if err != nil {
		t.Fatal(err)
	}
	spec := u.Object["spec"].(map[string]any)
	aff := spec["affinity"].(map[string]any)
	anti := aff["additionalPodAntiAffinity"].(map[string]any)
	if _, ok := anti["preferredDuringSchedulingIgnoredDuringExecution"]; !ok || aff["nodeAffinity"] != nil {
		t.Errorf("affinity = %v", aff)
	}
	if tsc := spec["topologySpreadConstraints"].([]any); len(tsc) != 1 {
		t.Errorf("topologySpreadConstraints = %v", tsc)
	}
}

// TestEffectiveBackup checks that the backup settings of a Suite reach the effective
// component, and go with the component when it is not managed.
func TestEffectiveBackup(t *testing.T) {
	backup := &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b/p"}
	got := Effective(nil, []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Backup: backup}})
	if b := got[lasuitev1alpha1.ComponentPostgreSQL].Backup; b == nil || b.DestinationPath != "s3://b/p" || b == backup {
		t.Errorf("the effective backup = %+v, want a copy of the settings", b)
	}
	got = Effective(nil, []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false, Backup: backup}})
	if got[lasuitev1alpha1.ComponentPostgreSQL].Backup != nil {
		t.Error("an external PostgreSQL keeps backup settings")
	}
	if Effective(nil, nil)[lasuitev1alpha1.ComponentPostgreSQL].Backup != nil {
		t.Error("backup settings from nowhere")
	}
}
