/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

func pgComponent(managed bool) lasuitev1alpha1.Component {
	c := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: managed}
	if !managed {
		c.External = &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", SSLMode: "disable"}
	} else {
		c.Provider = "cnpg"
	}
	return c
}

func s3External() lasuitev1alpha1.Component {
	return lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentObjectStorage, Managed: false,
		External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://s3.example.com"}}
}

// TestGristRefusesAPlatformDefaultExternalService (D2, the user, 2026-12-22): Grist does not run on the external PostgreSQL or object storage that the platform gives to every Suite, until the isolation per Suite
// is done. A Suite that lists a component of that kind has its own service (its list replaces the platform's, external block included), and a managed service is the Suite's own.
func TestGristRefusesAPlatformDefaultExternalService(t *testing.T) {
	platform := func(c ...lasuitev1alpha1.Component) *lasuitev1alpha1.SuitePlatform {
		return &lasuitev1alpha1.SuitePlatform{Spec: lasuitev1alpha1.SuitePlatformSpec{Components: c}}
	}
	for _, tc := range []struct {
		name     string
		platform *lasuitev1alpha1.SuitePlatform
		suite    []lasuitev1alpha1.Component
		refused  []string // the services that the text names
	}{
		{"nothing external anywhere", platform(pgComponent(true)), nil, nil},
		{"an external PostgreSQL of the platform", platform(pgComponent(false)), nil, []string{"PostgreSQL"}},
		{"an external object storage of the platform", platform(s3External()), nil, []string{"object storage"}},
		{"both", platform(pgComponent(false), s3External()), nil, []string{"PostgreSQL", "object storage"}},
		{"an external PostgreSQL of the platform that the Suite replaces with its own", platform(pgComponent(false)), []lasuitev1alpha1.Component{pgComponent(false)}, nil},
		{"an external PostgreSQL of the platform that the Suite replaces with a managed one", platform(pgComponent(false)), []lasuitev1alpha1.Component{pgComponent(true)}, nil},
		{"an external object storage of the platform that the Suite replaces with its own", platform(s3External()), []lasuitev1alpha1.Component{s3External()}, nil},
		{"the Suite owns the storage and the platform gives the database", platform(pgComponent(false), s3External()), []lasuitev1alpha1.Component{s3External()}, []string{"PostgreSQL"}},
		{"a managed PostgreSQL of the platform and the Suite's own storage", platform(pgComponent(true)), []lasuitev1alpha1.Component{s3External()}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := gristPlatformDefaultRefusal(tc.platform, tc.suite)
			if len(tc.refused) == 0 {
				if got != "" {
					t.Fatalf("Grist is refused: %q", got)
				}
				return
			}
			if got == "" {
				t.Fatal("Grist is not refused")
			}
			if want := "external " + strings.Join(tc.refused, " and "); !strings.Contains(got, want) {
				t.Errorf("the text does not say %q: %q", want, got)
			}
			for _, service := range []string{"PostgreSQL", "object storage"} {
				if !contains(tc.refused, service) && strings.Contains(got, "external "+service) {
					t.Errorf("the text names the %s, which is not refused: %q", service, got)
				}
			}
			for _, leak := range []string{"pg.example.com", "s3.example.com", "5432"} {
				if strings.Contains(got, leak) {
					t.Errorf("the text echoes %q: %q", leak, got)
				}
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestGristIsRefusedWhenThePlatformIsNotKnown: a caller with no platform cannot say that the services are not the platform's default, so it fails closed.
func TestGristIsRefusedWhenThePlatformIsNotKnown(t *testing.T) {
	if got := gristPlatformDefaultRefusal(nil, nil); !strings.Contains(got, "platform of the Suite is not known") {
		t.Errorf("a nil platform is not refused: %q", got)
	}
	if got := gristPlatformDefaultRefusal(&lasuitev1alpha1.SuitePlatform{}, nil); got != "" {
		t.Errorf("a platform with no external service is refused: %q", got)
	}
}

// TestTheInfrastructureOfASuiteLeavesGristOutWhileItIsRefused: the apps that the infrastructure is made for lose Grist when it is refused (and keep the others), so that no database, role, Valkey or bucket
// is made for it, and the Suite says why in GristInfrastructureReady (suite_infra.go).
func TestTheInfrastructureOfASuiteLeavesGristOutWhileItIsRefused(t *testing.T) {
	s := newSuite("d2")
	s.Spec.Apps = lasuitev1alpha1.SuiteApps{
		Docs:  &lasuitev1alpha1.SuiteApp{Enabled: true},
		Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}},
	}
	s.Spec.Components = nil
	external := &lasuitev1alpha1.SuitePlatform{Spec: lasuitev1alpha1.SuitePlatformSpec{Components: []lasuitev1alpha1.Component{pgComponent(false)}}}
	managed := &lasuitev1alpha1.SuitePlatform{Spec: lasuitev1alpha1.SuitePlatformSpec{Components: []lasuitev1alpha1.Component{pgComponent(true)}}}
	r := &SuiteReconciler{EnableGrist: true}
	if apps := r.infraApps(s, external); infra.GristEnabled(apps) || apps.Docs == nil || len(infra.Databases(apps, nil)) == 0 {
		t.Errorf("a refused Grist is still in the infrastructure, or Docs is not: %+v", apps)
	}
	if apps := r.infraApps(s, managed); !infra.GristEnabled(apps) || apps.Docs == nil {
		t.Errorf("Grist was dropped from the infrastructure of a platform that gives it nothing external: %+v", apps)
	}
	if apps := r.infraApps(s, nil); infra.GristEnabled(apps) {
		t.Errorf("a platform that is not known does not refuse Grist: a caller with none fails open: %+v", apps)
	}
	if s.Spec.Apps.Grist == nil {
		t.Error("infraApps changed the spec of the Suite")
	}
}

// TestAGristOfASuiteIsRefusedWhileItsServicesAreThePlatformDefault: the gate of the Grist reconciler refuses, with the reason PlatformDefaultServiceRefused and a text without any value, a Grist that a Suite
// made on a platform default external service; it decides nothing for a Grist that no Suite owns, and a platform that cannot be read stops the pass with its own message.
func TestAGristOfASuiteIsRefusedWhileItsServicesAreThePlatformDefault(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	owned := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owner}}
	team := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	suite := func(components ...lasuitev1alpha1.Component) *lasuitev1alpha1.Suite {
		return &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Components: components,
				Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
			Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
	}
	platform := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "platform"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Components: []lasuitev1alpha1.Component{pgComponent(false), s3External()}}}
	k := gristApp{enabled: true}

	t.Run("a Grist of a Suite on the platform default services is refused", func(t *testing.T) {
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite(), platform).Build(), app: k}
		st := k.noPlatformDefaultService(context.Background(), r, owned)
		if st == nil || st.state != stateDegraded || st.reason != lasuitev1alpha1.ReasonPlatformDefaultServiceRefused || st.requeue == 0 {
			t.Fatalf("step %v: the Grist must be refused, with the reason of D2, and read again later", st)
		}
		if !strings.Contains(st.message, "PostgreSQL and object storage") || strings.Contains(st.message, "example.com") {
			t.Errorf("the message: %q", st.message)
		}
		if gate := k.gate(context.Background(), r, owned); gate == nil || gate.reason != lasuitev1alpha1.ReasonPlatformDefaultServiceRefused {
			t.Errorf("the gate does not refuse it: %v", gate)
		}
	})
	t.Run("the same Grist goes on when the Suite has its own services", func(t *testing.T) {
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite(pgComponent(false), s3External()), platform).Build(), app: k}
		if st := k.noPlatformDefaultService(context.Background(), r, owned); st != nil {
			t.Fatalf("step %v: the Suite's own services are not the platform default", st)
		}
	})
	t.Run("a Grist that no Suite owns is not concerned", func(t *testing.T) {
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite(), platform).Build(), app: k}
		if st := k.noPlatformDefaultService(context.Background(), r, team); st != nil {
			t.Fatalf("step %v", st)
		}
	})
	t.Run("a platform that cannot be read stops the pass", func(t *testing.T) {
		for name, c := range map[string]client.Client{
			"not found": fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite()).Build(),
			"forbidden": fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite(), platform).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
						return apierrors.NewForbidden(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suiteplatforms"}, key.Name, errors.New("denied"))
					}
					return c.Get(ctx, key, obj, opts...)
				}}).Build(),
		} {
			r := &appReconciler{Client: c, app: k}
			st := k.noPlatformDefaultService(context.Background(), r, owned)
			if st == nil || st.state != stateDegraded || st.reason != lasuitev1alpha1.ReasonSuiteUnreadable || !strings.Contains(st.message, "SuitePlatform of the Suite cannot be read") {
				t.Errorf("%s: step %v", name, st)
			}
		}
	})
}
