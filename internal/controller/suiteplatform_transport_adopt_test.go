package controller

import (
	"context"
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// What a pass reads can only raise the transport that it works from: the platform that the API holds may have lost its status (a
// restore), or be behind the cache that the pass started from, and neither may send the pass back to a lower transport.
func TestWhatAPassReadsOnlyRaisesItsTransport(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ held, cached, want string }{
		{"", "https", "https"},
		{"http", "https", "https"},
		{"https", "https", "https"},
		{"httpsOnly", "https", "httpsOnly"},
		{"https", "", "https"},
		{"httpsOnly", "httpsOnly", "httpsOnly"},
		{"", "", ""},
	} {
		held := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"},
			Status: lasuitev1alpha1.SuitePlatformStatus{IdentityTransport: tc.held}}
		held.Spec.Identity.Keycloak.Managed = true
		sp := held.DeepCopy()
		sp.Status.IdentityTransport = tc.cached
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).Build()}
		if err := r.adoptLiveTransport(context.Background(), sp); err != nil {
			t.Fatalf("held %q, cached %q: %v", tc.held, tc.cached, err)
		}
		if sp.Status.IdentityTransport != tc.want {
			t.Errorf("the API holds %q, the pass started from %q: it works from %q, want %q", tc.held, tc.cached,
				sp.Status.IdentityTransport, tc.want)
		}
	}
}

// A Keycloak resource closes HTTP for the operator only when the operator did it: with the certificate of its Service, and with the
// annotation that it sets in the apply that closes the port, which names the platform. An edit by anyone else does not add it, and a
// restore that makes the resource again keeps it.
func TestOnlyAClosureThatTheOperatorMadeIsTakenForOne(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"}}
	ours := identity.TLSServiceName(sp.Name)
	build := func(httpEnabled bool, tlsSecret string, annotations map[string]string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{
			"httpEnabled": httpEnabled, "tlsSecret": tlsSecret}}}}
		u.SetAnnotations(annotations)
		return u
	}
	closedBy := func(name string) map[string]string { return map[string]string{identity.AnnotationHTTPClosedBy: name} }
	for name, tc := range map[string]struct {
		kc   *unstructured.Unstructured
		want bool
	}{
		"closed by the operator of this platform": {build(false, ours, closedBy(sp.Name)), true},
		"closed by hand, with no annotation":      {build(false, ours, nil), false},
		"an annotation of another platform":       {build(false, ours, closedBy("another")), false},
		"an empty annotation":                     {build(false, ours, closedBy("")), false},
		"another annotation":                      {build(false, ours, map[string]string{"lasuite.startx.fr/database-hash": sp.Name}), false},
		"the certificate of another":              {build(false, "another-serving", closedBy(sp.Name)), false},
		"no certificate":                          {build(false, "", closedBy(sp.Name)), false},
		"open, with the annotation":               {build(true, ours, closedBy(sp.Name)), false},
		"no http section":                         {&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}}}, false},
		"no httpEnabled":                          {&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{"tlsSecret": ours}}}}, false},
	} {
		if got := closedByTheOperator(tc.kc, sp); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// A read that fails stops the pass: a transport that is not known is not a transport that is lower.
func TestAReadThatFailsInTheAdoptionStopsThePass(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("the API server is not reachable")
	for name, tc := range map[string]struct {
		held      string
		intercept interceptor.Funcs
	}{
		"the platform": {"", interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
				return boom
			}
			return c.Get(ctx, key, obj, opts...)
		}}},
		"the Keycloak resource": {"", interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*unstructured.Unstructured); ok {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "keycloaks"}, key.Name, boom)
			}
			return c.Get(ctx, key, obj, opts...)
		}}},
		"the Suites": {"", interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			return boom
		}}},
	} {
		held := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"}}
		held.Spec.Identity.Keycloak.Managed = true
		held.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).WithInterceptorFuncs(tc.intercept).Build()}
		sp := held.DeepCopy()
		sp.Status.IdentityTransport = tc.held
		if err := r.adoptLiveTransport(context.Background(), sp); err == nil {
			t.Errorf("a failed read of %s did not stop the pass", name)
		}
	}
}

// The resource that the operator closed is read whatever the API holds, short of httpsOnly (what runs is what counts: an older status
// that a restore brings back must not reopen it); the Suites are read only when the API holds nothing.
func TestTheEvidenceIsReadInTheOrderOfItsStrength(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	closed := func() *unstructured.Unstructured {
		kc := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{
			"httpEnabled": false, "tlsSecret": identity.TLSServiceName("adopt")}}}}
		kc.SetAnnotations(map[string]string{identity.AnnotationHTTPClosedBy: "adopt"})
		return kc
	}
	for name, tc := range map[string]struct {
		held          string
		resource      *unstructured.Unstructured
		wantTransport string
		wantSuites    bool
	}{
		"https held, the operator closed the resource":   {identity.TransportHTTPS, closed(), identity.TransportHTTPSOnly, false},
		"nothing held, the operator closed the resource": {"", closed(), identity.TransportHTTPSOnly, false},
		"https held, no resource":                        {identity.TransportHTTPS, nil, identity.TransportHTTPS, false},
		"nothing held, no resource":                      {"", nil, "", true},
	} {
		held := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"}}
		held.Spec.Namespace = "lasuite-adopt"
		held.Spec.Identity.Keycloak.Managed = true
		held.Status.IdentityTransport = tc.held
		var listed bool
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if u, ok := obj.(*unstructured.Unstructured); ok {
					if tc.resource == nil {
						return apierrors.NewNotFound(schema.GroupResource{Resource: "keycloaks"}, key.Name)
					}
					tc.resource.DeepCopyInto(u)
					return nil
				}
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				listed = true
				return c.List(ctx, list, opts...)
			}}).Build()}
		sp := held.DeepCopy()
		if err := r.adoptLiveTransport(context.Background(), sp); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sp.Status.IdentityTransport != tc.wantTransport {
			t.Errorf("%s: the pass works from %q, want %q", name, sp.Status.IdentityTransport, tc.wantTransport)
		}
		if listed != tc.wantSuites {
			t.Errorf("%s: the Suites were listed: %v, want %v", name, listed, tc.wantSuites)
		}
	}
}
