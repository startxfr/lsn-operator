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
	"github.com/startxfr/lsn-operator/internal/apply"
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

// A Keycloak resource closes its HTTP port for the operator only when the operator did it: with the certificate of its Service, and with
// the field set by its own field manager. An edit by anyone else is not a record.
func TestOnlyAClosureThatTheOperatorMadeIsTakenForOne(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"}}
	build := func(httpEnabled bool, tlsSecret, manager string, operation metav1.ManagedFieldsOperationType, fields string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{
			"httpEnabled": httpEnabled, "tlsSecret": tlsSecret}}}}
		raw := &metav1.FieldsV1{}
		raw.SetRawString(fields)
		u.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: manager, Operation: operation, FieldsV1: raw}})
		return u
	}
	const owned = `{"f:spec":{"f:http":{"f:httpEnabled":{},"f:tlsSecret":{}}}}`
	const notOwned = `{"f:spec":{"f:http":{"f:tlsSecret":{}}}}`
	ours := identity.TLSServiceName(sp.Name)
	for name, tc := range map[string]struct {
		kc   *unstructured.Unstructured
		want bool
	}{
		"closed by the operator":          {build(false, ours, apply.FieldOwner, metav1.ManagedFieldsOperationApply, owned), true},
		"closed by someone else":          {build(false, ours, "kubectl-edit", metav1.ManagedFieldsOperationUpdate, owned), false},
		"closed by a tool that applies":   {build(false, ours, "a-gitops-tool", metav1.ManagedFieldsOperationApply, owned), false},
		"the operator does not own it":    {build(false, ours, apply.FieldOwner, metav1.ManagedFieldsOperationApply, notOwned), false},
		"the certificate of another":      {build(false, "another-serving", apply.FieldOwner, metav1.ManagedFieldsOperationApply, owned), false},
		"no certificate":                  {build(false, "", apply.FieldOwner, metav1.ManagedFieldsOperationApply, owned), false},
		"open":                            {build(true, ours, apply.FieldOwner, metav1.ManagedFieldsOperationApply, owned), false},
		"fields that are not JSON":        {build(false, ours, apply.FieldOwner, metav1.ManagedFieldsOperationApply, "not json"), false},
		"fields of another shape":         {build(false, ours, apply.FieldOwner, metav1.ManagedFieldsOperationApply, `{"f:spec":"x"}`), false},
		"no managed fields at all":        {&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{"httpEnabled": false, "tlsSecret": ours}}}}, false},
		"no http section":                 {&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{}}}, false},
		"httpEnabled that the spec lacks": {&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"http": map[string]any{"tlsSecret": ours}}}}, false},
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
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).WithInterceptorFuncs(tc.intercept).Build()}
		sp := held.DeepCopy()
		sp.Status.IdentityTransport = tc.held
		if err := r.adoptLiveTransport(context.Background(), sp); err == nil {
			t.Errorf("a failed read of %s did not stop the pass", name)
		}
	}
}

// The resource and the Suites are evidence for a status that the API does not hold, and only then: a platform that records https is not
// made to look closed by a resource, and nothing else is read for it.
func TestTheEvidenceIsNotReadWhileTheAPIHoldsATransport(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	held := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "adopt"}}
	held.Spec.Namespace = "lasuite-adopt"
	held.Spec.Identity.Keycloak.Managed = true
	held.Status.IdentityTransport = identity.TransportHTTPS
	read := func(what string) { t.Errorf("%s was read while the API holds a transport", what) }
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(held).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*unstructured.Unstructured); ok {
				read("the Keycloak resource")
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			read("the list of the Suites")
			return c.List(ctx, list, opts...)
		}}).Build()}
	sp := held.DeepCopy()
	if err := r.adoptLiveTransport(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if sp.Status.IdentityTransport != identity.TransportHTTPS {
		t.Errorf("the pass works from %q, want https", sp.Status.IdentityTransport)
	}
}
