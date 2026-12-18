package controller

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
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
