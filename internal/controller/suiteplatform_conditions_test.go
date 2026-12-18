package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The two warnings of the transport of a managed Keycloak are about it: a platform that is no longer managed (Keycloak run by the
// customer, or none) must not keep them.
func TestAPlatformThatIsNotManagedAnyMoreKeepsNoWarningOfTheTransport(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	// The same block comes before the branch of an external Keycloak, which needs a whole platform to run: the case with none is enough.
	for name, kc := range map[string]lasuitev1alpha1.KeycloakSpec{"none": {Managed: false}} {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Spec.Identity.Keycloak = kc
		for _, c := range []string{lasuitev1alpha1.ConditionKeycloakOverHTTP, lasuitev1alpha1.ConditionHTTPCloseBlocked} {
			meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: "x"})
		}
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
		_, _, _ = r.checkIdentity(context.Background(), sp) // what it says is not the point: it must not keep the warnings
		for _, c := range []string{lasuitev1alpha1.ConditionKeycloakOverHTTP, lasuitev1alpha1.ConditionHTTPCloseBlocked} {
			if meta.FindStatusCondition(sp.Status.Conditions, c) != nil {
				t.Errorf("%s: the condition %s is still there", name, c)
			}
		}
	}
}
