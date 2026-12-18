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

// The proof that the Route answered is the proof of the host that it answered at: a platform whose hostname was changed asks again.
func TestTheProofOfTheRouteIsTheProofOfItsHost(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	sp.Spec.Identity.Keycloak.Hostname = "sso.example.com"
	if routeAnswers(sp) {
		t.Fatal("no condition is a proof")
	}
	setRouteAnswers(sp)
	if !routeAnswers(sp) {
		t.Fatal("the proof that was just recorded is not one")
	}
	sp.Spec.Identity.Keycloak.Hostname = "sso.example.org"
	if routeAnswers(sp) {
		t.Error("the proof of another host is taken for the proof of this one")
	}
	sp.Spec.Identity.Keycloak.Hostname = "sso.example.com"
	sp.Status.Conditions[0].Message += " (and something else)"
	if routeAnswers(sp) {
		t.Error("a message that only begins like the proof is taken for it")
	}
	setRouteAnswers(sp)
	sp.Status.Conditions[0].Status = metav1.ConditionFalse
	if routeAnswers(sp) {
		t.Error("a condition that is not True is taken for a proof")
	}
}

// A Suite that says https waits for a managed platform that does not say that HTTPS is recorded, and for no other: a platform that was
// switched to an external Keycloak records no transport.
func TestASuiteHoldsHTTPSOnlyForAManagedPlatform(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Status.IdentityTransport = "https"
	sp := &lasuitev1alpha1.SuitePlatform{}
	sp.Spec.Identity.Keycloak.Managed = true
	if !holdsHTTPS(s, sp) {
		t.Error("a managed platform with no transport does not hold a Suite that says https")
	}
	sp.Status.IdentityTransport = "https"
	if holdsHTTPS(s, sp) {
		t.Error("a platform that records https holds a Suite")
	}
	sp.Status.IdentityTransport = ""
	sp.Spec.Identity.Keycloak.Managed = false
	if holdsHTTPS(s, sp) {
		t.Error("a platform that is not managed holds the Suite for ever")
	}
}

// A platform that is not managed has no transport to read again: no call is made for it.
func TestFreshReadOfAPlatformThatIsNotManaged(t *testing.T) {
	reads := &countingReader{}
	r := &SuiteReconciler{APIReader: reads}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.freshTransport(context.Background(), sp); err != nil || reads.n != 0 {
		t.Errorf("a platform that is not managed: %d reads, %v", reads.n, err)
	}
}
