package controller

import (
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// The state of a rollout that the gate of the apps relies on is read without cache, through the API reader of the controller of the app.
// Nothing runs a cache that lags in a test, so what is tested is that each controller gives its reader to the reconciler of its app, and
// that the Applier refuses to run without one (see the tests of internal/apply).
func TestEveryAppControllerGivesItsAPIReaderToTheReconcilerOfItsApp(t *testing.T) {
	reader := fake.NewClientBuilder().Build()
	for name, got := range map[string]*appReconciler{
		"docs":        (&DocsReconciler{APIReader: reader}).app(),
		"drive":       (&DriveReconciler{APIReader: reader}).app(),
		"messages":    (&MessagesReconciler{APIReader: reader}).app(),
		"filescanner": (&FileScannerReconciler{APIReader: reader}).app(),
	} {
		if got.apiReader != reader {
			t.Errorf("%s: the reconciler of the app has no API reader", name)
		}
	}
}

// A controller that has no API reader does not start: the manager would run the gate of the apps on a cache that lags.
func TestAnAppControllerWithNoAPIReaderDoesNotStart(t *testing.T) {
	for name, err := range map[string]error{
		"docs":        (&DocsReconciler{}).SetupWithManager(nil),
		"drive":       (&DriveReconciler{}).SetupWithManager(nil),
		"messages":    (&MessagesReconciler{}).SetupWithManager(nil),
		"filescanner": (&FileScannerReconciler{}).SetupWithManager(nil),
		"suite":       (&SuiteReconciler{}).SetupWithManager(nil),
		"platform":    (&SuitePlatformReconciler{}).SetupWithManager(nil),
	} {
		if err == nil || !strings.Contains(err.Error(), "no API reader") {
			t.Errorf("%s: %v, want an error that says that there is no API reader", name, err)
		}
	}
}

// The three apps that trust the ca.crt of an oidc Secret as their CA decide it the same way: only for a Secret that the operator wrote. Only
// Docs has an envtest of it; this keeps Drive and Messages from taking any ca.crt, as the behaviour of v0.10 was not to.
func TestEveryAppTrustsTheCAOfAnOIDCSecretOnlyWhenTheOperatorWroteIt(t *testing.T) {
	for _, file := range []string{"docs_controller.go", "drive_controller.go", "messages_controller.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "OIDC.CA =") {
				found = true
				if !strings.Contains(line, "trustsItsOwnCA(") {
					t.Errorf("%s: %q takes the ca.crt of any Secret", file, strings.TrimSpace(line))
				}
			}
		}
		if !found {
			t.Errorf("%s: the assignment of OIDC.CA was not found", file)
		}
	}
}

func TestOnlyASecretThatTheOperatorWroteIsATrustStore(t *testing.T) {
	ours := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "acme"}},
		Data: map[string][]byte{"ca.crt": []byte("ca")}}
	if !trustsItsOwnCA(ours) {
		t.Error("the Secret of the operator is not trusted")
	}
	for name, mutate := range map[string]func(*corev1.Secret){
		"no label":        func(s *corev1.Secret) { s.Labels = nil },
		"no Suite label":  func(s *corev1.Secret) { delete(s.Labels, infra.LabelSuite) },
		"another manager": func(s *corev1.Secret) { s.Labels[lasuitev1alpha1.LabelManagedBy] = "someone" },
		"no ca.crt":       func(s *corev1.Secret) { s.Data = nil },
	} {
		s := ours.DeepCopy()
		mutate(s)
		if trustsItsOwnCA(s) {
			t.Errorf("%s: trusted", name)
		}
	}
	if trustsItsOwnCA(nil) {
		t.Error("nil is trusted")
	}
}
