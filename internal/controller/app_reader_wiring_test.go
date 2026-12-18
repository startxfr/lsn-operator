package controller

import (
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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
