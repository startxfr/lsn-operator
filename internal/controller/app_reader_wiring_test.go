package controller

import (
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
