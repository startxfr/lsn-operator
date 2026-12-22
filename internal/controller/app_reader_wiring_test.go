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
		"grist":       (&GristReconciler{APIReader: reader}).app(),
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
		"grist":       (&GristReconciler{}).SetupWithManager(nil),
		"suite":       (&SuiteReconciler{}).SetupWithManager(nil),
		"platform":    (&SuitePlatformReconciler{}).SetupWithManager(nil),
	} {
		if err == nil || !strings.Contains(err.Error(), "no API reader") {
			t.Errorf("%s: %v, want an error that says that there is no API reader", name, err)
		}
	}
}

// The apps that trust the ca.crt of an oidc Secret as their CA (Grist since L6) decide it the same way: only for a Secret that the operator wrote. Only
// Docs has an envtest of it; this keeps Drive and Messages from taking any ca.crt, as the behaviour of v0.10 was not to.
func TestEveryAppTrustsTheCAOfAnOIDCSecretOnlyWhenTheOperatorWroteIt(t *testing.T) {
	for _, file := range []string{"docs_controller.go", "drive_controller.go", "messages_controller.go", "grist_controller.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "OIDC.CA =") {
				found = true
				if strings.TrimSpace(line) != `p.OIDC.CA = oidcCA != "" && trusted` {
					t.Errorf("%s: %q takes the ca.crt of any Secret", file, strings.TrimSpace(line))
				}
			}
		}
		if !found {
			t.Errorf("%s: the assignment of OIDC.CA was not found", file)
		}
		if !strings.Contains(string(src), "trusted, s := r.oidcCATrusted(ctx, a, oidcSecret)") {
			t.Errorf("%s: the trust of the ca.crt does not come from oidcCATrusted", file)
		}
	}
}

// TestOnlyTheSecretThatTheOperatorWroteForTheAppIsATrustStore checks the fix of 0.11.1 (the R11 review of lsn-security, M2): the labels of
// the operator are no proof; the Secret must be the one that the operator writes for that app of its Suite.
func TestOnlyTheSecretThatTheOperatorWroteForTheAppIsATrustStore(t *testing.T) {
	isController := true
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "team", UID: "suite-uid"}}
	ours := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-oidc", Namespace: "team", Labels: map[string]string{
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "acme"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme",
			UID: "suite-uid", Controller: &isController}}},
		Data: map[string][]byte{"ca.crt": []byte("ca")}}
	if !trustsItsOwnCA(ours, suite, "docs") {
		t.Fatal("the Secret of the operator is not trusted")
	}
	for name, mutate := range map[string]func(*corev1.Secret, *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string){
		"no label": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.Labels = nil
			return s, su, "docs"
		},
		"no Suite label": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			delete(s.Labels, infra.LabelSuite)
			return s, su, "docs"
		},
		"the label of another Suite": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.Labels[infra.LabelSuite] = "other"
			return s, su, "docs"
		},
		"another manager": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.Labels[lasuitev1alpha1.LabelManagedBy] = "someone"
			return s, su, "docs"
		},
		"no ca.crt": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.Data = nil
			return s, su, "docs"
		},
		"no Suite": func(s *corev1.Secret, _ *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			return s, nil, "docs"
		},
		"the Secret of another app": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			return s, su, "drive"
		},
		"a Secret of another name, with the labels": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.Name = "team-oidc"
			return s, su, "docs"
		},
		"no owner": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.OwnerReferences = nil
			return s, su, "docs"
		},
		"owned, not controlled": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.OwnerReferences[0].Controller = nil
			return s, su, "docs"
		},
		"controlled by another Suite of the same name": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			s.OwnerReferences[0].UID = "old-uid"
			return s, su, "docs"
		},
		// With its own clients, the operator writes no oidc Secret for the apps of the Suite: a team may name its own Secret as the
		// operator would, copy the labels and the controller reference (the UID of the Suite is readable).
		"a Suite that gives its own clients": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			su.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "acme-docs-oidc"}}
			return s, su, "docs"
		},
		"a Suite that gives its own clients for another app": func(s *corev1.Secret, su *lasuitev1alpha1.Suite) (*corev1.Secret, *lasuitev1alpha1.Suite, string) {
			su.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Drive: &corev1.LocalObjectReference{Name: "team-drive"}}
			return s, su, "docs"
		},
	} {
		s, su, app := mutate(ours.DeepCopy(), suite.DeepCopy())
		if trustsItsOwnCA(s, su, app) {
			t.Errorf("%s: trusted", name)
		}
	}
	if trustsItsOwnCA(nil, suite, "docs") {
		t.Error("nil is trusted")
	}
}
