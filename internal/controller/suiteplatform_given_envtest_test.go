package controller

import (
	"context"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestTheGivenSecretGoesWithItsPreconditionsOnAnAPIServer holds A4 on a real API server (envtest), where the fake client checks no
// UID (after lsn-security's reviewer B, C5+ of lsn-main's addendum on fd09754d): the used given Secret that the pass read first goes;
// one deleted and made again, or updated in place (only its version changes), since that read is kept with a note (409), and its mark
// stays.
func TestTheGivenSecretGoesWithItsPreconditionsOnAnAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("no envtest assets")
	}
	ctx := context.Background()
	// Never the cluster of the current kube context, whatever USE_EXISTING_CLUSTER says (S4 of lsn-main's verdict on fb0caa75).
	env := &envtest.Environment{UseExistingCluster: noExistingCluster()}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = env.Stop() }()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cl, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lasuite-dev"}}); err != nil {
		t.Fatal(err)
	}
	// Keycloak: the fake of the harness, whose own client a first pass made (it holds create-realm).
	d := newD3(t)
	d.pass()
	made := mustCreds(t, d)
	own := keycloak.ClientCredentials{ClientID: string(made.Data[keyClientID]), Secret: string(made.Data[keyClientSecret])}
	target := managedTarget(d.sp, d.kc)
	key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}

	for _, how := range []string{"none", "deleted and made again", "updated", "updated before its read"} {
		credsName := "creds-" + strings.ReplaceAll(how, " ", "-")
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: credsName,
			Annotations: map[string]string{annotationGivenUsed: target.marker}}, Data: made.Data}
		if err := cl.Create(ctx, creds); err != nil {
			t.Fatal(err)
		}
		given := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
			Data: map[string][]byte{"username": []byte("boot-admin"), "password": []byte("given")}}
		if err := cl.Create(ctx, given); err != nil {
			t.Fatal(err)
		}
		first := givenState{checked: true, measured: true, uid: given.UID, version: given.ResourceVersion} // the first read of the pass
		if how == "updated before its read" {
			// Changed in place after the first read of the pass and before the read of finishGiven (while the check logs in): the same
			// UID, another version (S1 of lsn-main's verdict on fb0caa75, after lsn-security's reviewer B).
			given.Data = map[string][]byte{"username": []byte("other-admin"), "password": []byte("another")}
			if err := cl.Update(ctx, given); err != nil {
				t.Fatal(err)
			}
		}
		r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme}
		changed := false
		r.NewKeycloakAdmin = func(c keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			// After the read of finishGiven, at the login of its admin.
			if _, ok := cr.(keycloak.AdminPassword); ok && !changed && (how == "deleted and made again" || how == "updated") &&
				strings.Contains(string(debug.Stack()), ".finishGiven(") {
				changed = true
				changeOnServer(ctx, t, cl, key, how)
			}
			return d.r.NewKeycloakAdmin(c, cr)
		}
		note, err := r.finishGiven(ctx, d.sp, target, creds, own, first)
		gerr := cl.Get(ctx, key, &corev1.Secret{})
		live := &corev1.Secret{}
		if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: credsName}, live); err != nil {
			t.Fatal(err)
		}
		mark := live.Annotations[annotationGivenUsed]
		switch how {
		case "none":
			if err != nil || !apierrors.IsNotFound(gerr) || mark != "" {
				t.Errorf("control: %v, the Secret %v, mark %q, note %q", err, gerr, mark, note)
			}
		default:
			if err != nil || gerr != nil || !strings.Contains(note, "changed during this pass") || mark == "" {
				t.Errorf("%s: %v, the Secret %v, mark %q, note %q", how, err, gerr, mark, note)
			}
			if err := cl.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// changeOnServer changes the given Secret on the API server: deleted and made again (another UID and another version, with no
// update), or updated in place (the same UID, another version).
func changeOnServer(ctx context.Context, t *testing.T, cl client.Client, key client.ObjectKey, how string) {
	t.Helper()
	old := &corev1.Secret{}
	if err := cl.Get(ctx, key, old); err != nil {
		t.Fatal(err)
	}
	if how == "updated" {
		old.Data["password"] = []byte("changed")
		if err := cl.Update(ctx, old); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := cl.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
		Data: map[string][]byte{"username": []byte("other-admin"), "password": []byte("another")}}); err != nil {
		t.Fatal(err)
	}
}

// noExistingCluster is UseExistingCluster false: envtest starts its own API server even when USE_EXISTING_CLUSTER is set, which alone
// would aim the specs at the cluster of the current kube context (S4 of lsn-main's verdict on fb0caa75).
func noExistingCluster() *bool {
	no := false
	return &no
}
