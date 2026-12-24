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
// UID (after lsn-security's reviewer B, C5+ of lsn-main's addendum on fd09754d): the used given Secret that finishGiven read goes; one
// deleted and made again, or updated, after that read is kept with a note (409), and its mark stays.
func TestTheGivenSecretGoesWithItsPreconditionsOnAnAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("no envtest assets")
	}
	ctx := context.Background()
	env := &envtest.Environment{}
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

	for _, how := range []string{"none", "deleted and made again", "updated"} {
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
		r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme}
		changed := false
		r.NewKeycloakAdmin = func(c keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			// After the read of finishGiven, at the login of its admin.
			if _, ok := cr.(keycloak.AdminPassword); ok && !changed && how != "none" &&
				strings.Contains(string(debug.Stack()), ".finishGiven(") {
				changed = true
				old := &corev1.Secret{}
				if err := cl.Get(ctx, key, old); err != nil {
					t.Fatal(err)
				}
				switch how {
				case "deleted and made again": // another UID (and another version), with no update
					if err := cl.Delete(ctx, old); err != nil {
						t.Fatal(err)
					}
					if err := cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
						Data: map[string][]byte{"username": []byte("other-admin"), "password": []byte("another")}}); err != nil {
						t.Fatal(err)
					}
				case "updated": // the same UID, another version
					old.Data["password"] = []byte("changed")
					if err := cl.Update(ctx, old); err != nil {
						t.Fatal(err)
					}
				}
			}
			return d.r.NewKeycloakAdmin(c, cr)
		}
		note, err := r.finishGiven(ctx, d.sp, target, creds, own, givenState{checked: true, measured: true, uid: given.UID})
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
