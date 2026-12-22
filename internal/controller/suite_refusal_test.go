/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestARefusalIsWrittenWhenTheDeleteOfAnAppFails checks M1 of the independent review of de6fe46: a refused host lets the Suite
// delete the apps it disables, and a delete that fails is returned after the refusal is written, never instead of it.
func TestARefusalIsWrittenWhenTheDeleteOfAnAppFails(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.Spec.Apps.Drive.Enabled = false
	s.Status.CreatedApps = map[string]types.UID{"drive": "d1"}
	drive := &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Name: "drive", Namespace: s.Namespace, UID: "d1"}}
	if err := controllerutil.SetControllerReference(s, drive, scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, drive).WithStatusSubresource(s).
		WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			return apierrors.NewForbidden(lasuitev1alpha1.GroupVersion.WithResource("drives").GroupResource(), obj.GetName(),
				errors.New("refused by the test"))
		}}).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	refusal := &access.Refusal{Reason: lasuitev1alpha1.ReasonDomainNotAllowed, Message: "the host is refused"}
	before := s.Status.DeepCopy()
	if _, err := r.refusedByGuardrails(context.Background(), s, sp, refusal, before); err == nil {
		t.Fatal("a failed delete of a disabled app is returned")
	}
	got := &lasuitev1alpha1.Suite{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(s), got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("the refusal is written: %+v", cond)
	}
}

// failingDeleteAdmin is a Keycloak admin that refuses to delete one client.
type failingDeleteAdmin struct {
	keycloak.Admin
	refused string
}

func (a failingDeleteAdmin) DeleteClient(ctx context.Context, realm, id string) error {
	if id == a.refused {
		return errors.New("refused by the test")
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestEveryUnwantedClientIsRevoked checks L1 of the independent review of de6fe46: a client that Keycloak refuses to delete does
// not keep the next one alive; the error comes back after every client was tried.
func TestEveryUnwantedClientIsRevoked(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	ctx := context.Background()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	owner := map[string]string{keycloak.ManagedAttribute: "ns/acme"}
	first, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "old-a", Attributes: owner})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "old-b", Attributes: owner}); err != nil {
		t.Fatal(err)
	}
	list, err := f.ListClients(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
	err = r.deleteUnwantedClients(ctx, failingDeleteAdmin{Admin: f, refused: first}, s, realm, list, map[string]bool{})
	if err == nil {
		t.Error("the refused delete is returned")
	}
	if f.ClientByClientID(realm, "old-b") != nil {
		t.Error("the other unwanted client is revoked in the same pass")
	}
	if f.ClientByClientID(realm, "old-a") == nil {
		t.Error("the fake refused that one")
	}
}

// TestThePruneEventNamesSecretsOnly checks L7 of the independent review of de6fe46: the event that the team reads names the
// Secrets that are left, not the error of the API, which may name the operator and its namespace.
func TestThePruneEventNamesSecretsOnly(t *testing.T) {
	apiErr := apierrors.NewForbidden(corev1.Resource("secrets"), "acme-wiki-oidc",
		errors.New(`User "system:serviceaccount:lsn-operator-system:lsn-operator-controller-manager" cannot delete`))
	got := pruneFailures(errors.Join(&pruneError{name: "acme-wiki-oidc", err: apiErr}, &pruneError{name: "acme-x-oidc", err: apiErr}))
	if got != "the Secrets acme-wiki-oidc, acme-x-oidc are left" {
		t.Errorf("event text %q", got)
	}
	if got := pruneFailures(apiErr); strings.Contains(got, "serviceaccount") || got != "the list of its Secrets failed" {
		t.Errorf("a failure that names no Secret: %q", got)
	}
}
