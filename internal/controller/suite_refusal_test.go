/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
		return &keycloak.Error{Op: "delete client " + id, Status: http.StatusInternalServerError, Message: "refused by the test"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// hungAdmin is a Keycloak admin that does not answer: every delete ends with err (the deadline of the pass, or the gateway
// status of a proxy in front of it), and is counted.
type hungAdmin struct {
	keycloak.Admin
	calls *int
	err   error
}

func (a hungAdmin) DeleteClient(context.Context, string, string) error {
	*a.calls++
	return a.err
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

// TestARefusedNamespaceGetsNoWrite checks item 2 of lsn-security's R11 on de6fe46..c86b4c7: refusedByGuardrails deletes the apps
// that a Suite disables only for a refused host with a live platform; a refused namespace, a missing platform or a platform being
// deleted gets no delete at all.
func TestARefusedNamespaceGetsNoWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reason  string
		missing bool
		going   bool
		deletes int
	}{
		{"a refused host, a live platform", lasuitev1alpha1.ReasonDomainNotAllowed, false, false, 1},
		{"a refused namespace", lasuitev1alpha1.ReasonNamespaceNotAllowed, false, false, 0},
		{"a refused host, no platform", lasuitev1alpha1.ReasonDomainNotAllowed, true, false, 0},
		{"a refused host, a platform being deleted", lasuitev1alpha1.ReasonDomainNotAllowed, false, true, 0},
	} {
		scheme := recordScheme(t)
		s, sp := kindsSuite()
		s.Spec.Apps.Drive.Enabled = false
		drive := &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Name: "drive", Namespace: s.Namespace, UID: "d1"}}
		if err := controllerutil.SetControllerReference(s, drive, scheme); err != nil {
			t.Fatal(err)
		}
		deletes := 0
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, drive).WithStatusSubresource(s).
			WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
				opts ...client.DeleteOption) error {
				deletes++
				return c.Delete(ctx, obj, opts...)
			}}).Build()
		var named *lasuitev1alpha1.SuitePlatform
		if !tc.missing {
			named = sp.DeepCopy()
			if tc.going {
				now := metav1.Now()
				named.DeletionTimestamp = &now
			}
		}
		r := &SuiteReconciler{Client: c, Scheme: scheme}
		refusal := &access.Refusal{Reason: tc.reason, Message: "refused"}
		if _, err := r.refusedByGuardrails(context.Background(), s, named, refusal, s.Status.DeepCopy()); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if deletes != tc.deletes {
			t.Errorf("%s: %d deletes, want %d", tc.name, deletes, tc.deletes)
		}
	}
}

// TestAHungKeycloakCostsOneTimeout checks item 5 of lsn-security's R11 on de6fe46..c86b4c7: a Keycloak that does not answer stops
// the revocation loop at the first client, so that a pass is not one timeout per client long.
func TestAHungKeycloakCostsOneTimeout(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	ctx := context.Background()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	owner := map[string]string{keycloak.ManagedAttribute: "ns/acme"}
	for i := range 5 {
		if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: fmt.Sprintf("old-%d", i), Attributes: owner}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.ListClients(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
	for _, hung := range []error{context.DeadlineExceeded,
		&keycloak.Error{Op: "delete client", Status: http.StatusGatewayTimeout},
		&keycloak.Error{Op: "delete client", Status: http.StatusBadGateway}} {
		calls := 0
		admin := hungAdmin{Admin: f, calls: &calls, err: hung}
		if err := r.deleteUnwantedClients(ctx, admin, s, realm, list, map[string]bool{}); err == nil {
			t.Errorf("%v: a Keycloak that does not answer is an error", hung)
		}
		if calls != 1 {
			t.Errorf("%v: %d calls to a Keycloak that does not answer, want 1", hung, calls)
		}
	}
	calls := 0
	admin := hungAdmin{Admin: f, calls: &calls, err: &keycloak.Error{Op: "delete client", Status: http.StatusInternalServerError}}
	if err := r.deleteUnwantedClients(ctx, admin, s, realm, list, map[string]bool{}); err == nil || calls != 5 {
		t.Errorf("an HTTP status of Keycloak: %d calls (want 5), %v", calls, err)
	}
}

// TestASecretThatStaysFailsNoPass checks item 4 of lsn-security's R11 on de6fe46..c86b4c7: a Secret that cannot be deleted after
// its client is logged and left for the prune; it is no error of the identity step, whose condition would show the raw API text.
func TestASecretThatStaysFailsNoPass(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	ctx := context.Background()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "old",
		Attributes: map[string]string{keycloak.ManagedAttribute: "ns/acme"}}); err != nil {
		t.Fatal(err)
	}
	list, err := f.ListClients(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-old-oidc", Namespace: s.Namespace}}
	if err := controllerutil.SetControllerReference(s, secret, scheme); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			deletes++
			return apierrors.NewForbidden(corev1.Resource("secrets"), "acme-old-oidc",
				errors.New(`User "system:serviceaccount:lsn-operator-system:lsn-operator-controller-manager" cannot delete`))
		}}).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.deleteUnwantedClients(ctx, f, s, realm, list, map[string]bool{}); err != nil {
		t.Errorf("a Secret that stays fails the pass: %v", err)
	}
	if f.ClientByClientID(realm, "old") != nil {
		t.Error("the client is revoked")
	}
	if deletes != 1 {
		t.Errorf("%d deletes of the Secret, want 1: the refused delete is not tried", deletes)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(secret), &corev1.Secret{}); err != nil {
		t.Errorf("the Secret whose delete is refused stays: %v", err)
	}
}

// TestThePruneEventFitsANote checks item 3 of lsn-security's R11 on de6fe46..c86b4c7: the event names at most three Secrets, so
// its note stays under the limit of events.k8s.io, which the recorder does not cut.
func TestThePruneEventFitsANote(t *testing.T) {
	errs := make([]error, 0, 7)
	for i := range 7 {
		name := fmt.Sprintf("%s-%d-oidc", strings.Repeat("s", 240), i)
		errs = append(errs, &pruneError{name: name, err: errors.New("refused")})
	}
	got := pruneFailures(errors.Join(errs...))
	note := fmt.Sprintf(pruneEventNote, got)
	if len(note) > eventNoteMax || !strings.HasSuffix(got, "and 4 more are left") {
		t.Errorf("%d bytes: %q", len(note), got)
	}
}
