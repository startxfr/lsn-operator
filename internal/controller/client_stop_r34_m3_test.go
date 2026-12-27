/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// M3 of lsn-main's verdict on 6270e979, its ruling (the record gate, E, E', W): a client that a person stopped gets no write on any
// path, a client recorded as refused gets none either, the way out brings a new secret and enables nothing, and the secret that a
// bootstrap sends is a new one, stored in the Secret first. Fake data only (example.org hosts, fake-* names and values).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r34m3Admin is an admin of the master realm that logs its writes of clients, and reads the client of the operator as Keycloak would
// answer without one of the four fields of a stop (unread).
type r34m3Admin struct {
	keycloak.Admin
	log    *[]string
	unread bool
}

func (a r34m3Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	c, err := a.Admin.FindClient(ctx, realm, clientID)
	if err == nil && a.unread {
		c.StateUnread = true
	}
	return c, err
}

func (a r34m3Admin) CreateClient(ctx context.Context, realm string, c keycloak.OIDCClient) (string, error) {
	*a.log = append(*a.log, "create "+c.ClientID+" "+c.Secret)
	return a.Admin.CreateClient(ctx, realm, c)
}

func (a r34m3Admin) UpdateClient(ctx context.Context, realm string, c keycloak.OIDCClient) error {
	*a.log = append(*a.log, "update "+c.ClientID+" "+c.Secret)
	return a.Admin.UpdateClient(ctx, realm, c)
}

// r34m3Own logs in as Keycloak does: a client that is gone or disabled is invalid_client, a secret that differs unauthorized_client.
type r34m3Own struct {
	keycloak.Admin
	f  *keycloak.Fake
	cr keycloak.ClientCredentials
}

func (a r34m3Own) Login(context.Context) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, a.cr.ClientID)
	switch {
	case c == nil || !c.Enabled:
		return invalidClient()
	case c.Secret != a.cr.Secret:
		return unauthorizedClient()
	}
	return nil
}

// r34m3World is one pass of bootstrapOperatorClient on the client lsn-operator-dev in a given state.
type r34m3World struct {
	external  bool
	ann       map[string]string // on the Secret of the client; "<marker>" is the marker of the target
	secretID  string            // the client that the Secret names (the move: lsn-operator)
	stop      string            // "", "disabled", "sa-off", "public", "bearer", "unread", "deleted"
	given     bool              // managed: the initial admin refused, an admin given in the bootstrap-admin Secret
	failPatch bool              // the patch of the Secret of the client fails
	race      bool              // another writer changes the Secret of the client between the read of the pass and its patch
}

type r34m3Run struct {
	r      *SuitePlatformReconciler
	c      client.Client
	f      *keycloak.Fake
	sp     *lasuitev1alpha1.SuitePlatform
	target bootstrapTarget
	log    *[]string
}

func r34m3New(t *testing.T, w r34m3World) *r34m3Run {
	t.Helper()
	name, ns := "dev", "lasuite-dev"
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if w.external {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	}
	ann := map[string]string{}
	for k, v := range w.ann {
		ann[k] = strings.ReplaceAll(v, "<marker>", target.marker)
	}
	own := identity.OperatorClientID(name)
	secretID := own
	if w.secretID != "" {
		secretID = w.secretID
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: ann}, Data: map[string][]byte{keyClientID: []byte(secretID), keyClientSecret: []byte("fake-old")}}}
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-admin")
	if w.given {
		f.AddUser(keycloak.MasterRealm, "fake-given")
		objs = append(objs,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.givenSecret},
				Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
				Data: map[string][]byte{"username": []byte("fake-initial-refused"), "password": []byte("fake")}})
	} else {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
	}
	ctx := context.Background()
	id, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: w.stop != "disabled",
		Secret: "fake-old", ServiceAccountsEnabled: w.stop != "sa-off", Public: w.stop == "public", BearerOnly: w.stop == "bearer",
		Attributes: map[string]string{keycloak.ManagedAttribute: name}})
	if err != nil {
		t.Fatal(err)
	}
	if w.stop == "deleted" {
		if err := f.DeleteClient(ctx, keycloak.MasterRealm, id); err != nil {
			t.Fatal(err)
		}
	}
	if secretID == identity.LegacyOperatorClientID {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-old", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	log := &[]string{}
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	c := interceptor.NewClient(base, interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object,
		p client.Patch, opts ...client.PatchOption) error {
		if obj.GetName() == identity.OperatorClientSecretName(name) {
			s, _ := obj.(*corev1.Secret)
			if w.failPatch {
				*log = append(*log, "patch failed")
				return errors.New("fake: the patch fails")
			}
			if w.race {
				other := &corev1.Secret{}
				if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), other); err != nil {
					return err
				}
				other.Data[keyClientSecret] = []byte("fake-other-writer")
				if err := cl.Update(ctx, other); err != nil {
					return err
				}
				*log = append(*log, "other writer")
			}
			if s != nil {
				*log = append(*log, "patch "+string(s.Data[keyClientSecret]))
			}
		}
		return cl.Patch(ctx, obj, p, opts...)
	}})
	x := &r34m3Run{c: c, f: f, sp: sp, target: target, log: log}
	x.r = &SuitePlatformReconciler{Client: c, Scheme: scheme}
	x.r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		switch v := cr.(type) {
		case keycloak.AdminPassword:
			if v.Username == "fake-initial-refused" {
				return revb27Admin{Admin: f, loginErr: wrongPassword()}, nil
			}
			return r34m3Admin{Admin: f, log: log, unread: w.stop == "unread"}, nil
		case keycloak.ClientCredentials:
			return r34m3Own{Admin: f, f: f, cr: v}, nil
		}
		return nil, fmt.Errorf("unexpected credentials %T", cr)
	}
	return x
}

func (x *r34m3Run) pass(t *testing.T) (why, note string, err error) {
	t.Helper()
	return x.r.bootstrapOperatorClient(context.Background(), x.sp, x.target)
}

func (x *r34m3Run) creds(t *testing.T) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{}
	if err := x.c.Get(context.Background(), client.ObjectKey{Namespace: x.sp.Spec.Namespace,
		Name: identity.OperatorClientSecretName(x.sp.Name)}, s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (x *r34m3Run) writes() int {
	n := 0
	for _, e := range *x.log {
		if strings.HasPrefix(e, "create ") || strings.HasPrefix(e, "update ") {
			n++
		}
	}
	return n
}

// TestR34EveryPathOfAStoppedClient (E and E'): the client lsn-operator-dev stopped in one of the five ways (disabled, its service
// accounts off, public, bearer-only, or a read that does not say), on every path that bootstraps: no record, a record of another
// target, a foreign mark, the mark of this target, the move, and the given admin on a Keycloak that the operator runs. The pass writes
// nothing to the client, which keeps its state and its secret; its text says the stop with the whole rule, and on an external Keycloak
// with the mark of this target the lever of F1 comes before any act (class a).
func TestR34EveryPathOfAStoppedClient(t *testing.T) {
	paths := map[string]r34m3World{
		"external, no record":            {external: true},
		"managed, no record":             {},
		"external, another target":       {external: true, ann: map[string]string{annotationBootstrapped: "url:https://kc-former.example.org"}},
		"managed, another Keycloak":      {ann: map[string]string{annotationBootstrapped: "kc-former-uid"}},
		"external, a foreign mark":       {external: true, ann: map[string]string{annotationLegacyPending: "url:https://old.example.org"}},
		"external, this target's mark":   {external: true, ann: map[string]string{annotationLegacyPending: "<marker>"}},
		"managed, this target's mark":    {ann: map[string]string{annotationLegacyPending: "<marker>"}},
		"external, the move":             {external: true, secretID: identity.LegacyOperatorClientID},
		"managed, the move, given admin": {given: true, secretID: identity.LegacyOperatorClientID},
		"managed, given admin":           {given: true, ann: map[string]string{annotationBootstrapped: "kc-former-uid"}},
	}
	for pname, p := range paths {
		for _, stop := range []string{"disabled", "sa-off", "public", "bearer", "unread"} {
			w := p
			w.stop = stop
			x := r34m3New(t, w)
			before := *x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			why, note, err := x.pass(t)
			at := pname + ", " + stop
			if err != nil {
				t.Fatalf("%s: %v", at, err)
			}
			after := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			if x.writes() != 0 || after == nil || after.Enabled != before.Enabled || after.ServiceAccountsEnabled !=
				before.ServiceAccountsEnabled || after.Public != before.Public || after.BearerOnly != before.BearerOnly ||
				after.Secret != "fake-old" {
				t.Errorf("%s: the stopped client was written: %v", at, *x.log)
			}
			text := why
			if w.secretID != "" && why == "" {
				text = note // the move says a bootstrap that it cannot do in its note, and stays on the client of v0.5
			}
			if !strings.Contains(text, "is disabled in Keycloak, its service accounts are off, it is public or bearer-only, or "+
				"Keycloak does not say: the operator writes nothing to it, and only the owner of the revocation enables it again, in "+
				"Keycloak") || !strings.Contains(text, stoppedNever) || !strings.Contains(text, strings.TrimSuffix(revocationStop, "; if not: ")) {
				t.Errorf("%s: not the text of a stopped client: %q", at, text)
			}
			if w.external && w.ann[annotationLegacyPending] == "<marker>" {
				r33CheckA(t, at, text)
			}
		}
	}
}

// TestR34TheWayOutBringsANewSecretAndEnablesNothing (the record gate and E): a client recorded on this target and refused gets no write
// in its first refused pass (recorded, client-refused not yet set) nor later; the way out, the delete of the Secret, makes a deleted
// client again with the new secret of the new Secret, and leaves a disabled one disabled, with its secret.
func TestR34TheWayOutBringsANewSecretAndEnablesNothing(t *testing.T) {
	for _, external := range []bool{true, false} {
		for _, stop := range []string{"deleted", "disabled"} {
			at := fmt.Sprintf("external %v, %s", external, stop)
			x := r34m3New(t, r34m3World{external: external, stop: stop, ann: map[string]string{annotationBootstrapped: "<marker>"}})
			for pass := 1; pass <= 2; pass++ {
				why, _, err := x.pass(t)
				if err != nil || !strings.Contains(why, refusedGateWhy) || x.writes() != 0 {
					t.Errorf("%s, refused pass %d: err %v, %d writes, why %q", at, pass, err, x.writes(), why)
				}
			}
			if x.creds(t).Annotations[annotationClientRefused] != x.target.marker {
				t.Errorf("%s: no record of the refusal: %v", at, x.creds(t).Annotations)
			}
			if err := x.c.Delete(context.Background(), x.creds(t)); err != nil {
				t.Fatal(err)
			}
			why, _, err := x.pass(t)
			if err != nil {
				t.Fatalf("%s: after the way out: %v", at, err)
			}
			after := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			stored := string(x.creds(t).Data[keyClientSecret])
			switch stop {
			case "deleted":
				if why != "" || after == nil || after.Secret == "fake-old" || after.Secret != stored || !after.Enabled {
					t.Errorf("%s: the way out did not make the client again with the new secret of its Secret: why %q", at, why)
				}
			case "disabled":
				if after == nil || after.Enabled || after.Secret != "fake-old" || x.writes() != 0 || !strings.Contains(why, stoppedNever) {
					t.Errorf("%s: the way out enabled or wrote the disabled client: %v, why %q", at, *x.log, why)
				}
			}
		}
	}
}

// TestR34TheNewSecretIsStoredBeforeItIsSent (W): a bootstrap that creates or updates the client puts a new random secret in the Secret
// first, then sends that one: never the secret that the Secret held, and the client ends with the secret that the Secret holds. A patch
// that fails ends the pass with its error and no write, and so does a patch after another writer changed the Secret (the patch holds
// the resourceVersion that the pass read: the survivor W-no-optimistic-lock of the round-33 mutants).
func TestR34TheNewSecretIsStoredBeforeItIsSent(t *testing.T) {
	for _, external := range []bool{true, false} {
		for _, stop := range []string{"deleted", ""} {
			at := fmt.Sprintf("external %v, client %q", external, stop)
			// No record of this target: the bootstrap runs (an update of a client that works with another secret, or a create).
			x := r34m3New(t, r34m3World{external: external, stop: stop, ann: map[string]string{annotationBootstrapped: "fake-other"}})
			why, _, err := x.pass(t)
			if err != nil || why != "" {
				t.Fatalf("%s: err %v why %q", at, err, why)
			}
			stored := string(x.creds(t).Data[keyClientSecret])
			patched, sent := -1, -1
			for i, e := range *x.log {
				if patched < 0 && e == "patch "+stored {
					patched = i
				}
				if sent < 0 && (e == "create lsn-operator-dev "+stored || e == "update lsn-operator-dev "+stored) {
					sent = i
				}
			}
			cl := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			if stored == "fake-old" || patched < 0 || sent < 0 || patched > sent || cl == nil || cl.Secret != stored {
				t.Errorf("%s: the secret sent is not the new one stored first: log %v", at, redactR34(*x.log, stored))
			}
			// The same pass with a patch that fails: no write at all.
			y := r34m3New(t, r34m3World{external: external, stop: stop, failPatch: true,
				ann: map[string]string{annotationBootstrapped: "fake-other"}})
			if _, _, err := y.pass(t); err == nil || y.writes() != 0 {
				t.Errorf("%s: a failed patch: err %v, %d writes", at, err, y.writes())
			}
			if c := y.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); stop == "" && (c == nil || c.Secret != "fake-old") {
				t.Errorf("%s: a failed patch changed the client", at)
			}
			// Another writer changes the Secret between the read of the pass and its patch: the patch carries the resourceVersion
			// that the pass read and is refused; no write, and the value of the other writer stays.
			z := r34m3New(t, r34m3World{external: external, stop: stop, race: true,
				ann: map[string]string{annotationBootstrapped: "fake-other"}})
			_, _, err = z.pass(t)
			if err == nil || z.writes() != 0 || string(z.creds(t).Data[keyClientSecret]) != "fake-other-writer" {
				t.Errorf("%s: a concurrent change of the Secret: err %v, %d writes, log %v", at, err, z.writes(),
					redactR34(*z.log, string(z.creds(t).Data[keyClientSecret])))
			}
			if c := z.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); stop == "" && (c == nil || c.Secret != "fake-old") {
				t.Errorf("%s: a concurrent change of the Secret changed the client", at)
			}
		}
	}
}

// redactR34 is the log of a pass with the new secret masked (the log of a failing spec names no value).
func redactR34(log []string, secret string) []string {
	out := make([]string, 0, len(log))
	for _, e := range log {
		out = append(out, strings.ReplaceAll(e, secret, "<new>"))
	}
	return out
}

// TestR34TheStoppedTextAtTheLongestNames (lsn-main's ruling M3 on 6270e979: measure every changed text at the longest names): the text
// of a stopped client (stoppedText) on both targets, every mark, adminSecretRef of 14, 253 and 3800 bytes, platform 253, namespace 63:
// the platform condition is whole, and its safety clauses (the doubt, stoppedNever, F4's take-out, the stop of the mark with F1's
// lever) end in the copy of a Suite tag30Margin bytes before the cap. The least margins are logged.
func TestR34TheStoppedTextAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	limit := maxConditionMessage - tag30Margin
	least, leastAt, platform := 1<<30, "", 1<<30
	clauses := map[string]string{"the doubt": strings.TrimSuffix(revocationStop, "; if not: "), "stoppedNever": stoppedNever,
		"the take-out": "answers NotFound); if it cannot be taken out", "the stop of the mark": legacyDeleteOnceStop}
	for _, external := range []bool{true, false} {
		refs := []string{"fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)}
		if !external {
			refs = []string{""}
		}
		for _, ref := range refs {
			for _, mark := range []string{"", "own", "foreign"} {
				tg := managedTarget(sp, kc)
				if external {
					tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, ref)
				}
				creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
					Annotations: map[string]string{}}}
				switch mark {
				case "own":
					creds.Annotations[annotationLegacyPending] = tg.marker
				case "foreign":
					creds.Annotations[annotationLegacyPending] = "url:https://old.example.org"
				}
				tg.creds = creds
				why := stoppedText(tg, identity.OperatorClientID(name))
				at := fmt.Sprintf("external %v, ref %d, mark %q", external, len(ref), mark)
				if capCondition(why) != why {
					t.Errorf("%s: the platform condition is cut: %d bytes", at, len(why))
				}
				platform = min(platform, maxConditionMessage-len(why))
				for cname, c := range clauses {
					i := strings.LastIndex(why, c)
					if i < 0 {
						continue
					}
					end := tag44SuitePrefix + i + len(c)
					if limit-end < least {
						least, leastAt = limit-end, at+", "+cname
					}
					if end > limit {
						t.Errorf("%s: %s ends at %d in the copy of a Suite, past %d", at, cname, end, limit)
					}
				}
			}
		}
	}
	t.Logf("stoppedText: least margin over the reserve %d at %s; least platform margin %d", least, leastAt, platform)
}
