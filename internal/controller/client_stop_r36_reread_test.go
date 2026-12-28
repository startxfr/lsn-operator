/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// RA36-2 of lsn-security's interim on round 35 (class 1 and E' fail-open, unpinned): the owner check and the StateUnread check of the
// second read of the client (rereadWhy) get a behaviour spec, with the tag changed in place (the same ID) and an unread state at the
// second read only. Fake data only (example.org hosts, fake-* names and values).
//
// Adopted from lsn-security's reviewer A (zz_reva36_reread_test.go: reva36Reads, reva36Wrap, TestRevA36InPlaceChangesBetweenTheReads).
// Adapted anchors: the spec renamed TestR36InPlaceChangesBetweenTheReads; the other specs of that file (error kinds, the create path,
// the move, no bootstrap mark after a stop) are not adopted. TestR36TheWhyOfTheSecondReadIsUnderTheNet is ours (RB36-3).

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// reva36Reads answers the reads of lsn-operator-dev in turn: before the n-th read, change[n] runs on the fake; after it, post[n]
// may replace the answer (an unread state, a nil client).
type reva36Reads struct {
	keycloak.Admin
	n      *int
	change map[int]func()
	post   map[int]func(c *keycloak.OIDCClient, err error) (*keycloak.OIDCClient, error)
}

func (a reva36Reads) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID != "lsn-operator-dev" {
		return a.Admin.FindClient(ctx, realm, clientID)
	}
	*a.n++
	if f := a.change[*a.n]; f != nil {
		f()
	}
	c, err := a.Admin.FindClient(ctx, realm, clientID)
	if p := a.post[*a.n]; p != nil {
		return p(c, err)
	}
	return c, err
}

func reva36Wrap(x *r34m3Run, n *int, change map[int]func(),
	post map[int]func(c *keycloak.OIDCClient, err error) (*keycloak.OIDCClient, error)) {
	inner := x.r.NewKeycloakAdmin
	x.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, cr)
		if _, ok := cr.(keycloak.AdminPassword); ok && err == nil {
			return reva36Reads{Admin: a, n: n, change: change, post: post}, nil
		}
		return a, err
	}
}

// TestR36InPlaceChangesBetweenTheReads (RA36-2 of lsn-security's round 35, a MUST of the test net): the shipped spec changes the owner only by a delete and a remake, which also changes the
// ID, so the ID check alone answers it. Here the tag is changed IN PLACE (same ID) between the first read and the second: removed,
// set to another platform, set to the owner of v0.5 (allowed by the ruling: a write), and an unread state at the second read only
// (the first read answered every field). Expect no write, except the LegacyOwner control.
func TestR36InPlaceChangesBetweenTheReads(t *testing.T) {
	ctx := context.Background()
	setAttr := func(x *r34m3Run, v *string) func() {
		return func() {
			c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			if v == nil {
				c.Attributes = map[string]string{}
			} else {
				c.Attributes = map[string]string{keycloak.ManagedAttribute: *v}
			}
			if err := x.f.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
				t.Fatal(err)
			}
		}
	}
	other, legacy := "fake-other-platform", keycloak.LegacyOwner
	type tc struct {
		name      string
		change    func(x *r34m3Run) func()
		unread2   bool
		wantWrite bool
	}
	cases := []tc{
		{name: "untagged in place", change: func(x *r34m3Run) func() { return setAttr(x, nil) }},
		{name: "another owner in place", change: func(x *r34m3Run) func() { return setAttr(x, &other) }},
		{name: "unread at the second read only", unread2: true},
		{name: "LegacyOwner in place (control, allowed)", change: func(x *r34m3Run) func() { return setAttr(x, &legacy) },
			wantWrite: true},
	}
	for _, external := range []bool{true, false} {
		for _, c := range cases {
			at := fmt.Sprintf("external %v, %s", external, c.name)
			x := r34m3New(t, r34m3World{external: external, ann: map[string]string{annotationBootstrapped: "fake-other"}})
			firstID := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").ID
			n := 0
			change := map[int]func(){}
			post := map[int]func(*keycloak.OIDCClient, error) (*keycloak.OIDCClient, error){}
			if c.change != nil {
				change[2] = c.change(x)
			}
			if c.unread2 {
				post[2] = func(cl *keycloak.OIDCClient, err error) (*keycloak.OIDCClient, error) {
					if cl != nil {
						cl.StateUnread = true
					}
					return cl, err
				}
			}
			reva36Wrap(x, &n, change, post)
			why, _, err := x.pass(t)
			after := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			t.Logf("%s: err %v, reads %d, writes %d, same ID %v, owner after %q, why %.140q", at, err, n, x.writes(),
				after.ID == firstID, after.Attributes[keycloak.ManagedAttribute], why)
			if c.wantWrite {
				if x.writes() != 1 || why != "" {
					t.Errorf("%s: the control did not write: %d writes, why %q", at, x.writes(), why)
				}
				continue
			}
			if err != nil || x.writes() != 0 || why == "" || n != 2 || after.ID != firstID {
				t.Errorf("%s: FAIL OPEN or wrong path: err %v, %d reads, %d writes, why %q", at, err, n, x.writes(), why)
			}
		}
	}
}

// TestR36TheWhyOfTheSecondReadIsUnderTheNet (RB36-3 of lsn-security's round 35): a state where the second read of the client fails
// (no answer) runs through the canary net (r33Wrap, r33Ctx, r33Rec, the admin that learns what it receives): its why, its log and its
// events hold no canary, W's new secret included. The control: that why with the new secret appended is seen.
func TestR36TheWhyOfTheSecondReadIsUnderTheNet(t *testing.T) {
	c := r33Start(t)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationBootstrapped: "fake-other"}},
			Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake-old")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake-admin-pw")}}).Build()
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-admin")
	if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, ServiceAccountsEnabled: true, Secret: "fake-old", Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	rec := events.NewFakeRecorder(64)
	r := &SuitePlatformReconciler{Client: r33Wrap(base), Scheme: scheme, Recorder: r33Rec(rec)}
	n := 0
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok {
			return reva36Reads{Admin: r33Learn(f, "lasuite-dev", identity.OperatorClientSecretName("dev")), n: &n,
				post: map[int]func(*keycloak.OIDCClient, error) (*keycloak.OIDCClient, error){
					2: func(*keycloak.OIDCClient, error) (*keycloak.OIDCClient, error) {
						return nil, keycloak.TransportError("read the client", context.DeadlineExceeded)
					}}}, nil
		}
		return r34m3Own{Admin: f, f: f, cr: cr.(keycloak.ClientCredentials)}, nil
	}
	why, note, err := r.bootstrapOperatorClient(r33Ctx(context.Background()), sp, target)
	stored := &corev1.Secret{}
	if gerr := base.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")},
		stored); gerr != nil {
		t.Fatal(gerr)
	}
	secret := string(stored.Data[keyClientSecret])
	if err != nil || n != 2 || !strings.Contains(why, "cannot read the lsn-operator client") || secret == "fake-old" ||
		c.source[secret] == "" {
		t.Fatalf("setup: err %v, %d reads, W's secret learned %v, why %.160q", err, n, c.source[secret] != "", why)
	}
	c.scan("the why of the second read", why, nil)
	c.scan("the note of the second read", note, nil)
	for len(rec.Events) > 0 {
		c.scan("an event of the second read", <-rec.Events, nil)
	}
	c.scan("the log of the second read", c.logs.String(), nil)
	if l := revc35Leaks(c); l != 0 {
		t.Errorf("a canary left the second read: %v", c.leaks)
	}
	c.scan("the control", why+" "+secret, nil)
	if !revc34Leaked(c, "the control") {
		t.Errorf("control: W's secret appended to the why of the second read is not seen")
	}
}
