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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestGristDatabaseOfTheSuiteNeedsTheSuiteTheUIDAndTheName (WP-0014 T13): the database Secret is "of the Suite", which makes the connection verify-full whatever its sslmode says, only when the Suite
// that made the Grist controls it by UID, kind and apiVersion and its name is the one that the Suite records for the database of Grist. For a Grist that a Suite made, anything else is
// DatabaseSecretNotTheSuites (the app waits), never the external rules; only a Grist that no Suite made (a team's, or one that the Suite did not record) is external.
func TestGristDatabaseOfTheSuiteNeedsTheSuiteTheUIDAndTheName(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec:   lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
		Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite).Build(), app: gristApp{enabled: true}}
	yes := true
	owner := func(uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: uid, Controller: &yes}}
	}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	secret := func(name string, owners []metav1.OwnerReference, labels map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owners, Labels: labels}}
	}
	gristObj := func(owners []metav1.OwnerReference) *lasuitev1alpha1.Grist {
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owners}}
	}
	labels := map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "with"}
	for _, tc := range []struct {
		name   string
		g      *lasuitev1alpha1.Grist
		secret *corev1.Secret
		want   grist.DatabaseOrigin
	}{
		{"the Secret that the Suite wrote for the Grist that it made", gristObj(owner("u-with")), secret(name, owner("u-with"), labels), grist.DatabaseOfTheSuite},
		{"the same, without the labels (a label decides nothing)", gristObj(owner("u-with")), secret(name, owner("u-with"), nil), grist.DatabaseOfTheSuite},
		{"the labels and the name, no owner", gristObj(owner("u-with")), secret(name, nil, labels), grist.DatabaseSecretNotTheSuites},
		{"the owner, another name", gristObj(owner("u-with")), secret("with-grist-other", owner("u-with"), labels), grist.DatabaseSecretNotTheSuites},
		{"the name, an owner with another UID", gristObj(owner("u-with")), secret(name, owner("someone-elses"), labels), grist.DatabaseSecretNotTheSuites},
		{"the name, an owner that is not the controller", gristObj(owner("u-with")), func() *corev1.Secret {
			s := secret(name, owner("u-with"), labels)
			no := false
			s.OwnerReferences[0].Controller = &no
			return s
		}(), grist.DatabaseSecretNotTheSuites},
		{"the name, an owner of another kind", gristObj(owner("u-with")), func() *corev1.Secret {
			s := secret(name, owner("u-with"), labels)
			s.OwnerReferences[0].Kind = "Docs"
			return s
		}(), grist.DatabaseSecretNotTheSuites},
		{"the name, an owner of another apiVersion", gristObj(owner("u-with")), func() *corev1.Secret {
			s := secret(name, owner("u-with"), labels)
			s.OwnerReferences[0].APIVersion = "other.example.com/v1"
			return s
		}(), grist.DatabaseSecretNotTheSuites},
		{"a Grist of a team (no Suite made it)", gristObj(nil), secret(name, owner("u-with"), labels), grist.DatabaseExternal},
		{"a Grist that the Suite did not record", func() *lasuitev1alpha1.Grist {
			g := gristObj(owner("u-with"))
			g.UID = "made-by-a-user"
			return g
		}(), secret(name, owner("u-with"), labels), grist.DatabaseExternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.databaseOrigin(context.Background(), tc.g, tc.secret)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("databaseOrigin = %v, want %v", got, tc.want)
			}
		})
	}
}

// testDatabaseCA is a self-signed certificate made for these tests (CN lsn-test-database-ca, its key was thrown away); it is a CA only in the sense that the operator parses it.
const testDatabaseCA = `-----BEGIN CERTIFICATE-----
MIIDITCCAgmgAwIBAgIUH4a/iPou8IHKV710Eq4C6lQQOs8wDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUbHNuLXRlc3QtZGF0YWJhc2UtY2EwIBcNMjYxMjIxMjA0
ODA3WhgPMjEyNjExMjcyMDQ4MDdaMB8xHTAbBgNVBAMMFGxzbi10ZXN0LWRhdGFi
YXNlLWNhMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfPmV3zrBZ0K
e4kMgyhd+GkCbjdeGu7vD1kLqJx6IeE/G4k1ELOso435Kjan/X+WU4Z9vYhDKMUg
jymSLJ0XLhbY1BjF/EIveRaK1EJ55xCwOeYOe/UxK1ZmIvRmwWCsm1YP5Z8AFngv
NJPu07MFvav41q0J6iX7bCImOXPrhhbCV8Zuyr6miZnxqmiy5W6dQwUiA6ajLFu5
kQEmaA8mjaSCBFrwPjd3MZCGDtWB9Auo5iigQHAvZ9GCbr8bfQu1uOkJckH0BeaC
4cunWCC+1qUvEt8TEaHBribFYIAaz33+n4JBSYmxKloHPBUExYr/5Ki8fu1BrHyy
x1vzfvqS5QIDAQABo1MwUTAdBgNVHQ4EFgQUara/PzlcqW9uspWapNTvuphyQQAw
HwYDVR0jBBgwFoAUara/PzlcqW9uspWapNTvuphyQQAwDwYDVR0TAQH/BAUwAwEB
/zANBgkqhkiG9w0BAQsFAAOCAQEATmz2DZiMA7CSJQd9g0ksxrwynOnLHt5zjp0S
267sovcmvlWIJghCjBDMgFE94vhCdx9NDiEerWce1T8XVIZQdviKeKVz/PP0H8BC
KlK2sXqgK+4NdtEH6LPhCfU7j84mhDZnWe4M7dztv3pfvIwHlNRqph9aS/RFaKWE
IZ/zveKuOTt3YoQgW0ih/uDnEsRoP/7u1uXRHe7SJvlEg8A5tl19lplLdsWCQVRy
iWih89YBtmRh/X5FuVVGoim7zDeyZNheAtExmh2f4fT5TaZbFcuG3LjAfQg8TRA/
v4LGE0eGLuYx8+HbQZMUg7Iq0WvIppPUhLRwMQUYFQTrpmqm2g==
-----END CERTIFICATE-----
`

// databaseCAMarker is a piece of the base64 of testDatabaseCA: no status message may hold it.
const databaseCAMarker = "mgAwIBAgIUH4a/iPou8IHKV710Eq4C"

// TestGristDatabaseTLSOfAGristOfASuiteNeverFallsBackToTheExternalRules (round 3, B1, B3): for a Grist that a Suite made, whatever the sslmode of the Secret says, the connection is verify-full with a valid CA, or the
// app waits (no CA, a CA that is not certificates, a Secret that is not the Suite's); the explicit disable of an external database is never honoured for it.
func TestGristDatabaseTLSOfAGristOfASuiteNeverFallsBackToTheExternalRules(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec:   lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
		Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
	platform := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "platform"}} // no component listed: the PostgreSQL is a managed cluster
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite, platform).Build(), app: gristApp{enabled: true}}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	suiteGrist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owner}}
	teamGrist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	suitesSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owner},
		Data: map[string][]byte{"host": []byte(infra.ClusterHost("acme", "with")), "port": []byte("5432")}}
	otherSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", Labels: map[string]string{infra.LabelSuite: "with"}}} // the name and the labels, no controller
	const waits, refuses, decides = "waits", "refuses", "decides"
	for _, tc := range []struct {
		name         string
		g            *lasuitev1alpha1.Grist
		secret       *corev1.Secret
		mode, ca     string
		want, result string
	}{
		{"the Suite's Secret says disable, with a CA", suiteGrist, suitesSecret, "disable", testDatabaseCA, grist.SSLVerifyFull, decides},
		{"the Suite's Secret says require, with a CA", suiteGrist, suitesSecret, "require", testDatabaseCA, grist.SSLVerifyFull, decides},
		{"the Suite's Secret says disable, with no CA", suiteGrist, suitesSecret, "disable", "", "", waits},
		{"the Suite's Secret says nothing, with no CA", suiteGrist, suitesSecret, "", "", "", waits},
		{"the Suite's Secret, a ca.crt that is not certificates", suiteGrist, suitesSecret, "verify-full", "DBCAMARKER", "", waits},
		{"a Secret that is not the Suite's, disable and no CA", suiteGrist, otherSecret, "disable", "", "", waits},
		{"a Secret that is not the Suite's, verify-full and a CA", suiteGrist, otherSecret, "verify-full", testDatabaseCA, "", waits},
		{"an external database, disable and no CA", teamGrist, otherSecret, "disable", "", grist.SSLDisable, decides},
		{"an external database, verify-full and a CA", teamGrist, otherSecret, "verify-full", testDatabaseCA, grist.SSLVerifyFull, decides},
		{"an external database, require", teamGrist, otherSecret, "require", testDatabaseCA, "", refuses},
		{"an external database, a ca.crt that is not certificates", teamGrist, otherSecret, "verify-full", "DBCAMARKER", "", waits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, st := r.gristDatabaseTLS(context.Background(), tc.g, tc.secret, tc.mode, tc.ca)
			switch tc.result {
			case decides:
				if st != nil || got != tc.want {
					t.Fatalf("got %q, step %v; want %q", got, st, tc.want)
				}
			case waits:
				if st == nil || st.state != stateProgressing || got != "" {
					t.Fatalf("got %q, step %v; the app must wait", got, st)
				}
			case refuses:
				if st == nil || st.state != stateDegraded || got != "" {
					t.Fatalf("got %q, step %v; the Secret must be refused", got, st)
				}
			}
			if st != nil && (strings.Contains(st.message, "DBCAMARKER") || strings.Contains(st.message, databaseCAMarker)) {
				t.Errorf("the message holds the content of the Secret: %q", st.message)
			}
		})
	}
}

// TestGristDatabaseTLSOfAnExternalServerOfThePlatformFollowsThePlatformAndNeverTheSecret (WP-0014 T5 and T13; lsn-main 2026-12-21, the five points of lsn-security): for a Grist that a Suite made, on a platform
// whose PostgreSQL is an external server, the mode is the sslMode of the SuitePlatform component, through the platform reference of the Suite, and the sslmode of the Secret changes nothing; the CA still comes
// from the Secret (the Suite copies it from caSecretRef). The mapping is closed: verify-full with a CA is verify-full, disable is disable (Cleartext), require and verify-ca and anything else are refused with a
// message that names the platform's choice, and no message of an external server says CloudNativePG. A managed cluster is verify-full whatever the Secret says.
func TestGristDatabaseTLSOfAnExternalServerOfThePlatformFollowsThePlatformAndNeverTheSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	suitesSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owner},
		Data: map[string][]byte{"host": []byte("pg.example.com"), "port": []byte("5432")}}
	suiteGrist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owner}}
	const waits, refuses, decides = "waits", "refuses", "decides"
	external := func(mode lasuitev1alpha1.PostgreSQLSSLMode) []lasuitev1alpha1.Component {
		return []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false, External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", SSLMode: mode}}}
	}
	for _, tc := range []struct {
		name         string
		components   []lasuitev1alpha1.Component
		ca           string
		want, result string
		contains     string
	}{
		{"an external server, verify-full, a CA", external("verify-full"), testDatabaseCA, grist.SSLVerifyFull, decides, ""},
		{"an external server, no sslMode (the default is verify-full), a CA", external(""), testDatabaseCA, grist.SSLVerifyFull, decides, ""},
		{"an external server, verify-full, no CA yet", external("verify-full"), "", "", waits, "caSecretRef"},
		{"an external server, disable", external("disable"), "", grist.SSLDisable, decides, ""},
		{"an external server, disable, and a CA in the Secret", external("disable"), testDatabaseCA, grist.SSLDisable, decides, ""},
		{"an external server, require", external("require"), testDatabaseCA, "", refuses, "sslMode require"},
		{"an external server, verify-ca", external("verify-ca"), testDatabaseCA, "", refuses, "set verify-full"},
		{"an external server, prefer", external("prefer"), testDatabaseCA, "", refuses, "does not accept"},
		{"an external server, allow", external("allow"), "", "", refuses, "does not accept"},
		{"a managed cluster, a CA", nil, testDatabaseCA, grist.SSLVerifyFull, decides, ""},
		{"a managed cluster, no CA yet", nil, "", "", waits, "CloudNativePG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			platform := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "platform"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Components: tc.components}}
			suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
				Spec:   lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
				Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
			r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite, platform).Build(), app: gristApp{enabled: true}}
			// The sslmode of the Secret changes nothing, whatever it says.
			var first string
			for i, secretMode := range []string{"", "disable", "verify-full", "require", "verify-ca", "anything"} {
				sec := suitesSecret
				if len(tc.components) == 0 {
					sec = suitesSecret.DeepCopy()
					sec.Data["host"] = []byte(infra.ClusterHost("acme", "with"))
				}
				got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, sec, secretMode, tc.ca)
				summary := got
				if st != nil {
					summary = "step:" + string(rune('0'+int(st.state))) + ":" + st.message
				}
				if i == 0 {
					first = summary
					switch tc.result {
					case decides:
						if st != nil || got != tc.want {
							t.Fatalf("got %q, step %v; want %q", got, st, tc.want)
						}
					case waits:
						if st == nil || st.state != stateProgressing {
							t.Fatalf("got %q, step %v; the app must wait", got, st)
						}
					case refuses:
						if st == nil || st.state != stateDegraded {
							t.Fatalf("got %q, step %v; the platform's choice must be refused", got, st)
						}
					}
					if st != nil && tc.contains != "" && !strings.Contains(st.message, tc.contains) {
						t.Errorf("the message does not hold %q: %q", tc.contains, st.message)
					}
					if st != nil && len(tc.components) > 0 && strings.Contains(st.message, "CloudNativePG") {
						t.Errorf("a message of an external server names CloudNativePG: %q", st.message)
					}
				}
				if summary != first {
					t.Errorf("the sslmode %q of the Secret changes the result: %q, first %q", secretMode, summary, first)
				}
			}
		})
	}
}

// TestGristWaitsWhileTheSecretIsNotOfTheExternalServer (review of lsn-security, 2026-12-22): the mode is the platform's and the host, the CA and the password are the Secret's, so they must be those of the same
// server. The Suite does not write the Secret while the login to the external server fails: after a switch from a cluster of CloudNativePG to an external server with sslMode disable, the Secret still holds the host of
// the cluster, and Grist would render PGSSLMODE=disable against it. The app waits, with a message that names the cause and echoes no host.
func TestGristWaitsWhileTheSecretIsNotOfTheExternalServer(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	suiteGrist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owner}}
	const cluster = "with-pg-rw.lasuite-prod.svc"
	for _, tc := range []struct {
		name, endpoint, host, port string
		waits                      bool
	}{
		{"the Secret and the endpoint agree", "pg.example.com:5432", "pg.example.com", "5432", false},
		{"an endpoint with no port, the default port", "pg.example.com", "pg.example.com", "5432", false},
		{"the Secret still holds the host of the cluster of CloudNativePG", "pg.example.com:5432", cluster, "5432", true},
		{"the host is the same and the port is not", "pg.example.com:6432", "pg.example.com", "5432", true},
		{"the Secret has no host", "pg.example.com:5432", "", "5432", true},
		{"the Secret has no port", "pg.example.com:5432", "pg.example.com", "", true},
		{"the endpoint holds credentials and cannot be parsed", "user:secretpw@pg.example.com:5432", "pg.example.com", "5432", true},
		{"the endpoint is empty", "", "pg.example.com", "5432", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []lasuitev1alpha1.PostgreSQLSSLMode{"disable", "verify-full", "require", "verify-ca"} {
				component := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false,
					External: &lasuitev1alpha1.ExternalComponent{Endpoint: tc.endpoint, SSLMode: mode}}
				platform := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "platform"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Components: []lasuitev1alpha1.Component{component}}}
				suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
					Spec:   lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
					Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
				data := map[string][]byte{}
				if tc.host != "" {
					data["host"] = []byte(tc.host)
				}
				if tc.port != "" {
					data["port"] = []byte(tc.port)
				}
				secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owner}, Data: data}
				r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite, platform).Build(), app: gristApp{enabled: true}}
				got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, secret, "", testDatabaseCA)
				if tc.waits {
					if st == nil || st.state != stateProgressing || got != "" {
						t.Fatalf("mode %s: got %q, step %v; the app must wait", mode, got, st)
					}
					if !strings.Contains(st.message, "does not point to the external PostgreSQL server") {
						t.Errorf("mode %s: the message does not name the cause: %q", mode, st.message)
					}
					for _, leak := range []string{cluster, "pg.example.com", "secretpw", "6432"} {
						if strings.Contains(st.message, leak) {
							t.Errorf("mode %s: the message echoes %q: %q", mode, leak, st.message)
						}
					}
					continue
				}
				if mode == "require" || mode == "verify-ca" {
					if st == nil || st.state != stateDegraded {
						t.Errorf("mode %s: the platform's choice must still be refused: %q, %v", mode, got, st)
					}
					continue
				}
				if st != nil || got != string(mode) {
					t.Errorf("mode %s: got %q, step %v; the server of the Secret is the platform's, and the mode applies", mode, got, st)
				}
			}
		})
	}
}

// TestGristDatabaseTLSFollowsTheEffectiveComponentAndFailsClosed (review of lsn-security, M1 rows 2 and 3): the component that decides is the effective one (the Suite's own over the platform's), the host of the
// Secret must be the server of that component (the cluster of the Suite when it is managed), and a SuitePlatform that cannot be read decides nothing, whatever the Secret says.
func TestGristDatabaseTLSFollowsTheEffectiveComponentAndFailsClosed(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	yes := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}
	name := infra.SecretName("with", "grist", infra.ConnectionDatabase)
	suiteGrist := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: recordedUID, OwnerReferences: owner}}
	secretOf := func(host string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", OwnerReferences: owner},
			Data: map[string][]byte{"host": []byte(host), "port": []byte("5432")}}
	}
	clusterHost := infra.ClusterHost("acme", "with")
	externalDisable := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false,
		External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", SSLMode: "disable"}}
	managed := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"}
	newSuite := func(components ...lasuitev1alpha1.Component) *lasuitev1alpha1.Suite {
		return &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "platform"}, Components: components,
				Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}},
			Status: lasuitev1alpha1.SuiteStatus{CreatedApps: map[string]types.UID{"grist": recordedUID}}}
	}
	platform := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "platform"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Components: []lasuitev1alpha1.Component{externalDisable}}}

	t.Run("a Suite that overrides an external platform with its own managed PostgreSQL is verify-full against the cluster", func(t *testing.T) {
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(newSuite(managed), platform).Build(), app: gristApp{enabled: true}}
		got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, secretOf(clusterHost), "disable", testDatabaseCA)
		if st != nil || got != grist.SSLVerifyFull {
			t.Fatalf("got %q, step %v; the Suite's own managed component wins over the platform's external disable", got, st)
		}
	})
	t.Run("the same Suite waits while the Secret still holds the host of the external server", func(t *testing.T) {
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(newSuite(managed), platform).Build(), app: gristApp{enabled: true}}
		got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, secretOf("pg.example.com"), "disable", testDatabaseCA)
		if st == nil || st.state != stateProgressing || got != "" || !strings.Contains(st.message, "does not point to the PostgreSQL cluster") {
			t.Fatalf("got %q, step %v; the app must wait for the Secret of the cluster", got, st)
		}
		if strings.Contains(st.message, "pg.example.com") || strings.Contains(st.message, clusterHost) {
			t.Errorf("the message echoes a host: %q", st.message)
		}
	})
	t.Run("the Suite's own external component wins over a managed platform one", func(t *testing.T) {
		managedPlatform := platform.DeepCopy()
		managedPlatform.Spec.Components = []lasuitev1alpha1.Component{managed}
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(newSuite(externalDisable), managedPlatform).Build(), app: gristApp{enabled: true}}
		got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, secretOf(clusterHost), "verify-full", testDatabaseCA)
		if st == nil || st.state != stateProgressing || got != "" {
			t.Fatalf("got %q, step %v; the Secret of the cluster is not the external server's: wait", got, st)
		}
		got, st = r.gristDatabaseTLS(context.Background(), suiteGrist, secretOf("pg.example.com"), "verify-full", testDatabaseCA)
		if st != nil || got != grist.SSLDisable {
			t.Fatalf("got %q, step %v; the Suite's own disable applies to its own server", got, st)
		}
	})
	// A SuitePlatform that cannot be read decides nothing: the Secret says verify-full with a CA (the mode that would have been applied), and nothing is decided.
	for _, tc := range []struct {
		name string
		c    client.Client
	}{
		{"the SuitePlatform is not found", fake.NewClientBuilder().WithScheme(scheme).WithObjects(newSuite()).Build()},
		{"the SuitePlatform is forbidden", fake.NewClientBuilder().WithScheme(scheme).WithObjects(newSuite(), platform).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
					return apierrors.NewForbidden(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suiteplatforms"}, key.Name, errors.New("denied"))
				}
				return c.Get(ctx, key, obj, opts...)
			}}).Build()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &appReconciler{Client: tc.c, app: gristApp{enabled: true}}
			got, st := r.gristDatabaseTLS(context.Background(), suiteGrist, secretOf(clusterHost), "verify-full", testDatabaseCA)
			if st == nil || st.state != stateDegraded || st.reason != lasuitev1alpha1.ReasonSuiteUnreadable || got != "" || st.requeue == 0 {
				t.Fatalf("got %q, step %v; nothing is decided and the read is retried", got, st)
			}
			if !strings.Contains(st.message, "SuitePlatform of the Suite cannot be read") {
				t.Errorf("the message names another cause: %q", st.message)
			}
		})
	}
}
