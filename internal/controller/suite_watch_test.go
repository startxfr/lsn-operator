/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestADriveSeesAChangeOfTheHostnameOfMessages checks that the apps of a Suite are reconciled when only the hostname of
// Messages changes: Drive takes the origin of Messages as a default (SDK_CORS_ALLOWED_ORIGINS), and without the event it would
// wait for the next resync (lsn-main B1).
func TestADriveSeesAChangeOfTheHostnameOfMessages(t *testing.T) {
	suite := func(hostname string, enabled bool) *lasuitev1alpha1.Suite {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Domain = "acme.example.com"
		s.Spec.Apps.Messages = &lasuitev1alpha1.SuiteMessagesApp{}
		s.Spec.Apps.Messages.Enabled, s.Spec.Apps.Messages.Hostname = enabled, hostname
		return s
	}
	for _, tc := range []struct {
		name          string
		before, after *lasuitev1alpha1.Suite
		want          bool
	}{
		{"nothing changed", suite("mail.example.com", true), suite("mail.example.com", true), false},
		{"the hostname of Messages changed", suite("mail.example.com", true), suite("mx.example.com", true), true},
		{"Messages was enabled", suite("", false), suite("", true), true},
		{"the hostname of a disabled Messages changed", suite("a.example.com", false), suite("b.example.com", false), false},
		{"the domain changed, Messages on its default host", suite("", true), withDomain(suite("", true), "acme.fr"), true},
		{"the domain changed, Messages on a hostname of its own", suite("mail.example.com", true),
			withDomain(suite("mail.example.com", true), "acme.fr"), false},
		{"only the conditions changed", suite("mail.example.com", true), withCondition(suite("mail.example.com", true)), false},
		{"a release the Suite names changed", suite("mail.example.com", true), withVersion(suite("mail.example.com", true), "2027.1.0-alpha.12"),
			true},
	} {
		if got := suiteChangeMatters(tc.before, tc.after); got != tc.want {
			t.Errorf("%s: suiteChangeMatters = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The helpers copy a Suite and change one thing.
func withDomain(s *lasuitev1alpha1.Suite, domain string) *lasuitev1alpha1.Suite {
	c := s.DeepCopy()
	c.Spec.Domain = domain
	return c
}

func withCondition(s *lasuitev1alpha1.Suite) *lasuitev1alpha1.Suite {
	c := s.DeepCopy()
	c.Status.Conditions = []metav1.Condition{{Type: "Available", Status: metav1.ConditionTrue, Reason: "Reconciled"}}
	return c
}

func withVersion(s *lasuitev1alpha1.Suite, version string) *lasuitev1alpha1.Suite {
	c := s.DeepCopy()
	c.Status.Version = version
	return c
}
