/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"reflect"
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestDriveSDKDefaults checks the defaults that let Messages open the Drive picker: set only when the Suite runs Messages,
// with its public origin. They are defaults of the operator and not values of the user (lsn-main B1 F2).
func TestDriveSDKDefaults(t *testing.T) {
	suite := func(messages *lasuitev1alpha1.SuiteMessagesApp) *lasuitev1alpha1.Suite {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Domain = "acme.example.com"
		s.Spec.Apps.Messages = messages
		return s
	}
	on := func(hostname string) *lasuitev1alpha1.SuiteMessagesApp {
		m := &lasuitev1alpha1.SuiteMessagesApp{}
		m.Enabled, m.Hostname = true, hostname
		return m
	}
	for _, tc := range []struct {
		name   string
		suite  *lasuitev1alpha1.Suite
		origin string // empty: no defaults
	}{
		{"no Messages", suite(nil), ""},
		{"Messages disabled", suite(&lasuitev1alpha1.SuiteMessagesApp{}), ""},
		{"Messages on the default host", suite(on("")), "https://messages.acme.example.com"},
		{"Messages on its hostname", suite(on("mail.example.com")), "https://mail.example.com"},
	} {
		got := driveSDKDefaults(tc.suite)
		if tc.origin == "" {
			if got != nil {
				t.Errorf("%s: defaults %v, want none", tc.name, got)
			}
			continue
		}
		want := map[string]any{"backend": map[string]any{"envVars": map[string]any{
			"SDK_ENABLED": "true", "SDK_CORS_ALLOWED_ORIGINS": tc.origin}}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: defaults %v, want %v", tc.name, got, want)
		}
	}
	// They merge into the defaults of Drive without losing them.
	merged := mergeDefaults(map[string]any{"backend": map[string]any{"replicas": 2}}, driveSDKDefaults(suite(on(""))))
	if backend := merged["backend"].(map[string]any); backend["replicas"] != 2 || backend["envVars"] == nil {
		t.Errorf("merged = %v", merged)
	}
}
