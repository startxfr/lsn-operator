/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"encoding/json"
	"reflect"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestDriveSDKValues checks the values that let Messages open the Drive picker: set only
// when the Suite runs Messages, with its public origin, and never over a key of the Suite.
func TestDriveSDKValues(t *testing.T) {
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
	raw := func(s string) *apiextensionsv1.JSON { return &apiextensionsv1.JSON{Raw: []byte(s)} }
	for _, tc := range []struct {
		name   string
		suite  *lasuitev1alpha1.Suite
		values *apiextensionsv1.JSON
		want   string // JSON; empty: the values come back unchanged
	}{
		{name: "no Messages", suite: suite(nil), values: raw(`{"backend":{"replicas":1}}`)},
		{name: "Messages disabled", suite: suite(&lasuitev1alpha1.SuiteMessagesApp{}), values: nil},
		{name: "Messages on the default host", suite: suite(on("")), values: nil,
			want: `{"backend":{"envVars":{"SDK_ENABLED":"true",` +
				`"SDK_CORS_ALLOWED_ORIGINS":"https://messages.acme.example.com"}}}`},
		{name: "Messages on its hostname, other values kept", suite: suite(on("mail.example.com")),
			values: raw(`{"backend":{"replicas":2,"envVars":{"LOGGING_LEVEL_LOGGERS_APP":"DEBUG"}}}`),
			want: `{"backend":{"replicas":2,"envVars":{"LOGGING_LEVEL_LOGGERS_APP":"DEBUG","SDK_ENABLED":"true",` +
				`"SDK_CORS_ALLOWED_ORIGINS":"https://mail.example.com"}}}`},
		{name: "the keys of the Suite win", suite: suite(on("")),
			values: raw(`{"backend":{"envVars":{"SDK_ENABLED":"false","SDK_CORS_ALLOWED_ORIGINS":"https://x.example.com"}}}`),
			want:   `{"backend":{"envVars":{"SDK_ENABLED":"false","SDK_CORS_ALLOWED_ORIGINS":"https://x.example.com"}}}`},
		{name: "a backend that is not an object", suite: suite(on("")), values: raw(`{"backend":"x"}`)},
		{name: "values that are not an object", suite: suite(on("")), values: raw(`[1]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := driveSDKValues(tc.suite, tc.values)
			if tc.want == "" {
				if got != tc.values {
					t.Fatalf("values changed: %v", got)
				}
				return
			}
			var g, w any
			if err := json.Unmarshal(got.Raw, &g); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &w); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(g, w) {
				t.Errorf("values = %s, want %s", got.Raw, tc.want)
			}
		})
	}
}
