/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestMessagesWatchedSecrets checks that a change of the relay Secret or of the Secret of
// the pymta certificate reconciles Messages, and nothing else is watched.
func TestMessagesWatchedSecrets(t *testing.T) {
	tls := &apiextensionsv1.JSON{Raw: []byte(`{"pymta":{"tls":{"enabled":true,"existingSecret":"from-suite"}}}`)}
	user := &apiextensionsv1.JSON{Raw: []byte(`{"pymta":{"tls":{"existingSecret":"from-user"}}}`)}
	off := &apiextensionsv1.JSON{Raw: []byte(`{"pymta":{"tls":{"enabled":false}}}`)}
	relay := &lasuitev1alpha1.SMTPRelay{Host: "relay", SecretRef: &corev1.LocalObjectReference{Name: "relay"}}
	for _, tc := range []struct {
		name     string
		settings lasuitev1alpha1.MessagesSettings
		suite    *apiextensionsv1.JSON
		values   *apiextensionsv1.JSON
		want     []string
	}{
		{name: "nothing"},
		{name: "relay", settings: lasuitev1alpha1.MessagesSettings{Relay: relay}, want: []string{"relay"}},
		{name: "certificate without inbound", suite: tls},
		{name: "certificate of the Suite", settings: lasuitev1alpha1.MessagesSettings{Inbound: &lasuitev1alpha1.SMTPInbound{}},
			suite: tls, want: []string{"from-suite"}},
		{name: "the app values win", settings: lasuitev1alpha1.MessagesSettings{Inbound: &lasuitev1alpha1.SMTPInbound{}, Relay: relay},
			suite: tls, values: user, want: []string{"relay", "from-user"}},
		// The chart mounts existingSecret whenever it is set, enabled or not: it stays watched (and checked).
		{name: "TLS turned off by the app, the Secret still named", settings: lasuitev1alpha1.MessagesSettings{
			Inbound: &lasuitev1alpha1.SMTPInbound{}}, suite: tls, values: off, want: []string{"from-suite"}},
		{name: "TLS off and no Secret", settings: lasuitev1alpha1.MessagesSettings{Inbound: &lasuitev1alpha1.SMTPInbound{}},
			suite: off},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &lasuitev1alpha1.Messages{Spec: lasuitev1alpha1.MessagesSpec{MessagesSettings: tc.settings}}
			m.Spec.SuiteValues, m.Spec.Values = tc.suite, tc.values
			if got := (messagesApp{}).watchedSecrets(m); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("watchedSecrets() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestInboundLoadBalancer checks that the Suite gives the inbound Service of Messages the
// LoadBalancer settings of the platform, unless it sets its own or has no inbound mail.
func TestInboundLoadBalancer(t *testing.T) {
	platform := &lasuitev1alpha1.SuitePlatform{}
	platform.Spec.Network.LoadBalancer = &lasuitev1alpha1.LoadBalancerSettings{
		Annotations: map[string]string{"a": "platform"}}
	own := &lasuitev1alpha1.LoadBalancerSettings{Annotations: map[string]string{"a": "suite"}}

	m := &lasuitev1alpha1.Messages{}
	inboundLoadBalancer(m, platform)
	if m.Spec.Inbound != nil {
		t.Error("inbound mail turned on by the platform settings")
	}
	m.Spec.Inbound = &lasuitev1alpha1.SMTPInbound{}
	inboundLoadBalancer(m, platform)
	if !reflect.DeepEqual(m.Spec.Inbound.LoadBalancer, platform.Spec.Network.LoadBalancer) {
		t.Errorf("platform settings not given: %+v", m.Spec.Inbound.LoadBalancer)
	}
	m.Spec.Inbound.LoadBalancer.Annotations["a"] = "changed"
	if platform.Spec.Network.LoadBalancer.Annotations["a"] != "platform" {
		t.Error("the platform settings are shared, not copied")
	}
	m.Spec.Inbound = &lasuitev1alpha1.SMTPInbound{LoadBalancer: own}
	inboundLoadBalancer(m, platform)
	if m.Spec.Inbound.LoadBalancer != own {
		t.Error("the settings of the Suite are replaced by those of the platform")
	}
}
