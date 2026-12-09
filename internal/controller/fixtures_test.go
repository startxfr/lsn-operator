/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// newSuitePlatform returns a valid SuitePlatform, the "prod" example of docs/architecture.md.
func newSuitePlatform(name string) *lasuitev1alpha1.SuitePlatform {
	return &lasuitev1alpha1.SuitePlatform{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: lasuitev1alpha1.SuitePlatformSpec{
			Namespace: "lasuite-" + name,
			Placement: &lasuitev1alpha1.Placement{
				NodeSelector: map[string]string{"node-role.kubernetes.io/lasuite-" + name: ""},
				Tolerations: []corev1.Toleration{{
					Key: "lasuite", Operator: corev1.TolerationOpEqual, Value: name,
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
			Identity: lasuitev1alpha1.PlatformIdentity{
				Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Hostname: "auth.apps.example.com", Instances: 1},
			},
			Components: []lasuitev1alpha1.Component{
				{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"},
				{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin"},
			},
		},
	}
}

// testNamespace and testVersion are the namespace and suite release of the test objects.
const (
	testNamespace = "default"
	testVersion   = "2027.1.0"
)

// newSuite returns a valid Suite in the default namespace on platform prod, the "acme" example of docs/architecture.md.
func newSuite(name string) *lasuitev1alpha1.Suite {
	return &lasuitev1alpha1.Suite{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: lasuitev1alpha1.SuiteSpec{
			PlatformRef: lasuitev1alpha1.PlatformReference{Name: "prod"},
			Version:     testVersion,
			Domain:      "acme.example.com",
			Identity: lasuitev1alpha1.SuiteIdentity{
				Mode: lasuitev1alpha1.IdentityPublicSector,
				ProConnect: &lasuitev1alpha1.ProConnectSpec{
					Environment:     "integration",
					ClientSecretRef: corev1.LocalObjectReference{Name: "proconnect-client"},
				},
			},
			Components: []lasuitev1alpha1.Component{{
				Kind:    lasuitev1alpha1.ComponentObjectStorage,
				Managed: false,
				External: &lasuitev1alpha1.ExternalComponent{
					Endpoint: "https://s3.example.com",
					Settings: map[string]string{"region": "eu-west-3", "bucket.docs": "acme-docs",
						"bucket.drive": "acme-drive", "bucket.messages": "acme-messages"},
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-s3"},
				},
			}},
			Apps: lasuitev1alpha1.SuiteApps{
				Docs:        &lasuitev1alpha1.SuiteApp{Enabled: true},
				Drive:       &lasuitev1alpha1.SuiteApp{Enabled: true},
				FileScanner: &lasuitev1alpha1.SuiteApp{Enabled: true},
				Messages: &lasuitev1alpha1.SuiteMessagesApp{
					SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
					MessagesSettings: lasuitev1alpha1.MessagesSettings{
						MailDomains: []string{"acme.fr"},
						Relay:       &lasuitev1alpha1.SMTPRelay{Host: "smtp-relay.example.com", Port: 587},
					},
				},
			},
			DeletionPolicy: lasuitev1alpha1.DeletionPolicyRetain,
		},
	}
}
