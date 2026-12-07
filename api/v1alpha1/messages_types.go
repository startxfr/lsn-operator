/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MessagesSettings are the Messages specific settings, in a Messages resource and in
// Suite.spec.apps.messages.
type MessagesSettings struct {
	// Mail domains served by this Messages instance.
	// +optional
	// +listType=set
	MailDomains []string `json:"mailDomains,omitempty"`

	// Outbound relay.
	// +optional
	Relay *SMTPRelay `json:"relay,omitempty"`

	// Inbound SMTP Service, of type LoadBalancer with externalTrafficPolicy Local (ADR-0008).
	// +optional
	Inbound *SMTPInbound `json:"inbound,omitempty"`
}

// SMTPRelay is the outbound mail relay.
type SMTPRelay struct {
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host"`
	// +kubebuilder:default=587
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port int32 `json:"port,omitempty"`
	// Secret with the keys username and password.
	// +optional
	SecretRef *corev1.LocalObjectReference `json:"secretRef,omitempty"`
}

// SMTPInbound configures the inbound SMTP Service.
type SMTPInbound struct {
	// Fixed IP requested from the LoadBalancer implementation.
	// +optional
	LoadBalancerIP string `json:"loadBalancerIP,omitempty"`
}

// MessagesSpec is the desired state of a Messages app.
type MessagesSpec struct {
	AppSpec `json:",inline"`

	MessagesSettings `json:",inline"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.status.url`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Messages deploys Messages, the mail app. A Suite creates it; it can also be created on its own with
// hand-written connection Secrets (ADR-0004).
type Messages struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MessagesSpec `json:"spec"`
	Status AppStatus    `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// MessagesList contains a list of Messages.
type MessagesList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Messages `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Messages{}, &MessagesList{})
}
