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

	// Inbound mail from outside, through a Service of type LoadBalancer with
	// externalTrafficPolicy Local. Off when unset.
	// +optional
	Inbound *SMTPInbound `json:"inbound,omitempty"`

	// TechnicalDomain is the technical mail domain of Messages (config.technicalDomain of its
	// chart), a DNS name. The operator writes it: from v0.11 the values of Messages may not set
	// it (the list of allowed values of Messages, user decision of 2026-12-20).
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$`
	// +optional
	TechnicalDomain string `json:"technicalDomain,omitempty"`
}

// SMTPRelay is the outbound mail relay: an authenticated SMTP relay, STARTTLS on its
// port. Without it, Messages keeps the outbound mode of its chart.
type SMTPRelay struct {
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host"`
	// +kubebuilder:default=587
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port int32 `json:"port,omitempty"`
	// Secret with the keys username and password. A change of its data rolls the pods
	// of the backend image.
	// +optional
	SecretRef *corev1.LocalObjectReference `json:"secretRef,omitempty"`
}

// SMTPInbound turns inbound mail on: the SMTP server (pymta) behind a Service of type
// LoadBalancer, with externalTrafficPolicy Local, and the spam filter (rspamd). Set it to
// {} for the defaults. Without it, Messages receives no mail from outside. The Service gets
// the annotations of SuitePlatform.spec.network.loadBalancer.
type SMTPInbound struct {
	// Fixed IP requested from the LoadBalancer implementation. Not applied yet: the chart
	// has no value for it (Supported=False). On AWS, give an Elastic IP through the
	// LoadBalancer annotations of the platform.
	// +optional
	LoadBalancerIP string `json:"loadBalancerIP,omitempty"`
	// Settings of the LoadBalancer Service. A Suite fills them from
	// SuitePlatform.spec.network.loadBalancer when they are unset.
	// +optional
	LoadBalancer *LoadBalancerSettings `json:"loadBalancer,omitempty"`
}

// MessagesStatus is the observed state of a Messages app.
type MessagesStatus struct {
	AppStatus `json:",inline"`

	// Inbound SMTP, when spec.inbound is set.
	// +optional
	Inbound *MessagesInboundStatus `json:"inbound,omitempty"`
}

// MessagesInboundStatus is the observed state of the inbound SMTP Service.
type MessagesInboundStatus struct {
	// Address that the LoadBalancer gave the inbound SMTP Service, a host name or an IP:
	// the target of the MX record of the mail domains. It says where the Service is
	// published, not that port 25 is reachable from outside: firewalls and security
	// groups are not checked. Empty until the LoadBalancer gives one.
	// +optional
	Address string `json:"address,omitempty"`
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
// hand-written connection Secrets.
type Messages struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MessagesSpec   `json:"spec"`
	Status MessagesStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// MessagesList contains a list of Messages.
type MessagesList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Messages `json:"items"`
}

func init() {
	register(&Messages{}, &MessagesList{})
}
