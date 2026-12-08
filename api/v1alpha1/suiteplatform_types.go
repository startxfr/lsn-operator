/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PlatformType selects how the suite is exposed (ADR-0008).
// +kubebuilder:validation:Enum=auto;openshift;kubernetes
type PlatformType string

const (
	PlatformAuto       PlatformType = "auto"
	PlatformOpenShift  PlatformType = "openshift"
	PlatformKubernetes PlatformType = "kubernetes"
)

// SuitePlatformSpec is the shared layer of one environment (ADR-0004, ADR-0010).
type SuitePlatformSpec struct {
	// Namespace of the shared services (Keycloak, shared OpenSearch). Immutable.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="namespace is immutable"
	Namespace string `json:"namespace"`

	// +kubebuilder:default=auto
	// +optional
	Platform PlatformType `json:"platform,omitempty"`

	// Default placement of everything this platform and its Suites run.
	// +optional
	Placement *Placement `json:"placement,omitempty"`

	// +optional
	Releases ReleaseSource `json:"releases,omitempty"`

	// +optional
	Identity PlatformIdentity `json:"identity,omitempty"`

	// Default component providers for every Suite of this platform.
	// +optional
	// +listType=map
	// +listMapKey=kind
	Components []Component `json:"components,omitempty"`

	// +optional
	Network PlatformNetwork `json:"network,omitempty"`
}

// ReleaseSource is where suite releases are pulled from (ADR-0006), for a SuitePlatform
// and for an app resource (ADR-0013).
type ReleaseSource struct {
	// +kubebuilder:default="oci://quay.io/startx_lsn/releases/suite"
	// +kubebuilder:validation:Pattern=`^oci://.+`
	// +optional
	Repository string `json:"repository,omitempty"`
	// PlainHTTP allows an OCI registry without TLS, such as the kind local registry.
	// +optional
	PlainHTTP bool `json:"plainHTTP,omitempty"`
}

// PlatformIdentity provides the Keycloak shared by the Suites of the platform (ADR-0007).
type PlatformIdentity struct {
	// +optional
	Keycloak KeycloakSpec `json:"keycloak,omitempty"`
}

// KeycloakSpec is a managed or an external Keycloak.
// +kubebuilder:validation:XValidation:rule="self.managed || has(self.external)",message="external is required when managed is false"
// +kubebuilder:validation:XValidation:rule="!self.managed || has(self.hostname)",message="hostname is required when managed is true"
type KeycloakSpec struct {
	// +kubebuilder:default=true
	// +optional
	Managed bool `json:"managed"`
	// +optional
	Hostname string `json:"hostname,omitempty"`
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	Instances int32 `json:"instances,omitempty"`
	// +optional
	External *ExternalKeycloak `json:"external,omitempty"`
}

// ExternalKeycloak is a Keycloak that the customer runs.
type ExternalKeycloak struct {
	// +kubebuilder:validation:Pattern=`^https?://.+`
	URL string `json:"url"`
	// Secret in the platform namespace with the admin credentials used to bootstrap the
	// lsn-operator client.
	AdminSecretRef corev1.LocalObjectReference `json:"adminSecretRef"`
}

// PlatformNetwork holds exposure settings (ADR-0008).
type PlatformNetwork struct {
	// +optional
	TLS PlatformTLS `json:"tls,omitempty"`
	// +optional
	LoadBalancer *LoadBalancerSettings `json:"loadBalancer,omitempty"`
}

// PlatformTLS selects the certificates. Empty means the router or ingress default.
type PlatformTLS struct {
	// cert-manager issuer for custom domains.
	// +optional
	IssuerRef *IssuerReference `json:"issuerRef,omitempty"`
}

// IssuerReference names a cert-manager Issuer or ClusterIssuer.
type IssuerReference struct {
	Name string `json:"name"`
	// +kubebuilder:validation:Enum=Issuer;ClusterIssuer
	// +kubebuilder:default=ClusterIssuer
	// +optional
	Kind string `json:"kind,omitempty"`
}

// LoadBalancerSettings apply to the LoadBalancer Services, such as Messages SMTP.
type LoadBalancerSettings struct {
	// +optional
	Class string `json:"class,omitempty"`
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// SuitePlatformStatus is the observed state of a SuitePlatform.
type SuitePlatformStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Detected platform, openshift or kubernetes.
	// +optional
	DetectedPlatform PlatformType `json:"detectedPlatform,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=lsp
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.namespace`
// +kubebuilder:printcolumn:name="Platform",type=string,JSONPath=`.status.detectedPlatform`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SuitePlatform is the shared layer of one environment of La Suite numérique: identity,
// shared search, component defaults, network settings and default placement.
type SuitePlatform struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SuitePlatformSpec   `json:"spec"`
	Status SuitePlatformStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SuitePlatformList contains a list of SuitePlatform.
type SuitePlatformList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SuitePlatform `json:"items"`
}

func init() {
	register(&SuitePlatform{}, &SuitePlatformList{})
}
