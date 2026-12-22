/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GristEdition is the edition of Grist that an app runs.
// +kubebuilder:validation:Enum=community;full
type GristEdition string

const (
	// GristEditionCommunity is the community image (grist-oss), mirrored and signed by STARTX. It accepts the OIDC login.
	GristEditionCommunity GristEdition = "community"
	// GristEditionFull is the image of the full edition, which the user names by digest and pulls from their own registry.
	GristEditionFull GristEdition = "full"
)

// GristAuthMode is the way a user signs in to Grist.
// +kubebuilder:validation:Enum=oidc
type GristAuthMode string

const (
	// GristAuthOIDC signs in through a Keycloak client of the app (GRIST_OIDC_IDP_*). It is the only mode: a header-trust
	// login (forward auth) is not offered until it is implemented, and the schema refuses it.
	GristAuthOIDC GristAuthMode = "oidc"
)

// GristAuth is the login of a Grist app.
type GristAuth struct {
	// +kubebuilder:default=oidc
	// +optional
	Mode GristAuthMode `json:"mode,omitempty"`

	// Secret of the namespace of the app that holds the activation key of the full edition. Only the name is written here,
	// never the key: the operator hands it to the pods as a secretKeyRef. Required with edition full, refused with community.
	// +optional
	ActivationKeySecretRef *corev1.LocalObjectReference `json:"activationKeySecretRef,omitempty"`
}

// GristDocWorkers tunes the doc workers, the pods that open the documents (a StatefulSet, one stable identity each).
type GristDocWorkers struct {
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=20
	// +optional
	Replicas int32 `json:"replicas,omitempty"`
}

// GristSettings are the Grist specific settings, in a Grist resource and in Suite.spec.apps.grist. They are one Go type, so the
// two places cannot drift apart.
type GristSettings struct {
	// +kubebuilder:default=community
	// +optional
	Edition GristEdition `json:"edition,omitempty"`

	// Image of the full edition, by digest only (a tag is refused): host/path@sha256: and 64 hexadecimal characters. The host is explicit and has a domain (so that no registry is implied), and the path has no empty or dot segment. Required with
	// edition full, refused with community. STARTX mirrors and signs only the community image: this image comes from the registry of
	// the user, and the licence is the user's. A Suite runs it only when the SuitePlatform lists it in allowedGristFullEditionImages.
	// +kubebuilder:validation:MaxLength=400
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`
	// +optional
	FullEditionImage string `json:"fullEditionImage,omitempty"`

	// +optional
	Auth *GristAuth `json:"auth,omitempty"`

	// +optional
	DocWorkers *GristDocWorkers `json:"docWorkers,omitempty"`

	// AdminEmail is the e-mail address of the first administrator of the Grist instance: one address, in lower case, at most 254
	// characters. The operator hands it to the pods as GRIST_ADMIN_EMAIL; the status shows only whether one is configured, never the
	// address. Unset, the instance has no administrator: the pods get a reserved address that no user can hold. The reserved top-level
	// domain .invalid and the default address of the upstream project are refused. The administrator signs in with an address that the
	// identity provider has verified, and may change every setting that the operator does not pin.
	// +kubebuilder:validation:MaxLength=254
	// +kubebuilder:validation:Pattern=`^[a-z0-9._%+-]+@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`
	// +kubebuilder:validation:XValidation:rule="!self.endsWith('.invalid') && self != 'support@getgrist.com'",message="adminEmail must not be on the reserved .invalid domain nor the default address of Grist"
	// +optional
	AdminEmail string `json:"adminEmail,omitempty"`

	// UntrustedHostname serves the content of widgets and attachments, which must not share cookies with the app: it is a host name with a
	// domain, on another site than the hostname of the app (not a subdomain of it). The platform provides the domain, and its DNS name and
	// certificate. Unset, Grist is refused with a condition: it never falls back to a subdomain.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`
	// +optional
	UntrustedHostname string `json:"untrustedHostname,omitempty"`

	// WorkersDomain is the domain under which each doc worker has a host of its own, which the browser reaches (grist-doc-0.<workersDomain>).
	// Defaults to the domain of the Suite.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`
	// +optional
	WorkersDomain string `json:"workersDomain,omitempty"`
}

// GristSpec is the desired state of a Grist app.
// +kubebuilder:validation:XValidation:rule="self.edition != 'full' || (has(self.fullEditionImage) && has(self.auth) && has(self.auth.activationKeySecretRef))",message="edition full needs fullEditionImage and auth.activationKeySecretRef"
// +kubebuilder:validation:XValidation:rule="self.edition == 'full' || (!has(self.fullEditionImage) && !(has(self.auth) && has(self.auth.activationKeySecretRef)))",message="fullEditionImage and auth.activationKeySecretRef are for edition full only"
type GristSpec struct {
	AppSpec `json:",inline"`

	GristSettings `json:",inline"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="Edition",type=string,JSONPath=`.spec.edition`
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.status.url`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Grist deploys Grist, the collaborative spreadsheet and database app. A Suite creates it; it can also be created on its own with
// hand-written connection Secrets.
type Grist struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GristSpec `json:"spec"`
	Status AppStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// GristList contains a list of Grist.
type GristList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Grist `json:"items"`
}

func init() {
	register(&Grist{}, &GristList{})
}

const (
	// ConditionGristAdmin says whether a first administrator is configured. It never holds the address.
	ConditionGristAdmin = "GristAdmin"
	// ReasonAdminConfigured: spec.adminEmail is set, and the pods carry it.
	ReasonAdminConfigured = "Configured"
	// ReasonNoAdmin: no administrator is configured, the pods carry a reserved address that nobody can hold.
	ReasonNoAdmin = "NoAdmin"
	// ConditionGristDatabaseTLS says whether the connection of Grist to PostgreSQL checks the certificate of the server.
	ConditionGristDatabaseTLS = "DatabaseTLS"
	// ReasonDatabaseVerified: the pods connect with verify-full, against the CA of the database connection Secret.
	ReasonDatabaseVerified = "Verified"
	// ReasonDatabaseCleartext: the database Secret says sslmode disable, so the connection to PostgreSQL is in cleartext. It is an explicit choice of the person who wrote the Secret, or of the administrator who wrote the effective PostgreSQL component (of the Suite, or else of the platform).
	ReasonDatabaseCleartext = "Cleartext"
)
