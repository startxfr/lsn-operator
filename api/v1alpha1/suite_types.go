/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SuiteSpec is one tenant of La Suite numérique.
type SuiteSpec struct {
	// SuitePlatform this Suite belongs to. Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="platformRef is immutable"
	PlatformRef PlatformReference `json:"platformRef"`

	// Suite release to deploy, in calendar versioning.
	// +kubebuilder:validation:Pattern=`^[0-9]{4}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`
	Version string `json:"version"`

	// Base domain. Apps default to <app>.<domain>.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?\.)+[a-z]{2,}$`
	Domain string `json:"domain"`

	// +optional
	Identity SuiteIdentity `json:"identity,omitempty"`

	// Placement for this Suite, over the platform placement.
	// +optional
	Placement *Placement `json:"placement,omitempty"`

	// Component overrides, per kind, over the platform defaults.
	// +optional
	// +listType=map
	// +listMapKey=kind
	Components []Component `json:"components,omitempty"`

	// +optional
	Apps SuiteApps `json:"apps,omitempty"`

	// +kubebuilder:default=Retain
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// PlatformReference names a SuitePlatform.
type PlatformReference struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// IdentityMode selects the identity setup of a Suite.
// +kubebuilder:validation:Enum=public-sector;private
type IdentityMode string

const (
	IdentityPublicSector IdentityMode = "public-sector"
	IdentityPrivate      IdentityMode = "private"
)

// SuiteIdentity configures the realm of a Suite. With the platform Keycloak managed by
// the operator, the operator creates the realm, one client per app and their Secrets.
// When the Suite supplies clients, it connects to a realm or an OIDC provider that the
// customer manages: the platform Keycloak with realmManagement None, or the provider in
// external.
// +kubebuilder:validation:XValidation:rule="self.mode != 'public-sector' || has(self.proconnect) || has(self.clients)",message="public-sector mode needs proconnect, or clients when the customer configures ProConnect in its own realm or provider"
// +kubebuilder:validation:XValidation:rule="!has(self.proconnect) || !has(self.clients)",message="proconnect and clients are exclusive: with clients supplied, configure ProConnect in your own realm or provider"
// +kubebuilder:validation:XValidation:rule="!has(self.external) || has(self.clients)",message="clients is required with an external OIDC provider"
// +kubebuilder:validation:XValidation:rule="!has(self.clients) || has(self.external) || has(self.realm)",message="realm is required when clients are supplied for the platform Keycloak"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.realm) || (has(self.realm) && self.realm == oldSelf.realm)",message="realm is immutable once set"
type SuiteIdentity struct {
	// +kubebuilder:default=private
	// +optional
	Mode IdentityMode `json:"mode,omitempty"`

	// Realm name. Defaults to <namespace>-<name>. Immutable once set. Required when the
	// Suite supplies clients for the platform Keycloak: it names an existing realm.
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Realm string `json:"realm,omitempty"`

	// +optional
	ProConnect *ProConnectSpec `json:"proconnect,omitempty"`

	// Client Secrets of the apps, created by the customer in the Suite namespace. Required
	// with an external OIDC provider, and with a platform Keycloak whose realmManagement
	// is None; refused otherwise, since the operator then creates the clients.
	// +optional
	Clients *SuiteClients `json:"clients,omitempty"`

	// An OIDC provider other than Keycloak. The Suite supplies its clients, and the realm
	// features are unavailable.
	// +optional
	External *ExternalOIDC `json:"external,omitempty"`
}

// SuiteClients names one Secret per app, with the keys clientId and clientSecret. Each
// enabled app that signs users in needs its Secret.
type SuiteClients struct {
	// +optional
	Docs *corev1.LocalObjectReference `json:"docs,omitempty"`
	// +optional
	Drive *corev1.LocalObjectReference `json:"drive,omitempty"`
	// +optional
	Messages *corev1.LocalObjectReference `json:"messages,omitempty"`
}

// ProConnectEnvironment selects the ProConnect endpoints.
// +kubebuilder:validation:Enum=integration;internet;rie
type ProConnectEnvironment string

// ProConnectSpec brokers ProConnect in the Suite realm.
type ProConnectSpec struct {
	// +kubebuilder:default=integration
	// +optional
	Environment ProConnectEnvironment `json:"environment,omitempty"`
	// Secret with the keys clientId and clientSecret. Changing the client ID once users
	// have logged in needs the annotation lasuite.startx.fr/allow-proconnect-client-change
	// on the Suite; the controller enforces it.
	ClientSecretRef corev1.LocalObjectReference `json:"clientSecretRef"`
}

// ExternalOIDC is an OIDC provider other than Keycloak, run by the customer.
type ExternalOIDC struct {
	// +kubebuilder:validation:Pattern=`^https://.+`
	IssuerURL string `json:"issuerURL"`
}

// SuiteApps lists the apps of a Suite. Wave 1: Docs, Drive, Messages, FileScanner.
type SuiteApps struct {
	// +optional
	Docs *SuiteApp `json:"docs,omitempty"`
	// +optional
	Drive *SuiteApp `json:"drive,omitempty"`
	// +optional
	Messages *SuiteMessagesApp `json:"messages,omitempty"`
	// +optional
	FileScanner *SuiteApp `json:"fileScanner,omitempty"`
}

// SuiteApp enables an app and tunes it.
type SuiteApp struct {
	// +kubebuilder:default=false
	// +optional
	Enabled bool `json:"enabled"`

	AppSettings `json:",inline"`
}

// SuiteMessagesApp enables Messages and tunes it.
type SuiteMessagesApp struct {
	SuiteApp `json:",inline"`

	MessagesSettings `json:",inline"`
}

// SuiteAppStatus summarises one app of a Suite.
type SuiteAppStatus struct {
	Name string `json:"name"`
	// +optional
	URL string `json:"url,omitempty"`
	// +optional
	ChartVersion string `json:"chartVersion,omitempty"`
	// +optional
	Ready bool `json:"ready,omitempty"`
}

// SuiteStatus is the observed state of a Suite.
type SuiteStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Suite release in use.
	// +optional
	Version string `json:"version,omitempty"`
	// Realm in use.
	// +optional
	Realm string `json:"realm,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=name
	Apps []SuiteAppStatus `json:"apps,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ls
// +kubebuilder:printcolumn:name="Platform",type=string,JSONPath=`.spec.platformRef.name`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domain`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Suite is one tenant of La Suite numérique: its release, domain, identity, components and
// apps, all in its namespace.
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63",message="the Suite name must be at most 63 characters"
type Suite struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SuiteSpec   `json:"spec"`
	Status SuiteStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SuiteList contains a list of Suite.
type SuiteList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Suite `json:"items"`
}

func init() {
	register(&Suite{}, &SuiteList{})
}
