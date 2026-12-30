/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The realm rule sits on the spec, which every Suite has (R1-R6-1 of round 6): a transition rule runs only when its field is in
// both the old and the new object, so the rule of SuiteIdentity alone let spec.identity.realm change x -> y in two updates, through
// an object with no spec.identity. The rule of SuiteIdentity stays, for the path of a change in place.

// SuiteSpec is one tenant of La Suite numérique.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.identity) || !has(oldSelf.identity.realm) || (has(self.identity) && has(self.identity.realm) && self.identity.realm == oldSelf.identity.realm)",message="realm is immutable once set: it can neither change nor be removed, and spec.identity cannot be removed once its realm is set"
type SuiteSpec struct {
	// SuitePlatform this Suite belongs to. Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="platformRef is immutable"
	PlatformRef PlatformReference `json:"platformRef"`

	// Suite release to deploy, in calendar versioning. Follow it with @sha256: and the digest of
	// its manifest (2027.1.0-alpha.12@sha256:...) to pin the content: the operator then fetches it
	// by digest, never by tag, and refuses a registry that returns another manifest.
	// +kubebuilder:validation:Pattern=`^[0-9]{4}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(@sha256:[0-9a-f]{64})?$`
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
	// Name is the name of a SuitePlatform, a cluster-scoped object: a DNS-1123 subdomain, the rule of Kubernetes for it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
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
// +kubebuilder:validation:XValidation:rule="!has(self.extraClients) || (!has(self.clients) && !has(self.external))",message="extraClients needs a platform Keycloak whose realms the operator manages: remove clients and external, or extraClients"
type SuiteIdentity struct {
	// +kubebuilder:default=private
	// +optional
	Mode IdentityMode `json:"mode,omitempty"`

	// Realm name. Defaults to <namespace>-<name>. Immutable once set: an update can neither
	// change nor remove it, not even with the whole of spec.identity. Required when the
	// Suite supplies clients for the platform Keycloak: it names an existing realm.
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=255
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

	// Clients of the Suite realm for apps that the Suite does not deploy, such as an app
	// installed by hand or another OIDC app of the customer. The operator creates each one
	// as a confidential client, sets it back like the clients of the Suite apps, creates
	// it again with a new secret when it is deleted in Keycloak, and writes its connection
	// Secret <suite>-<clientId>-oidc. Removing an entry deletes the client and its Secret.
	// A client created by hand in the realm is never touched.
	// +optional
	// +listType=map
	// +listMapKey=clientId
	// +kubebuilder:validation:MaxItems=32
	ExtraClients []ExtraClient `json:"extraClients,omitempty"`
}

// ExtraClient is a confidential OpenID Connect client of the Suite realm, for an app that
// the Suite does not deploy.
// +kubebuilder:validation:XValidation:rule="!(self.clientId in ['docs', 'drive', 'messages', 'filescanner', 'grist']) && !self.clientId.startsWith('serviceaccount-')",message="clientId docs, drive, messages, filescanner, grist and serviceaccount-* are kept for the apps of the Suite"
type ExtraClient struct {
	// Client ID in the realm, unique in the Suite.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	ClientID string `json:"clientId"`

	// Name shown on the Keycloak pages. Defaults to the client ID.
	// +optional
	// +kubebuilder:validation:MaxLength=255
	DisplayName string `json:"displayName,omitempty"`

	// Root URL of the app, such as https://app.example.com. Its origin is the allowed web
	// origin of the client.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://[^/?#]+(/[^?#]*)?$`
	RootURL string `json:"rootUrl"`

	// Redirect URIs that Keycloak accepts after a sign-in, such as
	// https://app.example.com/oidc/callback; a final * matches any suffix.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^https://.+`
	// +listType=set
	RedirectURIs []string `json:"redirectUris"`

	// Redirect URIs that Keycloak accepts after a sign-out. Defaults to <rootUrl>/*.
	// +optional
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=2048
	// +kubebuilder:validation:items:Pattern=`^https://.+`
	// +listType=set
	PostLogoutRedirectURIs []string `json:"postLogoutRedirectUris,omitempty"`

	// URL that Keycloak calls with a logout token when a user signs out of any app of the
	// realm, so that the app ends its own session too (OpenID Connect back-channel
	// logout). None by default.
	// +optional
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://.+`
	BackchannelLogoutURL string `json:"backchannelLogoutUrl,omitempty"`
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

// ProConnectSpec is the ProConnect broker of the Suite realm. The operator does not configure it yet:
// a Suite in public-sector mode runs as a private realm, and the client Secret is not read.
type ProConnectSpec struct {
	// +kubebuilder:default=integration
	// +optional
	Environment ProConnectEnvironment `json:"environment,omitempty"`
	// Secret with the keys clientId and clientSecret. Not read yet: the operator does not
	// configure ProConnect. Changing the client ID once users have logged in will need the
	// annotation lasuite.startx.fr/allow-proconnect-client-change on the Suite.
	ClientSecretRef corev1.LocalObjectReference `json:"clientSecretRef"`
}

// ExternalOIDC is an OIDC provider other than Keycloak, run by the customer.
type ExternalOIDC struct {
	// +kubebuilder:validation:Pattern=`^https://.+`
	IssuerURL string `json:"issuerURL"`
}

// SuiteApps lists the apps of a Suite. Wave 1: Docs, Drive, Messages, FileScanner; then Grist.
type SuiteApps struct {
	// +optional
	Docs *SuiteApp `json:"docs,omitempty"`
	// +optional
	Drive *SuiteApp `json:"drive,omitempty"`
	// +optional
	Messages *SuiteMessagesApp `json:"messages,omitempty"`
	// +optional
	FileScanner *SuiteApp `json:"fileScanner,omitempty"`
	// +optional
	Grist *SuiteGristApp `json:"grist,omitempty"`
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

// SuiteGristApp enables Grist and tunes it. Its settings are the type of the Grist resource.
// +kubebuilder:validation:XValidation:rule="self.edition != 'full' || (has(self.fullEditionImage) && has(self.auth) && has(self.auth.activationKeySecretRef))",message="edition full needs fullEditionImage and auth.activationKeySecretRef"
// +kubebuilder:validation:XValidation:rule="self.edition == 'full' || (!has(self.fullEditionImage) && !(has(self.auth) && has(self.auth.activationKeySecretRef)))",message="fullEditionImage and auth.activationKeySecretRef are for edition full only"
type SuiteGristApp struct {
	SuiteApp `json:",inline"`

	GristSettings `json:",inline"`
}

// SuiteAppStatus summarises one app of a Suite.
type SuiteAppStatus struct {
	Name string `json:"name"`
	// +optional
	URL string `json:"url,omitempty"`
	// +optional
	ChartVersion string `json:"chartVersion,omitempty"`
	// Release is the suite release that the Suite last wrote on the app resource. The app
	// applies only a release that the status of its Suite names: status.version,
	// status.upgrade.to or this one, so that a release written by a user is never applied.
	// +optional
	Release string `json:"release,omitempty"`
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
	// ReleaseDigests holds the digest of the manifest of each suite release that the Suite uses
	// (status.version, the release it moves to, the release it wrote on each app), by version. A
	// release named by its version is resolved to its digest once, and the apps of the Suite fetch
	// that digest, never the tag again: what the upgrade gate looked at is what the apps apply,
	// and a tag that moves later changes nothing.
	// +optional
	ReleaseDigests map[string]string `json:"releaseDigests,omitempty"`
	// Upgrade is the upgrade under way once the gate let it start: the release the apps move
	// to, and the backup taken before. It is cleared when the upgrade is done, or when
	// spec.version changes. The operator decides from it, not from the apps, whether the gate
	// was passed: an app edited to a release does not pass it.
	// +optional
	Upgrade *SuiteUpgradeStatus `json:"upgrade,omitempty"`
	// Realm in use.
	// +optional
	Realm string `json:"realm,omitempty"`
	// Backup is where the operator made the object store of the backups of the PostgreSQL of the Suite write. It is the record of
	// the operator, in the status that a team cannot write: what it says about a prefix and about a key that was checked decides
	// what the operator does on the next pass.
	// +optional
	Backup *BackupRecord `json:"backup,omitempty"`
	// IdentityTransport is the transport to the Keycloak of the platform that the oidc Secrets of the apps of this Suite hold: http, or
	// https once they carry its URL and its CA. The platform closes the HTTP port of its Keycloak only when every Suite that uses it
	// says https.
	// +kubebuilder:validation:Enum=http;https
	// +optional
	IdentityTransport string `json:"identityTransport,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=name
	Apps []SuiteAppStatus `json:"apps,omitempty"`
	// CreatedApps holds, by app name, the UID of the app resource that this Suite manages: one that it created, or one that it
	// controls whose fields owned by the Suite all equal what the Suite computes. Only an app recorded here is Suite-managed:
	// its owned fields come from the Suite only. The operator alone writes it.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	CreatedApps map[string]types.UID `json:"createdApps,omitempty"`
	// ManagedIdentity is the record of the realms that the operator managed for this Suite (F20). The operator alone writes it, and
	// it acts on a realm, to revoke the clients of the Suite there or to delete it, only when this record names it, on the Keycloak
	// that the record names. A Suite made again under the same name starts with no record, and records again a realm that its
	// spec names and that is tagged with it, such as the realm that a former Suite of that name kept with Retain.
	// +optional
	ManagedIdentity *IdentityRecord `json:"managedIdentity,omitempty"`
}

// IdentityRecord is the record of the realms that the operator managed for a Suite, on one Keycloak.
type IdentityRecord struct {
	// PlatformUID is the UID of the SuitePlatform whose Keycloak holds the realms. A SuitePlatform made again under the same name
	// has another UID: the operator then touches none of these realms.
	PlatformUID types.UID `json:"platformUID"`
	// Endpoint names that Keycloak, whatever its transport: managed:<namespace>/<name> for the Keycloak that the operator runs, or
	// the URL of an external one. The operator touches none of these realms while the platform names another.
	// +kubebuilder:validation:MaxLength=2048
	Endpoint string `json:"endpoint"`
	// Realms are the realms that the operator managed for the Suite on that Keycloak.
	// +kubebuilder:validation:MaxItems=8
	// +listType=map
	// +listMapKey=name
	// +optional
	Realms []RecordedRealm `json:"realms,omitempty"`
	// IdentitySyncRevoked is set once the identity sync client of Messages that an operator before v0.12 made
	// (serviceaccount-messages) is gone from every realm that the Suite names or recorded, and its Secret with it (F28).
	// +optional
	IdentitySyncRevoked bool `json:"identitySyncRevoked,omitempty"`
}

// RecordedRealm is a realm that the operator managed for a Suite.
type RecordedRealm struct {
	// +kubebuilder:validation:MaxLength=255
	Name string `json:"name"`
	// FromSpec is set on a realm that the operator did not record while it managed it (a Suite that left the managed identity
	// before v0.12): its name comes from the spec, the clients of the Suite there are revoked, and the realm is never deleted.
	// +optional
	FromSpec bool `json:"fromSpec,omitempty"`
	// Revoked is set once the clients of the Suite in this realm are revoked, but the kept ones, as a new list of the clients of
	// the realm showed: the operator then calls Keycloak for this realm no more, until the Suite manages it again.
	// +optional
	Revoked bool `json:"revoked,omitempty"`
	// Verified is set on a realm that only the spec names (fromSpec) once Keycloak showed it tagged with this Suite exactly: the
	// operator then follows it as a recorded realm when the Suite is deleted (a refusal is an entry, an error is retried). It
	// never makes the operator delete that realm.
	// +optional
	Verified bool `json:"verified,omitempty"`
	// Kept are the clients of the Suite that the operator left in this realm, because the Secret that the Suite gives for that app
	// holds that very client and its secret. They are revoked when the Suite is deleted.
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=255
	// +optional
	Kept []string `json:"kept,omitempty"`
}

// SuiteUpgradeStatus is an upgrade that the gate let start (ADR-0021).
type SuiteUpgradeStatus struct {
	// To is the suite release that the apps move to.
	To string `json:"to"`
	// Backup is the CloudNativePG Backup that completed before the upgrade. Empty when the
	// Suite had no backup to take (no databases, or no backup settings).
	// +optional
	Backup string `json:"backup,omitempty"`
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
