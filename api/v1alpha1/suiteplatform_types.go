/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PlatformType selects how the suite is exposed.
// +kubebuilder:validation:Enum=auto;openshift;kubernetes
type PlatformType string

const (
	PlatformAuto       PlatformType = "auto"
	PlatformOpenShift  PlatformType = "openshift"
	PlatformKubernetes PlatformType = "kubernetes"
)

// SuitePlatformSpec is the shared layer of one environment.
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

	// S3-compatible services, as URLs such as https://s3.example.com or http://minio.storage.svc:9000, that the Suites of this
	// platform may use for the backups of their databases and for their external object storage. With the list, only these services
	// are allowed, AWS S3 included: list https://s3.amazonaws.com, which covers its regional hosts. The operator calls these services
	// itself, to check a bucket with the key of a Suite, so a team that names another service is refused and no request is made to
	// it. Unset, the backups go to AWS only, and the external object storage of a Suite must name a host with a domain, or a service of
	// the namespace of the Suite: a service of another namespace, such as an in-cluster store, must be listed. A team that names a
	// service that the list does not cover reads one text for any failure, never a host or a port. The addresses of the loopback, the link-local and the multicast ranges are never called. The backups of the Keycloak
	// database of the platform are written by the cluster admin and are not concerned.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:Pattern=`^https?://[^/\s]+/?$`
	// +optional
	AllowedS3Endpoints []string `json:"allowedS3Endpoints,omitempty"`

	// AllowedGristFullEditionImages are the images of the full edition of Grist that the Suites of this platform may run, written by the
	// cluster admin: an image by digest (name@sha256: and 64 hexadecimal characters), or a registry path that ends with a slash (a host and at least one path segment, and an image must
	// match it by whole path segments), in which an image by digest is allowed. The image receives the connection Secrets of the Suite (S3, OIDC) and the session secret, so a
	// team does not choose it alone. Unset or empty, the full edition is refused: the Suite
	// says so with a condition and never falls back to the community image or to another image. STARTX mirrors and signs the community
	// image only; what replaces a signature for an image on this list is the digest that the admin records here.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=400
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]*)+(@sha256:[0-9a-f]{64}|/)$`
	// +optional
	AllowedGristFullEditionImages []string `json:"allowedGristFullEditionImages,omitempty"`

	// AllowedNamespaces and NamespaceSelector say which namespaces may hold the Suites of this platform, in addition to
	// the enrolment of the namespace by the cluster admin. A namespace is allowed when it is named, or when it carries
	// every label of the selector. With neither set, the enrolment is the only rule.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	AllowedNamespaces []string `json:"allowedNamespaces,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxProperties=8
	NamespaceSelector map[string]string `json:"namespaceSelector,omitempty"`

	// AllowedDomains are the domains that the Suites of this platform may use: example.com, or *.example.com for a
	// subdomain of it. With none set, a Suite may use any domain and the platform reports PlatformOpen.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	AllowedDomains []string `json:"allowedDomains,omitempty"`
}

// ReleaseSource is where suite releases are pulled from, for a SuitePlatform
// and for an app resource.
type ReleaseSource struct {
	// +kubebuilder:default="oci://quay.io/startx_lsn/releases/suite"
	// +kubebuilder:validation:Pattern=`^oci://.+`
	// +optional
	Repository string `json:"repository,omitempty"`
	// PlainHTTP allows an OCI registry without TLS, such as the kind local registry.
	// +optional
	PlainHTTP bool `json:"plainHTTP,omitempty"`
}

// PlatformIdentity provides the Keycloak shared by the Suites of the platform.
type PlatformIdentity struct {
	// +optional
	Keycloak KeycloakSpec `json:"keycloak,omitempty"`
}

// KeycloakSpec is a managed or an external Keycloak.
// +kubebuilder:validation:XValidation:rule="self.managed || has(self.external)",message="external is required when managed is false"
// +kubebuilder:validation:XValidation:rule="!self.managed || !has(self.external)",message="external is only allowed when managed is false"
// +kubebuilder:validation:XValidation:rule="!self.managed || has(self.hostname)",message="hostname is required when managed is true"
// +kubebuilder:validation:XValidation:rule="self.managed || !has(self.database)",message="database is only allowed when managed is true"
type KeycloakSpec struct {
	// +kubebuilder:default=true
	// +optional
	Managed bool `json:"managed"`
	// The public host name of Keycloak: a DNS name, with no scheme, port, path or query, since the operator makes URLs of it.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	Hostname string `json:"hostname,omitempty"`
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	Instances int32 `json:"instances,omitempty"`
	// Database of the managed Keycloak. Defaults to a CNPG cluster that the operator
	// creates in the platform namespace.
	// +optional
	Database *KeycloakDatabase `json:"database,omitempty"`
	// +optional
	External *ExternalKeycloak `json:"external,omitempty"`
	// Addresses that the managed Keycloak trusts to send the X-Forwarded-For header, as CIDRs: the routers of the
	// cluster. Without it, the operator reads them from the cluster: the nodes and the machine network when the routers run on the
	// host network of the nodes, and the pod network too otherwise (a pod of a tenant can then send a client address that Keycloak
	// believes). When the cluster does not say, only 127.0.0.1/32 is trusted. The public address of the Keycloak and its URLs do
	// not depend on it: it only decides which client address is recorded in the brute-force detection and the logs. A range of
	// fewer than 8 bits is refused for IPv4 and fewer than 32 for IPv6; an IPv4 range written as IPv6 (::ffff:0:0/96) is refused.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=64
	// +kubebuilder:validation:items:XValidation:rule="isCIDR(self) && cidr(self).prefixLength() >= (cidr(self).ip().family() == 4 ? 8 : 32)",message="must be a CIDR of 8 bits or more for IPv4, and of 32 bits or more for IPv6 (an IPv4 range written as IPv6 is refused)"
	// +optional
	TrustedProxies []string `json:"trustedProxies,omitempty"`
}

// KeycloakDatabase is the PostgreSQL database of the managed Keycloak, in one of three
// modes: a CNPG cluster created by the operator (managed), a database and role in an
// existing CNPG cluster (cnpgClusterRef), or any PostgreSQL server (external).
// +kubebuilder:validation:XValidation:rule="!self.managed || (!has(self.cnpgClusterRef) && !has(self.external))",message="cnpgClusterRef and external are only allowed when managed is false"
// +kubebuilder:validation:XValidation:rule="self.managed || (has(self.cnpgClusterRef) != has(self.external))",message="exactly one of cnpgClusterRef or external is required when managed is false"
// +kubebuilder:validation:XValidation:rule="self.managed || (!has(self.provider) && !has(self.instances) && !has(self.storage) && !has(self.backup))",message="provider, instances, storage and backup only apply when managed is true"
type KeycloakDatabase struct {
	// Managed databases are CNPG clusters that the operator creates in the platform
	// namespace and deletes with the SuitePlatform.
	// +kubebuilder:default=true
	// +optional
	Managed bool `json:"managed"`

	// Provider of a managed database. Defaults to cnpg, the only provider.
	// +kubebuilder:validation:Enum=cnpg
	// +optional
	Provider string `json:"provider,omitempty"`

	// PostgreSQL instances of a managed database. Defaults to 1.
	// +kubebuilder:validation:Minimum=1
	// +optional
	Instances *int32 `json:"instances,omitempty"`

	// Storage of each instance of a managed database.
	// +optional
	Storage *DatabaseStorage `json:"storage,omitempty"`

	// Backups of a managed database to S3-compatible object storage.
	// +optional
	Backup *DatabaseBackup `json:"backup,omitempty"`

	// Existing CNPG cluster, in any namespace, that receives a role and a database for
	// Keycloak. No superuser is used.
	// +optional
	CNPGClusterRef *CNPGClusterReference `json:"cnpgClusterRef,omitempty"`

	// Any PostgreSQL server, with a database and credentials created by the customer.
	// +optional
	External *ExternalPostgreSQL `json:"external,omitempty"`
}

// DatabaseStorage sizes the volume of each instance of a database or a durable cache.
type DatabaseStorage struct {
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`
	// Storage class. Empty means the cluster default.
	// +optional
	StorageClassName string `json:"storageClassName,omitempty"`
}

// DatabaseBackup sends base backups and WAL archives to S3-compatible object storage.
type DatabaseBackup struct {
	// Destination: a bucket of its own, such as s3://bucket, with no path (see backup).
	// +kubebuilder:validation:Pattern=`^s3://.+`
	// +kubebuilder:validation:MaxLength=1024
	DestinationPath string `json:"destinationPath"`
	// Endpoint of an S3-compatible service other than AWS.
	// +kubebuilder:validation:Pattern=`^https?://.+`
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	EndpointURL string `json:"endpointURL,omitempty"`
	// Secret with the keys AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, in the namespace of
	// the database: the platform namespace for the Keycloak database, the namespace of the
	// Suite for the PostgreSQL of a Suite.
	CredentialsSecretRef corev1.LocalObjectReference `json:"credentialsSecretRef"`
	// How long backups are kept, such as 30d. Defaults to 30d.
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]*[dwm]$`
	// +kubebuilder:validation:MaxLength=16
	// +optional
	RetentionPolicy string `json:"retentionPolicy,omitempty"`
}

// RoleManagement says who declares the Keycloak role in an existing CNPG cluster.
// +kubebuilder:validation:Enum=Operator;Customer
type RoleManagement string

const (
	// RoleManagementOperator: the operator adds its role to the cluster, and removes it.
	RoleManagementOperator RoleManagement = "Operator"
	// RoleManagementCustomer: the customer declares the role in the cluster, for example
	// when a GitOps tool owns the cluster manifest. The operator never changes the cluster.
	RoleManagementCustomer RoleManagement = "Customer"
)

// CNPGClusterReference names an existing CNPG cluster.
type CNPGClusterReference struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Namespace of the cluster. Defaults to the platform namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`
	// Who declares the Keycloak role in the cluster spec.managed.roles. With Operator, the
	// operator adds only its own role and removes only that role. With Customer, the
	// SuitePlatform status gives the role to declare, and the operator waits for it.
	// +kubebuilder:default=Operator
	// +optional
	RoleManagement RoleManagement `json:"roleManagement,omitempty"`
}

// PostgreSQLSSLMode is the libpq sslmode of a connection.
// +kubebuilder:validation:Enum=disable;require;verify-ca;verify-full
type PostgreSQLSSLMode string

// ExternalPostgreSQL is a PostgreSQL server run by the customer.
// +kubebuilder:validation:XValidation:rule="!(self.sslMode in ['verify-ca', 'verify-full']) || has(self.caSecretRef)",message="caSecretRef is required with sslMode verify-ca or verify-full"
type ExternalPostgreSQL struct {
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host"`
	// +kubebuilder:default=5432
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port int32 `json:"port,omitempty"`
	// +kubebuilder:validation:MinLength=1
	Database string `json:"database"`
	// Secret in the platform namespace with the keys username and password.
	CredentialsSecretRef corev1.LocalObjectReference `json:"credentialsSecretRef"`
	// +kubebuilder:default=verify-full
	// +optional
	SSLMode PostgreSQLSSLMode `json:"sslMode,omitempty"`
	// Secret in the platform namespace with the key ca.crt: the CA that signed the server
	// certificate.
	// +optional
	CASecretRef *corev1.LocalObjectReference `json:"caSecretRef,omitempty"`
}

// RealmManagement says what the operator may do in an external Keycloak.
// +kubebuilder:validation:Enum=Managed;None
type RealmManagement string

const (
	// RealmManagementManaged: the operator manages realms, clients and mappers (not ProConnect yet)
	// through the Keycloak Admin API.
	RealmManagementManaged RealmManagement = "Managed"
	// RealmManagementNone: connection only. The operator never calls the Admin API; each
	// Suite supplies its realm and one client Secret per app.
	RealmManagementNone RealmManagement = "None"
)

// ExternalKeycloak is a Keycloak that the customer runs.
// +kubebuilder:validation:XValidation:rule="self.realmManagement == 'None' || has(self.adminSecretRef)",message="adminSecretRef is required when realmManagement is Managed"
// +kubebuilder:validation:XValidation:rule="self.realmManagement != 'None' || !has(self.adminSecretRef)",message="adminSecretRef is not allowed when realmManagement is None"
type ExternalKeycloak struct {
	// The URL of Keycloak, with no user information (user:password@): it is copied into the status of the Suites.
	// +kubebuilder:validation:Pattern=`^https?://[^/@?#]+([/?#].*)?$`
	// +kubebuilder:validation:MaxLength=2048
	URL string `json:"url"`
	// With Managed, the operator manages the realms of the Suites through the Admin API.
	// With None, it only connects the apps: each Suite supplies its realm and client
	// Secrets, and ProConnect brokering, the Messages identity sync and the repair of
	// deleted clients are unavailable.
	// +kubebuilder:default=Managed
	// +optional
	RealmManagement RealmManagement `json:"realmManagement,omitempty"`
	// Secret in the platform namespace with the admin credentials used to bootstrap the
	// lsn-operator client. Required with realmManagement Managed.
	// +optional
	AdminSecretRef *corev1.LocalObjectReference `json:"adminSecretRef,omitempty"`
	// Secret in the platform namespace with the key ca.crt, for a Keycloak whose
	// certificate is signed by a private CA.
	// +optional
	CASecretRef *corev1.LocalObjectReference `json:"caSecretRef,omitempty"`
}

// PlatformNetwork holds exposure settings.
type PlatformNetwork struct {
	// +optional
	TLS PlatformTLS `json:"tls,omitempty"`
	// +optional
	LoadBalancer *LoadBalancerSettings `json:"loadBalancer,omitempty"`
	// +optional
	Policies NetworkPolicies `json:"policies,omitempty"`
}

// NetworkPolicies are the NetworkPolicies that the operator applies to the Suites of the
// platform and to its Keycloak and OpenSearch: ingress only. They take effect only where
// the CNI of the cluster enforces NetworkPolicy.
type NetworkPolicies struct {
	// Apply the NetworkPolicies. Set false to remove them from every Suite of the
	// platform.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`
	// Labels of the namespace of the ingress controller, on Kubernetes. Without them the
	// public ports of the apps are open to every namespace. On OpenShift the router
	// namespace is found by its policy-group label.
	// +optional
	IngressNamespaceLabels map[string]string `json:"ingressNamespaceLabels,omitempty"`
	// Labels of the namespace of the monitoring stack, on Kubernetes. Without them no
	// monitoring traffic is let in. On OpenShift the monitoring namespaces are found by
	// their policy-group label.
	// +optional
	MonitoringNamespaceLabels map[string]string `json:"monitoringNamespaceLabels,omitempty"`
	// Namespace of the CloudNativePG operator. When it is named, the PostgreSQL pods of a Suite
	// let in (ports 5432 and 8000) the pods of the operator in that namespace only. Left empty,
	// they let in a pod with the label of the operator from any namespace, which any pod of the
	// cluster can claim, and the SuitePlatform shows the condition CloudNativePGNamespaceNotSet.
	// Typical values: openshift-operators (OLM on OpenShift), cnpg-system (the upstream manifest
	// and chart, OKD), default-cloudnativedb (the Argo CD path of lsn-socle).
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	CloudNativePGNamespace string `json:"cloudNativePGNamespace,omitempty"`
	// Namespace of the OpenSearch operator. When it is named, the pods of an OpenSearch cluster
	// let in (port 9200) the pods of the operator in that namespace only. Left empty, they let in
	// a pod with the label of the operator from any namespace.
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	OpenSearchOperatorNamespace string `json:"openSearchOperatorNamespace,omitempty"`
	// Apply the egress NetworkPolicy that lets every pod reach every destination except the
	// addresses of the cloud instance metadata services, in every Suite namespace and in the
	// platform namespace. The operator creates it only in a namespace that has no egress
	// NetworkPolicy that it does not own (the Suite or SuitePlatform shows the condition
	// EgressPolicyByAdmin), because policies add up and this one allows everything else. Set false
	// where it does not fit: a BaselineAdminNetworkPolicy or a CNI cluster-wide policy that restricts
	// egress is cancelled for the pods it selects, and on Cilium with the default
	// policy-cidr-match-mode the pods lose the API server (use policy-cidr-match-mode: nodes). Block
	// the metadata address at the cluster instead (IMDS hop limit of 1, AdminNetworkPolicy). Default true.
	// +kubebuilder:default=true
	// +optional
	EgressNoMetadata *bool `json:"egressNoMetadata,omitempty"`
}

// PoliciesEnabled says whether the operator applies its NetworkPolicies.
func (n NetworkPolicies) PoliciesEnabled() bool {
	return n.Enabled == nil || *n.Enabled
}

// EgressNoMetadataEnabled says whether the operator applies its egress policy that blocks the
// metadata addresses: the policies are on, and the switch is not set to false.
func (n NetworkPolicies) EgressNoMetadataEnabled() bool {
	return n.PoliciesEnabled() && (n.EgressNoMetadata == nil || *n.EgressNoMetadata)
}

// PlatformTLS selects the certificates. Empty means the router or ingress default.
type PlatformTLS struct {
	// cert-manager issuer for custom domains.
	// +optional
	IssuerRef *IssuerReference `json:"issuerRef,omitempty"`
	// Secret in the platform namespace with the key ca.crt: the CA of the certificates of
	// the apps, when it is private, such as a private cert-manager issuer or a custom
	// router certificate. A managed Keycloak trusts it for the back-channel logout calls
	// that it makes to the apps. On OpenShift the CA of the default router certificate is
	// trusted without it, and a public CA needs nothing. Only certificates are accepted,
	// and only ca.crt is read.
	// +optional
	TrustedCASecretRef *corev1.LocalObjectReference `json:"trustedCASecretRef,omitempty"`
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
	// LoadBalancer class. Not applied yet: the Messages chart has no value for it
	// (Supported=False on the Messages resources with inbound mail).
	// +optional
	Class string `json:"class,omitempty"`
	// Annotations of the LoadBalancer Services, such as
	// service.beta.kubernetes.io/aws-load-balancer-type: nlb on AWS, which keeps the
	// address of the client (a Classic ELB hides it from the spam filter).
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// SuitePlatformStatus is the observed state of a SuitePlatform.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.identityTransport) || has(self.identityTransport)",message="identityTransport is never removed once it is set"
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
	// KeycloakBackup is where the operator made the object store of the backups of the Keycloak database write. It is the record
	// of the operator, which a team cannot write.
	// +optional
	KeycloakBackup *BackupRecord `json:"keycloakBackup,omitempty"`
	// Transport that the operator and the apps use to reach a managed Keycloak inside the cluster: https once the Keycloak
	// answers over HTTPS with the certificate of its Service (its HTTP port is still open until every Suite that signs in
	// through it holds the URL and the CA of HTTPS), then httpsOnly once the HTTP port is closed. It only moves forward, and never
	// goes back or away: a failure of the certificate is reported, and the operator does not fall back to HTTP.
	// +kubebuilder:validation:Enum=http;https;httpsOnly
	// +kubebuilder:validation:XValidation:rule="oldSelf != 'httpsOnly' || self == 'httpsOnly'",message="the HTTP port of Keycloak is closed: the transport never goes back"
	// +kubebuilder:validation:XValidation:rule="oldSelf != 'https' || self == 'https' || self == 'httpsOnly'",message="the transport never goes back from https"
	// +optional
	IdentityTransport string `json:"identityTransport,omitempty"`
	// IdentityResiduals is what Suites left in the Keycloak of this platform, because the operator could not clean it up: deleted
	// Suites (Keycloak refused it, could not be reached while the namespace of the Suite went away, or the record of the Suite named
	// another Keycloak), and live Suites whose record names another Keycloak (RecordMismatch, EndpointChanged); only in realms that
	// their record names, or that a read of that very pass showed marked with their UID, never in a realm that only the spec of a
	// Suite names (identity.md): the newest first, at most 32. On the Keycloak that the platform names now, the cluster admin
	// revokes by hand the clients of an entry, then removes it (kubectl patch --subresource=status). An entry RecordMismatch or
	// EndpointChanged names realms recorded on another Keycloak: a residual for the owner of that Keycloak, nothing through a
	// former URL; once it is noted for that owner, remove the entry only, nothing in Keycloak (an entry EndpointChanged may be a
	// live Suite on the same Keycloak) (identity.md, Cleaning up by hand).
	// +kubebuilder:validation:MaxItems=32
	// +optional
	IdentityResiduals []IdentityResidual `json:"identityResiduals,omitempty"`
	// IdentityResidualsDropped counts the entries of identityResiduals that the operator dropped, oldest first, because the list
	// was full: the operator log has each one. It only grows until the cluster admin sets it back (removes it) once those clients
	// are handled; while it is above 0, the condition IdentityLeftovers says so.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000000000
	// +optional
	IdentityResidualsDropped int64 `json:"identityResidualsDropped,omitempty"`
	// IdentityStamping is where the operator stands in marking the realms of the Suites of this platform with the UID of their
	// Suite (the realm attribute lasuite.startx.fr/suite-uid). key names the Keycloak it holds for, since is when the marking began
	// on that Keycloak (the earliest of that time, of identityFirstStart and of the first start of every other SuitePlatform on that
	// Keycloak), and complete says that every realm that a Suite of the platform names was read again with its mark. Only the operator writes it, once per Keycloak, and never takes complete back; another Keycloak starts
	// again. The annotations lasuite.startx.fr/identity-stamping-since and lasuite.startx.fr/identity-stamps-complete mirror it
	// for a restore that drops the status (identity.md).
	// +optional
	IdentityStamping *IdentityStamping `json:"identityStamping,omitempty"`
	// IdentityFirstStart is when the first pass of an operator v0.12 on this platform began, whatever its Keycloak: the earliest of
	// that time and of the first start of every other SuitePlatform of the cluster, whatever its Keycloak, from a whole list that
	// shows this platform. Only the operator writes it, once, and never moves it, a change of Keycloak included: a Suite created
	// after it never takes a realm with no mark without the entry of the cluster admin. The annotation
	// lasuite.startx.fr/identity-first-start mirrors it; a value of that annotation later than now counts as absent (identity.md).
	// +optional
	IdentityFirstStart *metav1.Time `json:"identityFirstStart,omitempty"`
}

// IdentityStamping is the marking of the realms of the Suites of a platform with the UID of their Suite, on one Keycloak.
type IdentityStamping struct {
	// Key is the first 32 hexadecimal digits of the SHA-256 of the Keycloak key of the platform (the endpoint of the records).
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{32}$`
	Key string `json:"key"`
	// Since is when the operator began to mark the realms on that Keycloak. A realm with no mark is taken without the entry of
	// the cluster admin only by a Suite created more than 2 minutes before the earlier of it and identityFirstStart (the margin for
	// the clocks), and only until complete.
	Since metav1.Time `json:"since"`
	// Complete is true once every realm that a Suite of the platform names was read again with its mark, or shown as not the
	// Suite's to mark.
	// +optional
	Complete bool `json:"complete,omitempty"`
}

// IdentityResidual is what a deleted Suite left in a Keycloak.
type IdentityResidual struct {
	// Suite is the deleted Suite, as namespace/name.
	// +kubebuilder:validation:MaxLength=317
	Suite string `json:"suite"`
	// Realm is the realm where its clients are left.
	// +kubebuilder:validation:MaxLength=255
	Realm string `json:"realm"`
	// Reason is why: Forbidden, CannotVerify, Unreachable, RecordMismatch, EndpointChanged, RealmsNotManaged, NotEnrolled or
	// MarkingNotBegun.
	// +kubebuilder:validation:MaxLength=64
	Reason string `json:"reason"`
	// Time is when the Suite was released.
	Time metav1.Time `json:"time"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=lsp
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.namespace`
// +kubebuilder:printcolumn:name="Platform",type=string,JSONPath=`.status.detectedPlatform`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.conditions[?(@.type=="Available")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.identityTransport) || (has(self.status) && has(self.status.identityTransport))",message="status.identityTransport is never removed once it is set, not even with the whole status"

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
