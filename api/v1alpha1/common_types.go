/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types shared by every kind of the group (ADR-0004).
const (
	ConditionAvailable         = "Available"
	ConditionProgressing       = "Progressing"
	ConditionDegraded          = "Degraded"
	ConditionProviderAvailable = "ProviderAvailable"
	// ConditionPlatformOpen is True while a SuitePlatform sets no allowed domain: its Suites may use any domain.
	ConditionPlatformOpen    = "PlatformOpen"
	ConditionReleaseResolved = "ReleaseResolved"
	ConditionIdentityReady   = "IdentityReady"
	// ConditionInfrastructureReady: the components of a Suite are ready and their
	// connection Secrets are written.
	ConditionInfrastructureReady = "InfrastructureReady"
	// ConditionGristInfrastructureReady: the Valkey and the documents bucket of Grist are ready, and its connection Secrets are written. It holds
	// Grist only: a Suite that enables Grist on a running Suite keeps the other apps as they are, whatever this condition says (reason
	// BucketNotVersioned when the bucket is not versioned).
	ConditionGristInfrastructureReady = "GristInfrastructureReady"
	// ConditionSearchReady: the OpenSearch of the Messages of a Suite is ready and its
	// search connection Secret is written. Messages runs without search, so it does not
	// gate Available.
	ConditionSearchReady = "SearchReady"
	// ConditionAppsReady: every enabled app of a Suite has its app resource, and each is
	// Available (ADR-0017).
	ConditionAppsReady = "AppsReady"
	ConditionSupported = "Supported"
	// ConditionEgressPolicyByAdmin: True (a warning) when the namespace has an egress NetworkPolicy
	// that the operator does not own, so the operator did not apply its own egress policy, which
	// would allow again what that one forbids (N2-min of WP-0013). The block of the cloud metadata
	// address then relies on the policies of the administrator or on an AdminNetworkPolicy. Absent
	// otherwise. On a Suite, and on a SuitePlatform for its namespace.
	ConditionEgressPolicyByAdmin = "EgressPolicyByAdmin"
	// ConditionEgressPolicyApplied: False (a warning) while the operator wants its egress NetworkPolicy in a
	// namespace and could not apply it (an admission policy refuses it, or the API server fails): the
	// block of the cloud metadata address is NOT in force there. Absent when the policy is applied or
	// not wanted. On a Suite, and on a SuitePlatform for its namespace.
	ConditionEgressPolicyApplied = "EgressPolicyApplied"
	// ConditionCloudNativePGNamespaceNotSet: True (a warning) on a SuitePlatform that applies
	// NetworkPolicies and does not set spec.network.policies.cloudNativePGNamespace: N1 of WP-0013
	// is not in force for CloudNativePG, the PostgreSQL pods let in a pod labelled as the operator
	// from any namespace. Absent otherwise.
	ConditionCloudNativePGNamespaceNotSet = "CloudNativePGNamespaceNotSet"
	// ConditionDomainGuarded: whether the hostname of an app was checked against the allowedDomains of a platform
	// (ADR-0028). It is False, reason DomainNotGuarded, for an app in a namespace that has the tenant RoleBinding but
	// no label of enrolment, so no platform to ask: the hostname is accepted as it is. It is absent otherwise.
	ConditionDomainGuarded = "DomainGuarded"
	// ConditionValuesRestricted: whether the suite release limits the values that a user may set (ADR-0029). It is
	// False, reason NoValueAllowlist, when the release of the app carries no list and the user sets values: they are
	// all accepted, which a later release closes. It is True when the release has the list. It is absent while the
	// user sets no value.
	ConditionValuesRestricted = "ValuesRestricted"
	// ConditionBackupBucketShared: True (a warning) when the backups of a database go under a prefix of a bucket, as they
	// did before v0.11. The backups keep working; the bucket should be one of its own, since the key of the database can
	// list the names of every object in it. Absent otherwise.
	ConditionBackupBucketShared = "BackupBucketShared"
	// ConditionS3EndpointsOpen: True (a warning) on a SuitePlatform that lists no allowedS3Endpoints while a Suite of it uses an
	// external S3 service: the operator calls that service to check its buckets, and nothing limits where a team may point it, except
	// the addresses that are never called. Absent otherwise.
	ConditionS3EndpointsOpen = "S3EndpointsOpen"
	// ConditionBackupKeyUnverified: True (a warning) when the key of credentialsSecretRef does not open the bucket of the backups
	// of a database that runs, for instance after the Secret was changed (reason BackupKeyUnverified), or when the platform lists
	// the S3 services of its Suites and no longer lists the one of the backups (reason BackupEndpointNotAllowed). The database
	// keeps backing up as it did, and its object store is made again if it is lost; the key is asked again, and the condition goes
	// when it opens the bucket. Absent otherwise.
	ConditionBackupKeyUnverified = "BackupKeyUnverified"
	// ConditionBackupSettingsKept: True (a warning) when the backup settings of a database that runs cannot be read, for instance
	// a destination that does not start with s3://. The database keeps backing up with its last settings, which the edit did not
	// change. Absent otherwise.
	ConditionBackupSettingsKept = "BackupSettingsKept"
	// ConditionBackupStoreLost: True (a warning) when the object store of the backups of a database that runs is gone and the operator
	// cannot make it again from what it recorded, for instance because the record does not name the credentials that opened the
	// bucket. The database keeps running and its cluster is reconciled; the backups of the cluster need the object store. Giving
	// credentialsSecretRef a key that opens the bucket makes it again. Absent otherwise.
	ConditionBackupStoreLost = "BackupStoreLost"
	// ConditionKeycloakOverHTTP: True (a warning) on a SuitePlatform whose managed Keycloak is reached over HTTP inside the
	// cluster: tokens, client secrets and Admin API passwords cross the cluster network in clear text. Absent when it is
	// reached over HTTPS, and for a Keycloak that the customer runs. The real ProConnect provider is not connected while it
	// is True.
	ConditionKeycloakOverHTTP = "KeycloakOverHTTP"
	// ConditionKeycloakRouteAnswers: True once the Route of the managed Keycloak has answered for the public hostname, through the router,
	// with the issuer of Keycloak, in the life of this platform. The HTTP port is not closed before it, whatever the Suites say. Absent
	// before the first answer, and after a restore that strips the status: the answer is asked for again.
	ConditionKeycloakRouteAnswers = "KeycloakRouteAnswers"
	// ConditionHTTPCloseBlocked: True (a warning) on a SuitePlatform whose managed Keycloak serves HTTPS and still has its HTTP
	// port open, because a Suite that signs in through it has not yet moved its apps to HTTPS (its status says http, or nothing
	// while an older operator reconciled it). IdentityReady stays True. The message names the Suites. Absent otherwise.
	ConditionHTTPCloseBlocked = "HTTPCloseBlocked"
	// ConditionProConnectNotConfigured: True (a warning) on a Suite in public-sector mode: this version of the operator does not
	// configure ProConnect. With spec.identity.proconnect, the realm runs as a private one and the client Secret is not read; with
	// spec.identity.clients, ProConnect is configured by the customer in its own realm or provider. Nothing is refused. Absent
	// otherwise.
	ConditionProConnectNotConfigured = "ProConnectNotConfigured"
	// ConditionGristNotAvailable: True (a warning) on a Suite that enables Grist (spec.apps.grist) while this operator does not run
	// Grist: nothing is made for it, and nothing else is refused. Absent otherwise.
	ConditionGristNotAvailable = "GristNotAvailable"
	// ConditionIdentityLeftover: on a Suite, True (a warning) while a realm that the operator managed for it, and that it no
	// longer uses, still holds clients of the Suite that the operator has to revoke; False with ClientsKept once only the clients
	// that the team reuses are left. Absent when nothing is left. It never changes IdentityReady nor Available.
	ConditionIdentityLeftover = "IdentityLeftover"
	// ConditionIdentityLeftovers: on a SuitePlatform, True (a warning) while Suites of it still have clients in realms that they
	// left, or while status.identityResiduals lists what deleted Suites left. Absent otherwise.
	ConditionIdentityLeftovers = "IdentityLeftovers"
)

// Condition reasons. They are part of the API: users and tools match on them.
const (
	// ReasonBackupBucketUnreachable: the key of credentialsSecretRef does not open the bucket of the backups. It is the same text
	// whatever the cause: the bucket does not exist, the key is refused, it is in another region.
	ReasonBackupBucketUnreachable = "BackupBucketUnreachable"
	// ReasonBucketNotVersioned: the documents bucket of Grist is not versioned, or its versioning cannot be read with the keys of the
	// app. Grist is not started until it is.
	ReasonBucketNotVersioned = "BucketNotVersioned"
	// ReasonPlatformDefaultServiceRefused: Grist does not run on the PostgreSQL or the object storage that the platform gives to every Suite (an external service of the SuitePlatform that
	// the Suite does not replace in its own components), until the isolation per Suite is done (D5 slice 2): every Suite would get the same database, bucket and credentials.
	ReasonPlatformDefaultServiceRefused = "PlatformDefaultServiceRefused"
	// ReasonRouteAnswered: the Route of Keycloak answered through the router.
	ReasonRouteAnswered = "RouteAnswered"
	// ReasonBackupPrefix: the backups of a database are under a prefix of a bucket.
	ReasonBackupPrefix = "BackupPrefix"
	// ReasonBackupKeyUnverified: the key of a database that runs does not open its bucket (now).
	ReasonBackupKeyUnverified = "BackupKeyUnverified"
	// ReasonBackupEndpointNotAllowed: the platform lists the S3 services that its Suites may use, and the service of the backups of a
	// database that runs is not one of them any more.
	ReasonBackupEndpointNotAllowed = "BackupEndpointNotAllowed"
	// ReasonBackupSettingsKept: the backup settings of a database that runs cannot be read, and the last ones are kept.
	ReasonBackupSettingsKept = "BackupSettingsKept"
	// ReasonBackupStoreNotRestored: the object store of the backups is gone and is not made again until a key opens the bucket.
	ReasonBackupStoreNotRestored = "BackupStoreNotRestored"
	// ReasonNoAllowedS3Endpoints: a SuitePlatform lists no S3 service while a Suite of it uses an external one.
	ReasonNoAllowedS3Endpoints = "NoAllowedS3Endpoints"
	// ReasonKeycloakPlainHTTP: the managed Keycloak is reached over HTTP.
	ReasonKeycloakPlainHTTP = "KeycloakPlainHTTP"
	// ReasonSuitesNotMoved: Suites that sign in through the Keycloak of the platform have not moved their apps to HTTPS.
	ReasonSuitesNotMoved = "SuitesNotMoved"
	// ReasonAdminEgressPolicy: an egress NetworkPolicy that the operator does not own is in the namespace.
	ReasonAdminEgressPolicy = "AdminEgressPolicy"
	// ReasonFieldEmpty: a setting that restricts a policy is not set, so the policy stays open.
	ReasonFieldEmpty = "FieldEmpty"
	// ReasonApplyFailedStale: the operator could not bring an object up to date and a previous version of it is still in force.
	ReasonApplyFailedStale = "ApplyFailedStale"
	// ReasonNameTaken: a NetworkPolicy of the name that the operator wants is controlled by another object.
	ReasonNameTaken = "NameTaken"
	// ReasonDeleteFailed: an object that the operator no longer wants could not be deleted.
	ReasonDeleteFailed = "DeleteFailed"
	// ReasonEgressPolicyNotApplied is the reason of the Warning event for the condition EgressPolicyApplied.
	ReasonEgressPolicyNotApplied = "EgressPolicyNotApplied"
	// ReasonReconciled: the object is in its desired state.
	ReasonReconciled = "Reconciled"
	// ReasonReconciling: the operator is working towards the desired state.
	ReasonReconciling = "Reconciling"
	// LiveEqual, LiveRollingOut and LiveRefused are the values of the live state of an app (AppStatus.LiveState).
	LiveEqual      = "Equal"
	LiveRollingOut = "RollingOut"
	LiveRefused    = "Refused"
	// ReasonRollingOut: the operator changed the pod template of a workload of the app, and Pods of the revision before are still
	// running, inside the bound that the operator gives a rollout (the pods are not all the render yet; the app is not Available).
	ReasonRollingOut = "RollingOut"
	// ReasonDeleting: the object is being deleted.
	ReasonDeleting = "Deleting"
	// ReasonInUse: a SuitePlatform cannot be deleted while Suites reference it.
	ReasonInUse = "InUse"
	// ReasonNamespaceConflict: the platform namespace belongs to another SuitePlatform.
	ReasonNamespaceConflict = "NamespaceConflict"
	// ReasonNamespaceTerminating: the platform namespace is being deleted.
	ReasonNamespaceTerminating = "NamespaceTerminating"
	// ReasonDetectionFailed: the platform could not be detected.
	ReasonDetectionFailed = "DetectionFailed"
	// ReasonPlatformNotFound: the SuitePlatform named by platformRef does not exist.
	ReasonPlatformNotFound = "PlatformNotFound"
	// ReasonPlatformNotReady: the SuitePlatform exists but is not Available.
	ReasonPlatformNotReady = "PlatformNotReady"
	// ReasonProviderMissing: a managed component needs a provider whose API the cluster
	// does not serve, or that the operator does not implement yet. The message names it.
	ReasonProviderMissing = "ProviderMissing"
	// ReasonComponentNotReady: a managed component is being created or is not ready yet.
	ReasonComponentNotReady = "ComponentNotReady"
	// ReasonComponentCheckFailed: an external component failed its check: connection,
	// login, missing bucket or missing CORS rule. The message names the component and
	// the check; it never contains credentials.
	ReasonComponentCheckFailed = "ComponentCheckFailed"
	// ReasonDatabaseUnavailable: the Keycloak database is missing or not ready.
	ReasonDatabaseUnavailable = "DatabaseUnavailable"
	// ReasonDatabaseRoleConflict: another manager of the CNPG cluster keeps removing the
	// Keycloak role from the cluster spec. Keycloak keeps working, but CNPG no longer
	// manages its password or its deletion; declare the role in that manifest, or use
	// roleManagement Customer.
	ReasonDatabaseRoleConflict = "DatabaseRoleConflict"
	// ReasonDatabaseRoleMissing: with roleManagement Customer, the Keycloak role is not
	// declared in the CNPG cluster yet. The message gives the role to declare.
	ReasonDatabaseRoleMissing = "DatabaseRoleMissing"
	// ReasonConnectionOnly: identity works, but the operator does not manage the realm
	// (external Keycloak with realmManagement None, or an OIDC provider other than
	// Keycloak). The message lists the unavailable features.
	ReasonConnectionOnly = "ConnectionOnly"
	// ReasonClientsRequired: the Suite must supply clients for this platform.
	ReasonClientsRequired = "ClientsRequired"
	// ReasonClientsNotAllowed: the operator manages the realm, so it creates the clients;
	// remove clients from the Suite.
	ReasonClientsNotAllowed = "ClientsNotAllowed"
	// ReasonPlatformIdentityNotReady: the Suite uses the managed Keycloak of its
	// SuitePlatform, which is not ready yet.
	ReasonPlatformIdentityNotReady = "PlatformIdentityNotReady"
	// ReasonRealmConflict: the realm of the Suite exists in Keycloak but was not created by
	// the operator, which never adopts it.
	ReasonRealmConflict = "RealmConflict"
	// ReasonRealmReleased: the realm of the Suite is tagged with its namespace and name, but marked with the UID of another Suite
	// of that name, which kept it, or kept before v0.12: the operator takes it only with the entry of the cluster admin that the
	// message gives (decision I).
	ReasonRealmReleased = "RealmReleased"
	// ReasonRealmMarkingPending: the realm of the Suite carries no Suite UID, and the platform has not begun to mark the realms
	// of its Suites on its Keycloak yet: the Suite waits.
	ReasonRealmMarkingPending = "RealmMarkingPending"
	// ReasonRevocationPending: clients of a realm that the Suite left wait for the apps that use them to run on the Secrets that
	// the Suite gives now; the message names them.
	ReasonRevocationPending = "RevocationPending"
	// ReasonRevocationFailed: Keycloak did not revoke clients of a realm that the Suite left; the operator log has the error, and
	// the next pass tries again.
	ReasonRevocationFailed = "RevocationFailed"
	// ReasonCannotVerify: the operator cannot read a realm that the Suite left with its ownership attribute (Keycloak refuses it,
	// or gives it without its attributes): it revokes nothing there. The message says what to do by hand.
	ReasonCannotVerify = "CannotVerify"
	// ReasonRecordMismatch: the realms that the operator recorded for the Suite are on another Keycloak than the one of its
	// platform now (another SuitePlatform UID or endpoint): the operator touches none of them. The message says what to do.
	ReasonRecordMismatch = "RecordMismatch"
	// ReasonRealmsNotManaged: the platform no longer manages the realms (realmManagement None): the operator cannot revoke the
	// clients of the Suite in the realm that it left. The message says what to do by hand.
	ReasonRealmsNotManaged = "RealmsNotManaged"
	// ReasonClientsKept: only clients that the team reuses, through the Secrets that the Suite gives, are left in a realm that
	// the Suite left; they are revoked when the Suite is deleted.
	ReasonClientsKept = "ClientsKept"
	// ReasonLeftovers: on a SuitePlatform, Suites or deleted Suites left clients in realms of its Keycloak; the message names them.
	ReasonLeftovers = "Leftovers"
	// ReasonAppConflict: a resource with the name of an app of the Suite exists and was not
	// created by the Suite, which never adopts it (ADR-0017).
	ReasonAppConflict = "AppConflict"
	// ReasonSecretNotControlled: a Secret that the Suite writes or reads exists under its name and the Suite does not control
	// it, so the Suite does not use it; the message names the Secret. Nothing after it in the pass is applied.
	ReasonSecretNotControlled = "SecretNotControlled"
	// ReasonAppsNotReady: an app of the Suite is not Available yet; the message names it.
	ReasonAppsNotReady = "AppsNotReady"
	// ReasonRealmDrift: an object of the realm differs from what the operator declares in
	// a way it cannot repair by itself; the message says what to do.
	ReasonRealmDrift = "RealmDrift"
	// ReasonResolved: the suite release and the chart of the app were fetched and checked.
	ReasonResolved = "Resolved"
	// ReasonReleaseUnavailable: the suite release, or the chart it pins, cannot be fetched
	// or does not list the app.
	ReasonReleaseUnavailable = "ReleaseUnavailable"
	// ReasonDigestMismatch: spec.version pins a digest that is not the one recorded for the
	// same version. A published release never changes: publish a new version.
	ReasonDigestMismatch = "DigestMismatch"
	// ReasonReleaseDigestGone: the digest that the Suite recorded for a suite release is no longer in the
	// registry. The Suite keeps what it runs and does not take what the tag gives now: the cluster admin
	// removes the entry from status.releaseDigests to accept it.
	ReasonReleaseDigestGone = "ReleaseDigestGone"
	// ReasonRecordedDigestInvalid: the digest that the Suite recorded for a suite release is the manifest
	// of another release. The Suite keeps what it runs; the cluster admin removes the entry.
	ReasonRecordedDigestInvalid = "RecordedDigestInvalid"
	// ReasonReleaseRepositoryRefused: the release repository of an app that no Suite owns is not the default one, and the
	// operator was not told to accept it (--allowed-release-repositories).
	ReasonReleaseRepositoryRefused = "ReleaseRepositoryRefused"
	// ReasonDomainNotGuarded: the app is in a namespace without a platform (no label of enrolment), so its hostname is not
	// checked against any allowedDomains.
	ReasonDomainNotGuarded = "DomainNotGuarded"
	// ReasonProConnectNotConfigured: the Suite is in public-sector mode, and this version of the operator does not configure
	// ProConnect.
	ReasonProConnectNotConfigured = "ProConnectNotConfigured"
	// ReasonFeatureDisabled: the Suite asks for a feature that this operator does not run (Grist).
	ReasonFeatureDisabled = "FeatureDisabled"
	// ReasonNamespaceNotAllowed: the namespace of a Suite is not among the namespaces that its SuitePlatform allows.
	ReasonNamespaceNotAllowed = "NamespaceNotAllowed"
	// ReasonDomainNotAllowed: the domain of a Suite is not among the domains that its SuitePlatform allows.
	ReasonDomainNotAllowed = "DomainNotAllowed"
	// ReasonNamespaceNotEnrolled: the namespace of a Suite does not carry the label that the cluster admin
	// puts to give it to the SuitePlatform. Nothing is applied in it.
	ReasonNamespaceNotEnrolled = "NamespaceNotEnrolled"
	// ReasonNamespaceNotManaged: the operator has no right to write in the namespace (the cluster admin has not
	// bound its tenant role there), or the namespace of a platform does not exist. Nothing is applied in it.
	ReasonNamespaceNotManaged = "NamespaceNotManaged"
	// ReasonNamespaceRefused: the namespace belongs to the cluster (default, kube-*, openshift-*), where the
	// operator never writes.
	ReasonNamespaceRefused = "NamespaceRefused"
	// ReasonSignatureMissing: the suite release has no signature attached to it. The release workflow
	// signs every release it publishes, so this is a release that was published another way, or before
	// releases were signed from main.
	ReasonSignatureMissing = "SignatureMissing"
	// ReasonSignatureInvalid: the suite release has signatures, and none of them is a valid signature of
	// this release by the identity that the operator accepts.
	ReasonSignatureInvalid = "SignatureInvalid"
	// ReasonDowngradeRefused: the Suite asks for an older suite release than the one it runs.
	ReasonDowngradeRefused = "DowngradeRefused"
	// ReasonUpgradePathMissing: the suite release does not list the running one in its
	// upgradeFrom.
	ReasonUpgradePathMissing = "UpgradePathMissing"
	// ReasonUpgradeBackupPending: the Suite waits for the backup of its databases before it
	// upgrades its apps.
	ReasonUpgradeBackupPending = "UpgradeBackupPending"
	// ReasonUpgradeBackupFailed: the backup before an upgrade failed or did not end in time:
	// the Suite keeps the release it runs.
	ReasonUpgradeBackupFailed = "UpgradeBackupFailed"
	// ReasonUpgradeWithoutBackup: the upgrade goes on without a backup of the databases, which
	// have no backup settings.
	ReasonUpgradeWithoutBackup = "UpgradeWithoutBackup"
	// ReasonOperatorTooOld: the suite release needs a later operator than the running one.
	ReasonOperatorTooOld = "OperatorTooOld"
	// ReasonSupported: the app runs a combination the operator supports.
	ReasonSupported = "Supported"
	// ReasonChartOverride: spec.chart replaces the chart of the release.
	ReasonChartOverride = "ChartOverride"
	// ReasonValuesConflict: spec.values sets keys that the operator owns; they are ignored.
	ReasonValuesConflict = "ValuesConflict"
	// ReasonValueNotAllowed: the user values set keys that the suite release does not allow; they are ignored.
	ReasonValueNotAllowed = "ValueNotAllowed"
	// ReasonNoValueAllowlist: the suite release of the app carries no list of allowed values: every user value is
	// accepted.
	ReasonNoValueAllowlist = "NoValueAllowlist"
	// ReasonValueAllowlist: the user values were checked against the list of the suite release.
	ReasonValueAllowlist = "ValueAllowlist"
	// ReasonSuiteUnreadable: the Suite that owns an app cannot be read, so what the app takes from it (the defaults that Drive
	// gets for Messages) is not known; the reconcile tries again.
	ReasonSuiteUnreadable = "SuiteUnreadable"
	// ReasonNotApplied: the spec sets a field that the operator does not apply yet, such
	// as a LoadBalancer class that the chart has no value for.
	ReasonNotApplied = "NotApplied"
	// ReasonUnsupportedKind: the chart renders objects the operator does not apply.
	ReasonUnsupportedKind = "UnsupportedKind"
	// ReasonPolicyRefused: a rendered workload breaks the policy of the operator, such as a
	// privileged container or a hostPath volume (ADR-0023). Nothing of the app is applied.
	ReasonPolicyRefused = "PolicyRefused"
	// ReasonInvalidSpec: the spec cannot be applied, such as a missing hostname or a
	// component the release does not declare.
	ReasonInvalidSpec = "InvalidSpec"
	// ReasonConnectionMissing: a connection Secret, or a key it needs, is missing.
	ReasonConnectionMissing = "ConnectionMissing"
	// ReasonJobFailed: a Job of the apply failed; the apply stops at its phase.
	ReasonJobFailed = "JobFailed"
	// ReasonApplyFailed: the API server refused an object of the render.
	ReasonApplyFailed = "ApplyFailed"
)

// Labels set by the operator.
const (
	// LabelPlatform marks the namespace of a SuitePlatform with the platform name.
	LabelPlatform = "lasuite.startx.fr/platform"
	// LabelManagedBy is the standard label, set to ManagedByValue.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	// ManagedByValue is the value of LabelManagedBy on objects the operator manages.
	ManagedByValue = "lsn-operator"
	// LabelApp marks every object applied for an app with <kind>.<namespace>.<name> of the
	// app resource (ADR-0013). Prune only deletes objects that carry it.
	LabelApp = "lasuite.startx.fr/app"
	// AnnotationGeneratedFor, on a Secret of generated keys (<name>-generated) that its app does not control, names the UID of
	// the app resource that may take it: a restore from a backup, or the Secret that an app left behind (the salt key of
	// Messages). The operator then sets the app as its controller. Only someone who may write Secrets in the namespace sets it;
	// the roles of the teams grant no verb on Secrets.
	AnnotationGeneratedFor = "lasuite.startx.fr/generated-for"
	// AnnotationAdoptGenerated, on a Messages, names the UID of the Secret of generated keys that it may take: the second half
	// of the restore of its salt key, with AnnotationGeneratedFor on the Secret. Messages only: Docs, Drive and the file scanner
	// never take a Secret of generated keys that they do not control; delete it and new keys are generated.
	AnnotationAdoptGenerated = "lasuite.startx.fr/adopt-generated"
)

// DefaultReleaseRepository holds the suite releases when an app sets no release
// repository (ADR-0013).
const DefaultReleaseRepository = "oci://quay.io/startx_lsn/releases/suite"

// Finalizer set on SuitePlatform and Suite objects.
const Finalizer = "lasuite.startx.fr/finalizer"

// Placement says where pods run. It is inherited from the SuitePlatform, then
// the Suite, then the app, then the app component. Each field a level sets replaces the
// same field from the levels above it. Apps and app components use AppPlacement.
type Placement struct {
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
	// +optional
	// +listType=atomic
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`
}

// AppPlacement is the placement of an app or an app component. It has no
// affinity or topology spread constraints: those come from the Suite or the SuitePlatform,
// which keeps the CRDs small.
type AppPlacement struct {
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	// +listType=atomic
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`
}

// ComponentKind names an infrastructure component.
// +kubebuilder:validation:Enum=postgresql;valkey;opensearch;objectStorage
type ComponentKind string

const (
	ComponentPostgreSQL    ComponentKind = "postgresql"
	ComponentValkey        ComponentKind = "valkey"
	ComponentOpenSearch    ComponentKind = "opensearch"
	ComponentObjectStorage ComponentKind = "objectStorage"
)

// Component selects how an infrastructure component is provided. A SuitePlatform sets the
// defaults, and a Suite overrides them per kind, field by field: a field the Suite sets
// wins over the platform default.
// +kubebuilder:validation:XValidation:rule="self.managed || has(self.external)",message="external is required when managed is false"
// +kubebuilder:validation:XValidation:rule="!self.managed || !has(self.external)",message="external is only allowed when managed is false"
// +kubebuilder:validation:XValidation:rule="self.managed || (!has(self.instances) && !has(self.storage) && !has(self.resources))",message="instances, storage and resources are only allowed when managed is true"
// +kubebuilder:validation:XValidation:rule="!has(self.instances) || self.kind in ['postgresql', 'opensearch']",message="instances is only allowed for postgresql and opensearch"
// +kubebuilder:validation:XValidation:rule="self.kind != 'objectStorage' || (!has(self.storage) && !has(self.resources))",message="storage and resources are not allowed for objectStorage"
// +kubebuilder:validation:XValidation:rule="!has(self.external) || !has(self.external.sslMode) || self.kind == 'postgresql'",message="external.sslMode is only allowed for postgresql"
// +kubebuilder:validation:XValidation:rule="self.kind != 'postgresql' || !has(self.external) || has(self.external.caSecretRef) || (has(self.external.sslMode) && self.external.sslMode in ['require', 'disable'])",message="an external postgresql needs external.caSecretRef, unless external.sslMode is require or disable"
// +kubebuilder:validation:XValidation:rule="!has(self.external) || !has(self.external.caSecretRef) || self.kind == 'postgresql'",message="external.caSecretRef is only supported for postgresql"
// +kubebuilder:validation:XValidation:rule="!has(self.backup) || (self.kind == 'postgresql' && self.managed)",message="backup only applies to a managed postgresql"
type Component struct {
	Kind ComponentKind `json:"kind"`

	// Managed components are created by the operator through their provider. Otherwise
	// the customer provides the service and its connection settings in external.
	// +kubebuilder:default=true
	// +optional
	Managed bool `json:"managed"`

	// Provider of a managed component: cnpg (postgresql), builtin (valkey),
	// opensearch-operator (opensearch), obc or auto (objectStorage).
	// The operator checks that the provider's CRDs exist and reports ProviderAvailable.
	// +optional
	// +kubebuilder:validation:Enum=auto;cnpg;builtin;opensearch-operator;obc
	Provider string `json:"provider,omitempty"`

	// Dedicated asks for a component of its own instead of the shared one. Only
	// meaningful for opensearch, which is shared per SuitePlatform by default.
	// +optional
	Dedicated bool `json:"dedicated,omitempty"`

	// Instances of a managed PostgreSQL cluster, or nodes of a managed OpenSearch cluster.
	// Default 1. OpenSearch needs 3 nodes at least to stay available when one fails (a
	// quorum of its cluster managers).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=9
	// +optional
	Instances *int32 `json:"instances,omitempty"`

	// Volume of each instance of a managed component: PostgreSQL (default 10Gi), OpenSearch
	// (default 20Gi) or the durable Valkey (default 1Gi). The Valkey cache keeps no data.
	// +optional
	Storage *DatabaseStorage `json:"storage,omitempty"`

	// Compute resources of each instance of a managed component.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// Backups of a managed PostgreSQL to S3-compatible object storage, with the Barman Cloud
	// plugin of CloudNativePG, which the cluster provides together with cert-manager. The
	// destination names a bucket of the Suite alone, such as s3://bucket with no path: a path
	// is refused, and so is a bucket that the backups of another database already use. A Suite
	// that backed up under a prefix before v0.11 keeps it, and the condition BackupBucketShared
	// says so. The operator makes a backup before it upgrades the apps, and does not install
	// the plugin. Only for a managed postgresql.
	// +optional
	Backup *DatabaseBackup `json:"backup,omitempty"`

	// +optional
	External *ExternalComponent `json:"external,omitempty"`
}

// ExternalComponent holds the non-secret settings of a component provided by the customer.
type ExternalComponent struct {
	// Endpoint, as a URL or host:port.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Endpoint string `json:"endpoint"`

	// Settings that are not secret, such as region, TLS mode or bucket names.
	// +optional
	Settings map[string]string `json:"settings,omitempty"`

	// Secret in the same namespace as the object that refers to it, holding the credentials.
	CredentialsSecretRef corev1.LocalObjectReference `json:"credentialsSecretRef"`

	// TLS of the connections to an external PostgreSQL, as a libpq sslmode. Default
	// verify-full: the server certificate must be signed by the CA of caSecretRef and name
	// the endpoint host. Only for postgresql.
	// +optional
	SSLMode PostgreSQLSSLMode `json:"sslMode,omitempty"`

	// Secret with the key ca.crt: the CA that signed the server certificate, in the same
	// namespace as credentialsSecretRef. Only for postgresql, where it is required unless
	// sslMode is require or disable.
	// +optional
	CASecretRef *corev1.LocalObjectReference `json:"caSecretRef,omitempty"`
}

// ChartSource overrides the chart of an app. An app with an override reports
// Supported=False, reason ChartOverride.
type ChartSource struct {
	// Repository, oci:// or https://.
	// +kubebuilder:validation:Pattern=`^(oci|https?)://.+`
	Repository string `json:"repository"`
	// +optional
	Name string `json:"name,omitempty"`
	// +kubebuilder:validation:MinLength=1
	Version string `json:"version"`
	// PlainHTTP allows an OCI registry without TLS, such as the kind local registry.
	// +optional
	PlainHTTP bool `json:"plainHTTP,omitempty"`
}

// InventoryEntry is an object applied for an app.
type InventoryEntry struct {
	// +optional
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// AppComponent tunes one component of an app chart, such as backend or frontend.
type AppComponent struct {
	// +optional
	Placement *AppPlacement `json:"placement,omitempty"`
}

// AppConnections refers to the connection Secrets of an app, in the app namespace. The
// Suite writes them; an app resource used on its own refers to Secrets written by hand.
// Their keys do not depend on the app:
//   - database: host, port, dbname, username, password, and optionally sslmode (a libpq
//     sslmode) and ca.crt (the CA of the server certificate);
//   - cache and durableCache: url;
//   - objectStorage: endpoint, region, bucket, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY,
//     and optionally signatureVersion;
//   - oidc: issuer, clientId, clientSecret, and optionally internalIssuer.
type AppConnections struct {
	// +optional
	Database *corev1.LocalObjectReference `json:"database,omitempty"`
	// Database of the Docs collaboration server (yhub), same keys as database. Defaults to
	// the database <dbname>_yhub on the database server, with the database credentials,
	// which then need the CREATEDB privilege.
	// +optional
	CollaborationDatabase *corev1.LocalObjectReference `json:"collaborationDatabase,omitempty"`
	// +optional
	Cache *corev1.LocalObjectReference `json:"cache,omitempty"`
	// Durable Valkey: the Celery task queues of the app, and for Docs the live state of
	// its collaboration server (yhub). Defaults to cache, which loses the queued tasks
	// when it restarts if it keeps no data.
	// +optional
	DurableCache *corev1.LocalObjectReference `json:"durableCache,omitempty"`
	// +optional
	ObjectStorage *corev1.LocalObjectReference `json:"objectStorage,omitempty"`
	// +optional
	Search *corev1.LocalObjectReference `json:"search,omitempty"`
	// +optional
	OIDC *corev1.LocalObjectReference `json:"oidc,omitempty"`
	// URLs and keys of the other apps (Drive for Messages, FileScanner for Docs and Drive).
	// +optional
	Apps *corev1.LocalObjectReference `json:"apps,omitempty"`
}

// AppSettings are the fields shared by every app, in an app resource and in
// Suite.spec.apps.<app>.
type AppSettings struct {
	// Hostname of the app. Defaults to <app>.<Suite.spec.domain>.
	// +optional
	Hostname string `json:"hostname,omitempty"`

	// +optional
	Chart *ChartSource `json:"chart,omitempty"`

	// Values merged over the chart and release defaults. Keys owned by the operator win
	// and the app reports Supported=False, reason ValuesConflict.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	Values *apiextensionsv1.JSON `json:"values,omitempty"`

	// +optional
	Placement *AppPlacement `json:"placement,omitempty"`

	// Per chart component settings, keyed by the component name of the suite release.
	// +optional
	Components map[string]AppComponent `json:"components,omitempty"`
}

// AppSpec is the common spec of the app resources (Docs, Drive, Messages, FileScanner, Grist).
type AppSpec struct {
	AppSettings `json:",inline"`

	// Suite release whose chart, images and defaults the app uses. On an app that no Suite owns,
	// follow it with @sha256: and the digest of its manifest to pin the content. The app of a
	// Suite takes the release that its Suite gives it, as a version alone.
	// +kubebuilder:validation:Pattern=`^[0-9]{4}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(@sha256:[0-9a-f]{64})?$`
	Version string `json:"version"`

	// Where the suite release is found. Defaults to DefaultReleaseRepository. From v0.7
	// the Suite fills it from SuitePlatform.spec.releases.
	// +optional
	Release *ReleaseSource `json:"release,omitempty"`

	// +optional
	Connections AppConnections `json:"connections,omitempty"`

	// Values of the app from Suite.spec.apps.<app>.values, written by the Suite only.
	// spec.values, written by the user, override them; the values that the operator owns
	// override both.
	// +optional
	// +kubebuilder:pruning:PreserveUnknownFields
	SuiteValues *apiextensionsv1.JSON `json:"suiteValues,omitempty"`

	// Render for OpenShift (Routes) or Kubernetes (Ingresses). Set by the Suite from the
	// platform detection; always explicit.
	// +optional
	OpenShift *bool `json:"openshift,omitempty"`
}

// AppStatus is the common status of the app resources.
type AppStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// +optional
	URL string `json:"url,omitempty"`
	// +optional
	ChartVersion string `json:"chartVersion,omitempty"`
	// ReleaseVersion and ReleaseDigest name the suite release that the app applied last, and the
	// digest of its manifest. On an app that no Suite owns, a version given without a digest is
	// resolved once and then fetched by this digest, until spec.version changes.
	// +optional
	ReleaseVersion string `json:"releaseVersion,omitempty"`
	// +optional
	ReleaseDigest string `json:"releaseDigest,omitempty"`
	// Secret, in the namespace of the app, with the values of the last render in the key
	// values.yaml: the chart, release, Suite, user and operator values merged.
	// +optional
	ValuesSecret string `json:"valuesSecret,omitempty"`
	// OIDCSecretVersion is the version (resourceVersion) of the connection Secret of the sign-in that the last render read. The
	// Suite says that its apps use the URL and the CA of the Keycloak of the platform only when this is the version that it wrote.
	// +optional
	OIDCSecretVersion string `json:"oidcSecretVersion,omitempty"`
	// Objects applied by the last successful render. Prune compares the next render with
	// it.
	// +optional
	// +listType=atomic
	Inventory []InventoryEntry `json:"inventory,omitempty"`
	// RenderRecords holds, for each workload of the app whose Pods the operator checks as the cluster holds them (Kind/name),
	// the hash of the pod template of the operator's own render (never read back from the cluster) and the rollout window
	// that its last change opened. It is written before the apply that changes a template.
	// +optional
	RenderRecords map[string]RenderRecord `json:"renderRecords,omitempty"`
	// LiveState is the last verdict of the check of the pods as the cluster holds them: Equal (every pod is the render),
	// RollingOut or Refused. A change of a pod template opens a rollout window only when it was Equal.
	// +optional
	LiveState string `json:"liveState,omitempty"`
}

// RenderRecord is the operator's own change of the pod template of one workload.
type RenderRecord struct {
	// Hash is the SHA-256 of the pod template of the render.
	Hash string `json:"hash"`
	// WindowPending is true when the operator changed the template while the pods of the app were all the render: the
	// window starts when the apply of the change succeeds.
	// +optional
	WindowPending bool `json:"windowPending,omitempty"`
	// WindowStart is when the apply of the changed template succeeded, at the latest two minutes after the record. While
	// the window is pending it is the time of the record. Pods of the revision before are a rollout until a fixed bound
	// after it; it is cleared when the pods are all the render again.
	// +optional
	WindowStart *metav1.Time `json:"windowStart,omitempty"`
}

// DeletionPolicy says what happens to data when a Suite is deleted.
// +kubebuilder:validation:Enum=Retain;Delete
type DeletionPolicy string

const (
	DeletionPolicyRetain DeletionPolicy = "Retain"
	DeletionPolicyDelete DeletionPolicy = "Delete"
)

// BackupRecord is where the operator made the object store of the backups of a database write, and what it checked first.
type BackupRecord struct {
	// DestinationPath is the destination of the object store as the operator applied it: for a database that backed up under a
	// prefix before v0.11 it keeps the namespace and the name that were added then.
	DestinationPath string `json:"destinationPath"`
	// EndpointURL is the endpoint of the object store, empty for AWS.
	// +optional
	EndpointURL string `json:"endpointURL,omitempty"`
	// Prefixed is true when the database backs up under a prefix of a bucket, as it did before v0.11. The backups keep working; they
	// should move to a bucket of their own.
	// +optional
	Prefixed bool `json:"prefixed,omitempty"`
	// SecretVersion is the version of the Secret of the key with which the bucket was opened, for a database that has a bucket of its
	// own. The bucket is asked again when the destination, the endpoint or this version changes, and never otherwise.
	// +optional
	SecretVersion string `json:"secretVersion,omitempty"`
	// CredentialsSecretName is the Secret of the key with which the bucket was opened: an object store that is lost is made again
	// with it, and not with a Secret that was written to the settings since and was not checked.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	CredentialsSecretName string `json:"credentialsSecretName,omitempty"`
	// RetentionPolicy is how long the backups were kept, as the object store was made.
	// +kubebuilder:validation:MaxLength=16
	// +optional
	RetentionPolicy string `json:"retentionPolicy,omitempty"`
}
