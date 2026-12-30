/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// keycloakPoll is when to look at a Keycloak resource again while it is not ready: the
// operator does not watch it, since its API may not be served when the operator starts.
const keycloakPoll = 30 * time.Second

// keycloakRecheck is when a platform whose managed Keycloak works looks at it again.
// Nothing watches the Keycloak resource, its database, or the customer's CloudNativePG
// cluster that holds the Keycloak role, so a role removed by another tool, or a changed
// external database, is only seen at this recheck.
const keycloakRecheck = 3 * time.Minute

// +kubebuilder:rbac:groups=k8s.keycloak.org,resources=keycloaks,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=clusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=barmancloud.cnpg.io,resources=objectstores,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch;delete

// reconcileIdentity reconciles a managed Keycloak whose operator is installed: its
// managed database first, a CloudNativePG cluster in the platform namespace and the
// operator's Secret with the CA certificate of that cluster, then, once the database is
// ready, the Keycloak resource and its Route or Ingress. Starting Keycloak before its
// database leaves its pod crash-looping. It sets IdentityReady and returns a provider
// problem, for ProviderAvailable, and when to look again.
func (r *SuitePlatformReconciler) reconcileIdentity(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	kc := sp.Spec.Identity.Keycloak
	if !identity.ManagedDatabase(kc) {
		// The operator makes no backup of a database that it does not manage: no prefix to say, and no record.
		removeBackupConditions(&sp.Status.Conditions)
		sp.Status.KeycloakBackup = nil
	}
	if !identity.ManagedDatabase(kc) && kc.Database.External != nil {
		return r.reconcileExternalDatabase(ctx, sp)
	}
	if msg, retry, err := r.cnpgMissing(ctx, sp); msg != "" || err != nil {
		return msg, retry, err
	}
	if !identity.ManagedDatabase(kc) {
		return r.reconcileRefDatabase(ctx, sp)
	}

	cluster := identity.DatabaseCluster(sp, infra.Image(infra.EnvPostgreSQLImage, infra.PostgreSQLImage))
	msg, retry, recheck, err := r.reconcileDatabaseBackup(ctx, sp)
	if msg != "" || err != nil || retry > 0 {
		return msg, retry, err
	}
	if err := r.applyOwned(ctx, sp, cluster); err != nil {
		return "", 0, fmt.Errorf("apply the Keycloak database cluster: %w", err)
	}
	// Read back from the API server after the apply, not from the cache (S3 of the G1 audit of lsn-security).
	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.CNPGCluster)
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(cluster), observed); err != nil {
		return "", 0, err
	}
	if ok, why := infra.ClusterReady(observed, nil); !ok {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable,
			"the Keycloak database is not ready: "+why)
		return "", keycloakPoll, nil
	}
	if why, err := r.copyCA(ctx, sp, sp.Spec.Namespace, identity.DatabaseCASecretName(sp.Name)); err != nil || why != "" {
		if why != "" {
			setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, why)
			return "", keycloakPoll, nil
		}
		return "", 0, err
	}
	poll, err := r.reconcileKeycloak(ctx, sp, identity.ManagedConnection(sp))
	return "", sooner(poll, recheck), err
}

// withHash sets the hash of a database connection, from its credentials Secret and its
// trust Secret in the platform namespace, or tells which Secret it waits for.
func (r *SuitePlatformReconciler) withHash(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	db identity.DBConnection) (identity.DBConnection, string, error) {
	creds := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: db.CredentialsSecret}, creds)
	switch {
	case apierrors.IsNotFound(err) || err == nil && (len(creds.Data["username"]) == 0 || len(creds.Data["password"]) == 0):
		return db, fmt.Sprintf("waiting for the Keycloak database credentials (Secret %s/%s with username and password)",
			sp.Spec.Namespace, db.CredentialsSecret), nil
	case err != nil:
		return db, "", err
	}
	var ca []byte
	if db.TrustSecret != "" {
		trust := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: db.TrustSecret}, trust); err != nil {
			return db, "", err
		}
		ca = trust.Data[infra.KeyCACert]
	}
	key, err := r.hashKey(ctx, sp)
	if err != nil {
		return db, "", err
	}
	db.Hash = identity.DatabaseHash(key, db.URL, string(creds.Data["username"]), string(creds.Data["password"]), ca)
	return db, "", nil
}

// hashKey returns the key of the database hash of the platform, generated once in a
// Secret of the platform namespace owned by the SuitePlatform, read without cache so that
// the hash, and Keycloak, stay as they are across reconciles and restarts.
func (r *SuitePlatformReconciler) hashKey(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]byte, error) {
	s := &corev1.Secret{}
	err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.HashKeySecretName(sp.Name)}, s)
	switch {
	case err == nil && len(s.Data[identity.HashKeyKey]) > 0:
		return s.Data[identity.HashKeyKey], nil
	case err != nil && !apierrors.IsNotFound(err):
		return nil, err
	}
	key := infra.NewHashKey()
	if err := r.applyOwned(ctx, sp, toUnstructured(identity.HashKeySecret(sp, key))); err != nil {
		return nil, fmt.Errorf("apply the hash key of the Keycloak database: %w", err)
	}
	return key, nil
}

// copyCA copies only the ca.crt of a CloudNativePG CA Secret into the operator's trust
// Secret of the platform namespace, and tells what it waits for if it is not there.
func (r *SuitePlatformReconciler) copyCA(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	namespace, name string) (string, error) {
	ca := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, ca)
	if client.IgnoreNotFound(err) != nil {
		return "", err
	}
	if len(ca.Data[infra.KeyCACert]) == 0 {
		return fmt.Sprintf("waiting for the CA of the Keycloak database (Secret %s/%s)", namespace, name), nil
	}
	if err := r.applyOwned(ctx, sp, identity.DatabaseTrustSecret(sp, ca.Data[infra.KeyCACert])); err != nil {
		return "", fmt.Errorf("apply the CA Secret of the Keycloak database: %w", err)
	}
	return "", nil
}

// cnpgMissing checks CloudNativePG for the Keycloak database and sets IdentityReady to
// ProviderMissing while it is missing.
func (r *SuitePlatformReconciler) cnpgMissing(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	return r.databaseProviderMissing(ctx, sp, lasuitev1alpha1.ComponentPostgreSQL, infra.ProviderCNPG)
}

// databaseProviderMissing checks a provider that the Keycloak database needs, CloudNativePG
// or the Barman Cloud plugin of its backups, and says so in IdentityReady when it is not there.
func (r *SuitePlatformReconciler) databaseProviderMissing(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	kind lasuitev1alpha1.ComponentKind, provider string) (string, time.Duration, error) {
	msg, err := r.Providers.Missing(ctx, kind, provider)
	var retry time.Duration
	var pe *platform.PendingError
	switch {
	case errors.As(err, &pe):
		msg, retry = pe.Message, pe.RetryAfter
	case err != nil:
		return "", 0, err
	}
	if msg != "" {
		msg = "identity: Keycloak database: " + strings.TrimPrefix(msg, "postgresql: ")
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing, msg)
	}
	return msg, retry, nil
}

// reconcileKeycloak applies the Keycloak resource of a managed Keycloak and its Route or
// Ingress in the platform namespace, owned by the SuitePlatform, and sets IdentityReady
// from the readiness of the resource. It returns when to look again.
func (r *SuitePlatformReconciler) reconcileKeycloak(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	db identity.DBConnection) (time.Duration, error) {
	if db.Hash == "" {
		var why string
		var err error
		if db, why, err = r.withHash(ctx, sp, db); err != nil || why != "" {
			if why != "" {
				setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, why)
				return keycloakPoll, nil
			}
			return 0, err
		}
	}
	trust, why, err := r.ingressTrust(ctx, sp)
	if err != nil || why != "" {
		if why != "" {
			setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, why)
			return keycloakPoll, nil
		}
		return 0, err
	}
	// On OpenShift Keycloak serves HTTPS with the certificate of a Service of our own (ADR-0030).
	tls, serviceCA, waiting, err := r.keycloakTLS(ctx, sp)
	if err != nil {
		return 0, err
	}
	if waiting != "" {
		if identity.HTTPSRecorded(sp) || sp.Status.DetectedPlatform != lasuitev1alpha1.PlatformOpenShift {
			// HTTPS is recorded: Keycloak is not applied as it was before, and there is no way back. The platform waits.
			setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, waiting)
			return keycloakPoll, nil
		}
		// Before HTTPS is recorded, the resource goes on as it was, so that the other settings of the platform are not frozen while
		// OpenShift makes the certificate; it gets the certificate when it is there.
		tls, serviceCA = identity.KeycloakTLS{}, ""
	}
	kc := identity.Keycloak(sp, db, trust, tls)
	if sp.Spec.Network.Policies.PoliciesEnabled() {
		peers, err := r.keycloakPeers(ctx, sp)
		if err != nil {
			return 0, err
		}
		identity.SetNetworkPolicy(kc, peers, tls.Secret != "")
	}
	if err := r.applyOwned(ctx, sp, kc); err != nil {
		return 0, fmt.Errorf("apply the Keycloak resource: %w", err)
	}
	exposure := identity.Ingress(sp)
	if sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift {
		exposure = identity.Route(sp, serviceCA)
	}
	if err := r.applyOwned(ctx, sp, exposure); err != nil {
		return 0, fmt.Errorf("apply the Keycloak %s: %w", exposure.GetKind(), err)
	}

	// The apply wrote back the resource as the API server has it: the generation that closes the HTTP port, when this pass closed it.
	// The resource is read from the API server, not from the cache, which may still hold the generation before, Ready for it: the pods
	// it measures would be the ones that serve HTTP (G1 of the v0.11.0-rc.1 gate). keycloakRolledOut also refuses a resource older than
	// the apply, should a reader lag all the same.
	applied := kc.GetGeneration()
	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(kc.GroupVersionKind())
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(kc), observed); err != nil {
		return 0, err
	}
	ready, msg := identity.KeycloakReady(observed)
	rolledOut, notYet := r.keycloakClosed(ctx, sp, observed, applied)
	setTransportCondition(sp, rolledOut, notYet)
	if waiting != "" {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, waiting)
		return keycloakPoll, nil
	}
	if !ready {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, msg)
		return keycloakPoll, nil
	}
	return r.finishKeycloak(ctx, sp, observed, rolledOut, notYet, tls, serviceCA, trust.Bundle, msg)
}

// keycloakClosed tells whether the managed Keycloak no longer serves HTTP once its port is closed (httpsOnly), and otherwise why
// not, for the condition that waits on it: the Keycloak resource is Ready for the generation that the pass applied
// (keycloakRolledOut), and the StatefulSet that the Keycloak operator runs for it, of its name in the platform namespace, has rolled
// out pods with HTTP off (identity.KeycloakPodsServeNoHTTP). The StatefulSet is read with the APIReader: it is typed, and r.Get
// would read the cache, which may hold it from before the roll. Not found, Forbidden, any error: the pods are not known to be closed,
// and the condition stays, with the reason of the API server only.
func (r *SuitePlatformReconciler) keycloakClosed(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, observed *unstructured.Unstructured,
	applied int64) (bool, string) {
	if !identity.OverHTTPS(sp) {
		return false, ""
	}
	if !keycloakRolledOut(observed, applied) {
		return false, fmt.Sprintf("the Keycloak resource %s is not reported Ready for its generation %d yet", observed.GetName(), observed.GetGeneration())
	}
	sts := &appsv1.StatefulSet{}
	if err := r.reader().Get(ctx, client.ObjectKey{Namespace: observed.GetNamespace(), Name: observed.GetName()}, sts); err != nil {
		return false, fmt.Sprintf("the StatefulSet %s cannot be read (%s)", observed.GetName(), apierrors.ReasonForError(err))
	}
	return identity.KeycloakPodsServeNoHTTP(observed, sts)
}

// keycloakRolledOut tells whether the pods of the Keycloak resource have rolled out for the generation that the pass applied, at least:
// observed is not older than the apply, and its Ready condition is of its own generation (identity.KeycloakRolledOut).
func keycloakRolledOut(observed *unstructured.Unstructured, applied int64) bool {
	return observed.GetGeneration() >= applied && identity.KeycloakRolledOut(observed)
}

// finishKeycloak bootstraps the operator's client on a Keycloak that is ready, records HTTPS when it works, and sets IdentityReady.
func (r *SuitePlatformReconciler) finishKeycloak(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, observed *unstructured.Unstructured,
	rolledOut bool, notYet string, tls identity.KeycloakTLS, serviceCA string, routerCA []byte, msg string) (time.Duration, error) {
	target := managedTarget(sp, observed)
	if tls.Secret != "" {
		// Over HTTPS to the Service of the certificate, trusting only the CA of OpenShift for its Services. While the platform has
		// not recorded HTTPS, this is the try: when the client works over HTTPS, the transport is recorded and never goes back.
		target.config = keycloak.Config{URL: identity.TLSURL(sp), CA: []byte(serviceCA), OnlyCA: true}
	}
	why, note, err := r.bootstrapOperatorClient(ctx, sp, target)
	switch {
	case err != nil:
		return 0, err
	case why != "":
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, why)
		return keycloakPoll, nil
	}
	// The realms are marked with the config that has just worked (decision I).
	stamped := r.stampAfterBootstrap(ctx, sp, target.config)
	poll := keycloakRecheck
	switch {
	case tls.Secret != "" && !identity.HTTPSRecorded(sp):
		// Keycloak answers over HTTPS inside the cluster, but the way that users and apps will take, through the Route, is not proven
		// by that: the Route must answer for the public hostname, through the router, with the issuer of Keycloak. Then HTTPS is
		// recorded, and the Suites move. An admitted Route proves nothing on an upgrade, where the Route of v0.10 is already admitted.
		poll = keycloakPoll
		if why := r.routeAnswers(ctx, sp, serviceCA, routerCA); why != "" {
			note = joinNotes(note, "waiting for the Route of Keycloak to answer through the router before the URLs move to HTTPS: "+why)
		} else {
			sp.Status.IdentityTransport = identity.TransportHTTPS
			setRouteAnswers(sp)
		}
	case tls.Secret != "" && !tls.HTTPOff:
		// HTTPS is recorded, and HTTP stays open until every Suite that may use it has moved (HTTPCloseBlocked names them), and until the
		// Route has answered in the life of this platform: a transport that was found again from the Suites (a restore) was recorded by
		// a platform that no longer has its proof.
		poll = keycloakPoll
		if !routeAnswers(sp) {
			if why := r.routeAnswers(ctx, sp, serviceCA, routerCA); why != "" {
				note = joinNotes(note, "waiting for the Route of Keycloak to answer through the router before its HTTP port is closed: "+why)
			} else {
				setRouteAnswers(sp)
			}
		}
		note = joinNotes(note, "HTTP stays open until the Suites that sign in through this Keycloak use the URL and the CA of HTTPS")
	}
	if tls.Note != "" {
		note = joinNotes(note, tls.Note)
	}
	if identity.OverHTTPS(sp) && !rolledOut {
		poll = keycloakPoll // the pods have not all rolled out: look again soon
	}
	setTransportCondition(sp, rolledOut, notYet)
	setIdentity(sp, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
		msg+"; the lsn-operator client works"+withNote(note))
	if !stamped {
		poll = sooner(poll, stampingRetry)
	}
	return poll, nil
}

// routeAnswersMessage is the message of the condition KeycloakRouteAnswers: it names the host that answered.
func routeAnswersMessage(sp *lasuitev1alpha1.SuitePlatform) string {
	return "https://" + sp.Spec.Identity.Keycloak.Hostname + " answered through the router with the issuer of Keycloak"
}

// routeAnswers tells whether the Route of Keycloak has answered through the router in the life of this platform, at the host that it has
// now: the proof of another host (spec.identity.keycloak.hostname was changed) proves nothing of this one. The whole message is compared.
func routeAnswers(sp *lasuitev1alpha1.SuitePlatform) bool {
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)
	return c != nil && c.Status == metav1.ConditionTrue && c.Message == routeAnswersMessage(sp)
}

// setRouteAnswers records that the Route has answered.
func setRouteAnswers(sp *lasuitev1alpha1.SuitePlatform) {
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionKeycloakRouteAnswers,
		Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonRouteAnswered,
		Message: routeAnswersMessage(sp)})
}

// setIdentity sets the IdentityReady condition of a platform.
func setIdentity(sp *lasuitev1alpha1.SuitePlatform, status metav1.ConditionStatus, reason, msg string) {
	// Bounded: the message may hold a text of an answer, and every Suite of the platform copies it (S9 of lsn-main's review of
	// 2cfb85af).
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: status, ObservedGeneration: sp.Generation, Reason: reason, Message: capCondition(msg)})
}

// applyOwned applies obj with server-side apply, owned by the SuitePlatform, so that the
// garbage collector deletes it with the platform.
func (r *SuitePlatformReconciler) applyOwned(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	obj *unstructured.Unstructured) error {
	if err := controllerutil.SetControllerReference(sp, obj, r.Scheme); err != nil {
		return err
	}
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// The ConfigMap where OpenShift publishes the CA of the default router certificate, for
// the clients in the cluster.
const (
	routerCANamespace = "openshift-config-managed"
	routerCAConfigMap = "default-ingress-cert"
	routerCAKey       = "ca-bundle.crt"
)

// ingressTrust writes the CA bundle that a managed Keycloak trusts for its back-channel
// logout calls to the apps (ADR-0022): on OpenShift the CA of the default router
// certificate, and the ca.crt of network.tls.trustedCASecretRef. Only certificates are
// copied; a bundle with anything else is refused. It returns the truststore, or why it
// cannot be written yet.
func (r *SuitePlatformReconciler) ingressTrust(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (identity.IngressTrust, string, error) {
	var bundle []byte
	if sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift {
		cm := &corev1.ConfigMap{}
		err := r.reader().Get(ctx, client.ObjectKey{Namespace: routerCANamespace, Name: routerCAConfigMap}, cm)
		switch {
		case apierrors.IsNotFound(err):
		case err != nil:
			return identity.IngressTrust{}, "", err
		case cm.Data[routerCAKey] != "":
			certs, err := infra.CertificatesOnly([]byte(cm.Data[routerCAKey]))
			if err != nil {
				return identity.IngressTrust{}, fmt.Sprintf("the router CA of ConfigMap %s/%s is refused: %v",
					routerCANamespace, routerCAConfigMap, err), nil
			}
			bundle = append(bundle, certs...)
		}
	}
	if ref := sp.Spec.Network.TLS.TrustedCASecretRef; ref != nil {
		s := &corev1.Secret{}
		err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: ref.Name}, s)
		switch {
		case apierrors.IsNotFound(err):
			return identity.IngressTrust{}, fmt.Sprintf("waiting for the Secret %s/%s of network.tls.trustedCASecretRef, "+
				"with ca.crt", sp.Spec.Namespace, ref.Name), nil
		case err != nil:
			return identity.IngressTrust{}, "", err
		}
		certs, err := infra.CertificatesOnly(s.Data[infra.KeyCACert])
		if err != nil {
			return identity.IngressTrust{}, fmt.Sprintf("the ca.crt of Secret %s/%s (network.tls.trustedCASecretRef) "+
				"is refused: %v", sp.Spec.Namespace, ref.Name, err), nil
		}
		bundle = append(bundle, certs...)
	}
	if len(bundle) == 0 {
		return identity.IngressTrust{}, "", nil
	}
	secret := &corev1.Secret{
		TypeMeta: secretTypeMeta,
		ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: identity.IngressTrustSecretName(sp.Name),
			Labels: identity.Labels(sp.Name)},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{infra.KeyCACert: bundle},
	}
	if err := r.applyOwned(ctx, sp, toUnstructured(secret)); err != nil {
		return identity.IngressTrust{}, "", fmt.Errorf("apply the CA Secret of the apps: %w", err)
	}
	sum := sha256.Sum256(bundle)
	return identity.IngressTrust{Secret: secret.Name, Hash: hex.EncodeToString(sum[:16]), Bundle: bundle}, "", nil
}

// keycloakPeers are the sources that may reach the HTTP port of the managed Keycloak
// (ADR-0019), as unstructured NetworkPolicyPeer maps for the Keycloak resource.
func (r *SuitePlatformReconciler) keycloakPeers(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]any, error) {
	suites, err := suitesOf(ctx, r.Client, sp.Name)
	if err != nil {
		return nil, err
	}
	namespaces := make([]string, 0, len(suites))
	for _, s := range suites {
		ns, _, _ := strings.Cut(s, "/")
		namespaces = append(namespaces, ns)
	}
	typed := infra.KeycloakPolicyPeers(infra.KeycloakPolicyParams{
		OpenShift:              sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift,
		IngressNamespaceLabels: sp.Spec.Network.Policies.IngressNamespaceLabels,
		OperatorNamespace:      os.Getenv(EnvOperatorNamespace),
		SuiteNamespaces:        namespaces,
	})
	peers := make([]any, 0, len(typed))
	for i := range typed {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&typed[i])
		if err != nil {
			return nil, err
		}
		peers = append(peers, m)
	}
	return peers, nil
}

// reconcileDatabaseBackup applies the object store of the backups of the managed Keycloak
// database when it has backup settings, and removes it when it has none (ADR-0021). With
// settings, the Barman Cloud plugin and the credentials Secret, in the platform namespace,
// must be there before the cluster is applied: a cluster applied without its backups would
// stop archiving its WAL. It returns a provider problem, for ProviderAvailable, and when to
// look again; IdentityReady says what it waits for. The third result is when to ask again about a key that does not open its bucket,
// while the database runs: it stops nothing.
func (r *SuitePlatformReconciler) reconcileDatabaseBackup(ctx context.Context,
	sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, time.Duration, error) {
	cluster := identity.DatabaseClusterName(sp.Name)
	var backup *lasuitev1alpha1.DatabaseBackup
	if db := sp.Spec.Identity.Keycloak.Database; db != nil {
		backup = db.Backup
	}
	if backup == nil {
		removeBackupConditions(&sp.Status.Conditions)
		sp.Status.KeycloakBackup = nil
		// Only an object store that this platform made.
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: infra.BackupStoreName(cluster)}, store)
		switch {
		case apierrors.IsNotFound(err) || meta.IsNoMatchError(err) || err == nil && !metav1.IsControlledBy(store, sp):
			return "", 0, 0, nil
		case err != nil:
			return "", 0, 0, fmt.Errorf("read the object store of the Keycloak database backups: %w", err)
		}
		if err := r.Delete(ctx, store); err != nil && !apierrors.IsNotFound(err) {
			return "", 0, 0, fmt.Errorf("delete the object store of the Keycloak database backups: %w", err)
		}
		return "", 0, 0, nil
	}
	// The key is read once: the bucket is opened with the very Secret whose version is recorded.
	secret := &corev1.Secret{}
	err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: backup.CredentialsSecretRef.Name}, secret)
	if err != nil && !apierrors.IsNotFound(err) {
		return "", 0, 0, err
	}
	keys := err == nil && len(secret.Data[infra.KeyAccessKeyID]) > 0 && len(secret.Data[infra.KeySecretAccessKey]) > 0
	version := ""
	if keys {
		version = secret.ResourceVersion
	}
	// A bucket of its own (D5); the old path has the platform name, for a platform that already backs up under a prefix. This comes
	// before the checks of the plugin and of the credentials, so that the condition is right whatever else is missing.
	place, err := placeBackup(ctx, r.reader(), placeInput{Owner: sp, StoreNamespace: sp.Spec.Namespace,
		StoreName: infra.BackupStoreName(cluster), ClusterName: cluster, Record: sp.Status.KeycloakBackup, Backup: *backup,
		LegacySuffix: sp.Name, SecretVersion: version, Reach: bucketReach(r.S3Inspect, secret, *backup)})
	if err != nil {
		return "", 0, 0, err
	}
	setBackupConditions(&sp.Status.Conditions, sp.Generation, place)
	// A database that runs gets a lost object store back from its record, whatever is decided about the settings that are written now.
	if place.restore != nil {
		store := infra.BackupObjectStore(sp.Spec.Namespace, cluster, identity.Labels(sp.Name), *place.restore, "")
		if err := r.applyOwned(ctx, sp, store); err != nil {
			return "", 0, 0, fmt.Errorf("apply the object store of the Keycloak database backups again: %w", err)
		}
	}
	switch {
	case place.refusal != "":
		reason := lasuitev1alpha1.ReasonDatabaseUnavailable
		if place.unreachable {
			reason = lasuitev1alpha1.ReasonBackupBucketUnreachable
		}
		setIdentity(sp, metav1.ConditionFalse, reason, "the backups of the Keycloak database: "+place.refusal)
		return "", sooner(keycloakPoll, place.retry), 0, nil
	case place.waiting != "":
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, "the backups of the Keycloak database: "+place.waiting)
		return "", sooner(keycloakPoll, place.retry), 0, nil
	}
	if msg, retry, err := r.databaseProviderMissing(ctx, sp, platform.KindBackup, infra.ProviderBarmanCloud); msg != "" || err != nil {
		return msg, retry, 0, err
	}
	if !keys {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, fmt.Sprintf(
			"waiting for the backup credentials of the Keycloak database (Secret %s/%s with %s and %s)",
			sp.Spec.Namespace, backup.CredentialsSecretRef.Name, infra.KeyAccessKeyID, infra.KeySecretAccessKey))
		return "", keycloakPoll, 0, nil
	}
	if place.keep {
		return "", 0, place.retry, nil
	}
	store := infra.BackupObjectStore(sp.Spec.Namespace, cluster, identity.Labels(sp.Name), *backup, place.suffix)
	if err := r.applyOwned(ctx, sp, store); err != nil {
		return "", 0, 0, fmt.Errorf("apply the object store of the Keycloak database backups: %w", err)
	}
	sp.Status.KeycloakBackup = &place.record
	return "", 0, 0, nil
}

// setTransportCondition says, in a Warning condition that does not change Available, that the managed Keycloak can still be reached
// over HTTP inside the cluster: it is so outside OpenShift until D1-k8s, and on OpenShift until its HTTP port is closed, which is
// recorded as httpsOnly. It is removed once the port is closed and the pods have rolled out (rolledOut: the resource, read from the API
// server after the apply, is ready for its current generation, keycloakRolledOut), since the HTTP port is closed in the resource first, and open on the pods
// until they have rolled. It is never set for a Keycloak that the customer runs.
// notYet says why the pods are not known to be closed, in the message of the condition: names and reasons only, never a value.
func setTransportCondition(sp *lasuitev1alpha1.SuitePlatform, rolledOut bool, notYet string) {
	if identity.OverHTTPS(sp) {
		if !rolledOut {
			// The port is closed in the resource, and the pods of the generation before may still serve it: the condition stays, on the
			// effect (the pods that have rolled) and not on the intent (the apply that was accepted).
			if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP); c != nil {
				c.Message = "the HTTP port of Keycloak is closed in its resource, and its pods have not all rolled out yet: it can still be " +
					"reached over HTTP until they have (closing)"
				if notYet != "" {
					c.Message += ": " + notYet
				}
			}
			return
		}
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		return
	}
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionKeycloakOverHTTP,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonKeycloakPlainHTTP, ObservedGeneration: sp.Generation,
		Message: "the managed Keycloak can be reached over HTTP inside the cluster: tokens and client secrets can cross the cluster " +
			"network in clear text. On OpenShift it moves to HTTPS by itself, and its HTTP port is closed once no Suite uses it " +
			"(HTTPCloseBlocked says which); on Kubernetes it is planned for v0.12. The real ProConnect provider is not connected " +
			"while this is so."})
}
