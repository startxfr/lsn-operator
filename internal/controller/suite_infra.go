/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// Requeue delays of the infrastructure: while a component is not ready, and once every
// component is ready (external components are checked again).
const (
	infraWaitDelay   = 15 * time.Second
	infraResyncDelay = 10 * time.Minute
)

// infraStatus collects the problems of the components of a Suite. The reason of the
// condition is the most serious one: a missing provider, then a failed check, then a
// component that is not ready yet.
type infraStatus struct {
	providerMissing, checkFailed, notReady []string
}

func (st *infraStatus) ready() bool {
	return len(st.providerMissing)+len(st.checkFailed)+len(st.notReady) == 0
}

// condition returns InfrastructureReady for the problems found.
func (st *infraStatus) condition(generation int64) metav1.Condition {
	c := metav1.Condition{Type: lasuitev1alpha1.ConditionInfrastructureReady, ObservedGeneration: generation,
		Status: metav1.ConditionFalse}
	all := append(append(append([]string{}, st.providerMissing...), st.checkFailed...), st.notReady...)
	switch {
	case len(st.providerMissing) > 0:
		c.Reason = lasuitev1alpha1.ReasonProviderMissing
	case len(st.checkFailed) > 0:
		c.Reason = lasuitev1alpha1.ReasonComponentCheckFailed
	case len(st.notReady) > 0:
		c.Reason = lasuitev1alpha1.ReasonComponentNotReady
	default:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
			"the components are ready and the connection Secrets are written"
		return c
	}
	c.Message = strings.Join(all, "; ")
	return c
}

// reconcileInfra provides the components that the enabled apps need and writes their
// connection Secrets (ADR-0005, ADR-0015).
func (r *SuiteReconciler) reconcileInfra(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, providerProblems map[lasuitev1alpha1.ComponentKind]string) (time.Duration, error) {
	comps := infra.Effective(sp.Spec.Components, s.Spec.Components)
	st := &infraStatus{}
	for _, kind := range infra.Needed(s.Spec.Apps) {
		if msg := providerProblems[kind]; msg != "" {
			st.providerMissing = append(st.providerMissing, msg)
			continue
		}
		var err error
		switch kind {
		case lasuitev1alpha1.ComponentPostgreSQL:
			err = r.reconcilePostgreSQL(ctx, s, sp, comps[kind], st)
		default:
			// Valkey and object storage follow in this release; OpenSearch in v0.6.
		}
		if err != nil {
			return 0, err
		}
	}
	meta.SetStatusCondition(&s.Status.Conditions, st.condition(s.Generation))
	if st.ready() {
		return infraResyncDelay, nil
	}
	return infraWaitDelay, nil
}

// reconcilePostgreSQL provides the databases of the enabled apps: a CloudNativePG cluster
// of the Suite, or an external server checked by logging in to each database.
func (r *SuiteReconciler) reconcilePostgreSQL(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	if !c.Managed {
		return r.externalPostgreSQL(ctx, s, sp, c, st)
	}
	dbs := infra.Databases(s.Spec.Apps, nil)
	host := infra.ClusterHost(s.Namespace, s.Name)

	// The apps verify the server against the CA of the cluster, once CloudNativePG made it.
	tlsCfg := infra.DatabaseTLS{}
	ca, err := r.secretKey(ctx, s.Namespace, infra.ClusterCASecretName(s.Name), infra.KeyCACert)
	if err != nil {
		return err
	}
	if len(ca) > 0 {
		tlsCfg = infra.DatabaseTLS{Mode: infra.SSLModeVerifyFull, CA: ca}
	}

	// The database Secret of an app also holds its role password, which is generated once.
	passwords := map[string]string{}
	for _, role := range infra.Roles(dbs) {
		pw, err := r.secretKey(ctx, s.Namespace, infra.SecretName(s.Name, role, infra.ConnectionDatabase), "password")
		if err != nil {
			return err
		}
		if len(pw) == 0 {
			pw = []byte(infra.Password())
		}
		passwords[role] = string(pw)
	}
	for _, db := range dbs {
		name := infra.SecretName(s.Name, db.App, db.Connection)
		secret := infra.ConnectionSecret(s.Namespace, name, s.Name, infra.DatabaseConnection{
			Host: host, Port: infra.PostgreSQLPort, Database: db, Username: db.Role,
			Password: passwords[db.Role], TLS: tlsCfg,
		}, db.Connection == infra.ConnectionDatabase)
		if err := r.applyOwned(ctx, s, secret); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}

	cluster, err := infra.PostgreSQLCluster(s.Namespace, s.Name,
		infra.Image(infra.EnvPostgreSQLImage, infra.PostgreSQLImage), c, dbs)
	if err != nil {
		return err
	}
	if err := r.applyOwned(ctx, s, cluster); err != nil {
		return fmt.Errorf("apply the PostgreSQL cluster: %w", err)
	}
	for _, db := range dbs {
		if err := r.applyOwned(ctx, s, infra.PostgreSQLDatabase(s.Namespace, s.Name, db)); err != nil {
			return fmt.Errorf("apply database %s: %w", db.Database, err)
		}
	}

	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.CNPGCluster)
	if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), observed); err != nil {
		return err
	}
	if ok, msg := infra.ClusterReady(observed, infra.Roles(dbs)); !ok {
		st.notReady = append(st.notReady, "postgresql: "+msg)
		return nil
	}
	for _, db := range dbs {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(infra.CNPGDatabase)
		key := client.ObjectKey{Namespace: s.Namespace, Name: infra.DatabaseObjectName(s.Name, db.Database)}
		if err := r.Get(ctx, key, obj); err != nil {
			return err
		}
		if ok, msg := infra.DatabaseReady(obj); !ok {
			st.notReady = append(st.notReady, "postgresql: "+msg)
		}
	}
	if tlsCfg.Mode == "" {
		st.notReady = append(st.notReady, fmt.Sprintf("postgresql: waiting for the CA of the cluster (Secret %s)",
			infra.ClusterCASecretName(s.Name)))
	}
	return nil
}

// externalPostgreSQL checks an external server: one login per database, with the
// credentials of the component, then writes the connection Secrets.
func (r *SuiteReconciler) externalPostgreSQL(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	fail := func(format string, args ...any) error {
		st.checkFailed = append(st.checkFailed, "postgresql: "+fmt.Sprintf(format, args...))
		return nil
	}
	endpoint, err := infra.ParseEndpoint(c.External.Endpoint, infra.PostgreSQLPort)
	if err != nil {
		return fail("%v", err)
	}
	ns := infra.ExternalNamespace(s.Spec.Components, lasuitev1alpha1.ComponentPostgreSQL, s.Namespace, sp.Spec.Namespace)
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: ns, Name: c.External.CredentialsSecretRef.Name}
	if err := r.Get(ctx, key, creds); err != nil {
		if apierrors.IsNotFound(err) {
			return fail("credentials Secret %s not found", key)
		}
		return err
	}
	user, password := string(creds.Data["username"]), string(creds.Data["password"])
	if user == "" || password == "" {
		return fail("credentials Secret %s needs the keys username and password", key)
	}
	tlsCfg := infra.DatabaseTLS{Mode: infra.SSLMode(c.External)}
	if ref := c.External.CASecretRef; ref != nil {
		caKey := client.ObjectKey{Namespace: ns, Name: ref.Name}
		ca, err := r.secretKey(ctx, ns, ref.Name, infra.KeyCACert)
		if err != nil {
			return err
		}
		if len(ca) == 0 {
			return fail("CA Secret %s not found or without the key %s", caKey, infra.KeyCACert)
		}
		tlsCfg.CA = ca
	}
	login := r.PostgreSQLLogin
	if login == nil {
		login = infra.PostgreSQLLogin
	}
	for _, db := range infra.Databases(s.Spec.Apps, c.External.Settings) {
		err := login(ctx, infra.PostgreSQLTarget{Host: endpoint.Host, Port: endpoint.Port, Database: db.Database,
			User: user, Password: password, TLS: tlsCfg})
		if err != nil {
			return fail("cannot log in to database %s on %s:%d as %s (sslmode %s): %v",
				db.Database, endpoint.Host, endpoint.Port, user, tlsCfg.Mode, err)
		}
		name := infra.SecretName(s.Name, db.App, db.Connection)
		secret := infra.ConnectionSecret(s.Namespace, name, s.Name, infra.DatabaseConnection{
			Host: endpoint.Host, Port: endpoint.Port, Database: db, Username: user, Password: password, TLS: tlsCfg,
		}, false)
		if err := r.applyOwned(ctx, s, secret); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}
	return nil
}

// secretKey returns a key of a Secret, or nothing when the Secret or the key does not exist.
func (r *SuiteReconciler) secretKey(ctx context.Context, namespace, name, key string) ([]byte, error) {
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret)
	switch {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return secret.Data[key], nil
}

// applyOwned server-side applies an object of the Suite, controlled by the Suite.
func (r *SuiteReconciler) applyOwned(ctx context.Context, s *lasuitev1alpha1.Suite, obj client.Object) error {
	if err := controllerutil.SetControllerReference(s, obj, r.Scheme); err != nil {
		return err
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return err
		}
		u = &unstructured.Unstructured{Object: m}
		unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	}
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// infraKinds are the kinds of the infrastructure objects of a Suite.
var infraKinds = []schema.GroupVersionKind{
	corev1.SchemeGroupVersion.WithKind("Secret"),
	infra.CNPGCluster,
	infra.CNPGDatabase,
}

// releaseInfra keeps the data of a Suite with deletionPolicy Retain: it removes the
// Suite's owner references from its infrastructure objects, so that the garbage collector
// leaves them. A kind whose API is not served is skipped.
func (r *SuiteReconciler) releaseInfra(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	for _, gvk := range infraKinds {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		err := r.List(ctx, list, client.InNamespace(s.Namespace), client.MatchingLabels{infra.LabelSuite: s.Name})
		switch {
		case meta.IsNoMatchError(err) || apierrors.IsNotFound(err):
			continue
		case err != nil:
			return err
		}
		for i := range list.Items {
			obj := &list.Items[i]
			refs := obj.GetOwnerReferences()
			kept := make([]metav1.OwnerReference, 0, len(refs))
			for _, ref := range refs {
				if ref.UID != s.UID {
					kept = append(kept, ref)
				}
			}
			if len(kept) == len(refs) {
				continue
			}
			var value any = kept
			if len(kept) == 0 {
				value = nil // a merge patch removes the field with null
			}
			body, err := json.Marshal(map[string]any{"metadata": map[string]any{"ownerReferences": value}})
			if err != nil {
				return err
			}
			if err := r.Patch(ctx, obj, client.RawPatch(types.MergePatchType, body)); err != nil {
				return err
			}
		}
	}
	return nil
}
