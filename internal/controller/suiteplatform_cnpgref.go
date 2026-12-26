/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// roleConflictWindow: a role entry that disappears again within this time after the
// operator put it back is removed by another tool, such as a GitOps sync of the cluster
// manifest; the operator stops putting it back (ADR-0014).
const roleConflictWindow = 10 * time.Minute

// reconcileRefDatabase reconciles the Keycloak database in an existing CloudNativePG
// cluster (ADR-0014 mode 2): the role password Secret in the cluster namespace and its
// copy in the platform namespace, the role in spec.managed.roles (by a guarded JSON
// Patch with roleManagement Operator, by the customer with Customer), the Database, and
// the CA of the cluster; then Keycloak, once the database is ready. The role and the
// database are never deleted: they live in the customer's cluster.
func (r *SuitePlatformReconciler) reconcileRefDatabase(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	ns, name := identity.RefCluster(sp)
	unavailable := func(msg string) (string, time.Duration, error) {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, msg)
		return "", keycloakPoll, nil
	}
	if ns != sp.Spec.Namespace {
		if stop, err := r.checkRefNamespace(ctx, sp, ns, name); err != nil || stop {
			return "", keycloakPoll, err
		}
	}
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(infra.CNPGCluster)
	switch err := r.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, cluster); {
	case apierrors.IsNotFound(err):
		return unavailable(fmt.Sprintf("the CloudNativePG cluster %s/%s does not exist", ns, name))
	case err != nil:
		return "", 0, err
	}

	password, err := r.rolePassword(ctx, sp)
	if err != nil {
		return "", 0, err
	}
	if err := r.applyOwned(ctx, sp, toUnstructured(identity.RefCredentialsSecret(sp, password))); err != nil {
		return "", 0, fmt.Errorf("apply the Keycloak database credentials: %w", err)
	}

	role := identity.RefRoleName(sp)
	conflict := false
	if roleIndex(cluster, role) < 0 {
		if sp.Spec.Identity.Keycloak.Database.CNPGClusterRef.RoleManagement == lasuitev1alpha1.RoleManagementCustomer {
			entry, _ := json.Marshal(identity.RoleEntry(sp))
			setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseRoleMissing, fmt.Sprintf(
				"declare the Keycloak role in spec.managed.roles of the CloudNativePG cluster %s/%s: %s", ns, name, entry))
			return "", keycloakPoll, nil
		}
		last, readded := r.roleReadds.Load(sp.UID)
		if readded && time.Since(last.(time.Time)) < roleConflictWindow {
			conflict = true
		} else {
			if err := r.addRole(ctx, cluster, identity.RoleEntry(sp)); err != nil {
				if apierrors.IsInvalid(err) || apierrors.IsConflict(err) {
					return "", time.Second, nil // the cluster changed meanwhile: read it again
				}
				return "", 0, fmt.Errorf("add the Keycloak role to the CloudNativePG cluster %s/%s: %w", ns, name, err)
			}
			r.roleReadds.Store(sp.UID, time.Now())
			logf.FromContext(ctx).Info("added the Keycloak role to the CloudNativePG cluster", "cluster", ns+"/"+name, "role", role)
			return unavailable(fmt.Sprintf("the role %s is being added to the CloudNativePG cluster %s/%s", role, ns, name))
		}
	}

	db := identity.RefDatabase(sp)
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(db), client.FieldOwner(apply.FieldOwner),
		client.ForceOwnership); err != nil {
		return "", 0, fmt.Errorf("apply the Keycloak Database: %w", err)
	}
	if err := r.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, cluster); err != nil {
		return "", 0, err
	}
	roles := []string{role}
	if conflict {
		roles = nil // CloudNativePG keeps the role in PostgreSQL, unmanaged
	}
	if ok, why := infra.ClusterReady(cluster, roles); !ok {
		return unavailable("the Keycloak database is not ready: " + why)
	}
	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.CNPGDatabase)
	if err := r.Get(ctx, client.ObjectKeyFromObject(db), observed); err != nil {
		return "", 0, err
	}
	if ok, why := infra.DatabaseReady(observed); !ok {
		return unavailable("the Keycloak database is not ready: " + why)
	}
	if why, err := r.copyCA(ctx, sp, ns, name+"-ca"); err != nil || why != "" {
		if why != "" {
			return unavailable(why)
		}
		return "", 0, err
	}
	poll, err := r.reconcileKeycloak(ctx, sp, identity.RefConnection(sp))
	if err == nil && conflict && meta.IsStatusConditionTrue(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady) {
		setIdentity(sp, metav1.ConditionTrue, lasuitev1alpha1.ReasonDatabaseRoleConflict, fmt.Sprintf(
			"Keycloak works, but another tool keeps removing the role %s from spec.managed.roles of the CloudNativePG "+
				"cluster %s/%s: its password rotation and deletion are no longer managed. Declare the role in the "+
				"cluster manifest, or set roleManagement: Customer", role, ns, name))
	}
	return "", poll, err
}

// rolePassword returns the role password, generated once in the password Secret of the
// cluster namespace, read without cache so that it is never generated twice.
func (r *SuitePlatformReconciler) rolePassword(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, error) {
	want := identity.RefPasswordSecret(sp, "")
	s := &corev1.Secret{}
	switch err := r.reader().Get(ctx, client.ObjectKeyFromObject(want), s); {
	case err == nil && len(s.Data["password"]) > 0:
		return string(s.Data["password"]), nil
	case err != nil && !apierrors.IsNotFound(err):
		return "", err
	}
	password := infra.Password()
	want = identity.RefPasswordSecret(sp, password)
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(toUnstructured(want)),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership); err != nil {
		return "", fmt.Errorf("apply the Keycloak role password: %w", err)
	}
	return password, nil
}

// roleIndex returns the index of role in spec.managed.roles of a cluster, or -1.
func roleIndex(cluster *unstructured.Unstructured, role string) int {
	roles, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "managed", "roles")
	return slices.IndexFunc(roles, func(r any) bool {
		m, _ := r.(map[string]any)
		return m["name"] == role
	})
}

// addRole adds a role entry to spec.managed.roles with a JSON Patch that tests the
// resourceVersion first: it fails on any concurrent change, and never rewrites the other
// roles, since the list is atomic for server-side apply.
func (r *SuitePlatformReconciler) addRole(ctx context.Context, cluster *unstructured.Unstructured, entry map[string]any) error {
	op := func(kind, path string, value any) map[string]any {
		return map[string]any{"op": kind, "path": path, "value": value}
	}
	ops := []map[string]any{op("test", "/metadata/resourceVersion", cluster.GetResourceVersion())}
	_, hasManaged, _ := unstructured.NestedMap(cluster.Object, "spec", "managed")
	_, hasRoles, _ := unstructured.NestedSlice(cluster.Object, "spec", "managed", "roles")
	switch {
	case !hasManaged:
		ops = append(ops, op("add", "/spec/managed", map[string]any{"roles": []any{entry}}))
	case !hasRoles:
		ops = append(ops, op("add", "/spec/managed/roles", []any{entry}))
	default:
		ops = append(ops, op("add", "/spec/managed/roles/-", entry))
	}
	body, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	return r.Patch(ctx, cluster, client.RawPatch(types.JSONPatchType, body))
}

// toUnstructured converts a typed object for server-side apply, without the null
// creation timestamp and the status that the conversion writes.
func toUnstructured(obj client.Object) *unstructured.Unstructured {
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		panic(err) // the typed objects of the operator always convert
	}
	u := &unstructured.Unstructured{Object: m}
	dropEmpty(u.Object)
	delete(u.Object, "status")
	return u
}

// removeRolePassword deletes the role password Secret of the Keycloak of a platform in the namespace of the CloudNativePG
// cluster when that namespace turns out to be one that teams read: the Secret is the one this platform made (its labels), and
// the delete is tried only when the operator may write there. Otherwise, or when the delete is refused, an event names the
// Secret for the cluster admin to remove.
func (r *SuitePlatformReconciler) removeRolePassword(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, namespace string,
	mayWrite bool) {
	name := identity.RefPasswordSecretName(sp)
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret); err != nil ||
		secret.Labels[lasuitev1alpha1.LabelPlatform] != sp.Name ||
		secret.Labels[lasuitev1alpha1.LabelManagedBy] != lasuitev1alpha1.ManagedByValue {
		return
	}
	if mayWrite {
		err := r.Delete(ctx, secret)
		if err == nil || apierrors.IsNotFound(err) {
			logf.FromContext(ctx).Info("deleted the role password Secret of Keycloak from a namespace of teams",
				"namespace", namespace, "name", name)
			return
		}
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(sp, nil, corev1.EventTypeWarning, "RolePasswordSecretExposed", "Reconcile",
			"the Secret %s/%s holds the password of the Keycloak role of this platform and the operator cannot delete it: "+
				"the cluster admin removes it, and rotates the password, since deleting the Secret does not change it", namespace, name)
	}
}

// holdsSuites says why a namespace is a namespace of teams: it is enrolled for a platform, or a Suite lives there. "" when it
// is neither.
func (r *SuitePlatformReconciler) holdsSuites(ctx context.Context, namespace string) (string, error) {
	n := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: namespace}, n); err != nil {
		return "", client.IgnoreNotFound(err)
	}
	if platform, enrolled := n.Labels[access.LabelTenantOf]; enrolled {
		return "a namespace enrolled for the platform " + platform + " (" + access.LabelTenantOf + ")", nil
	}
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites, client.InNamespace(namespace)); err != nil {
		return "", err
	}
	if len(suites.Items) > 0 {
		return "a namespace with the Suite " + suites.Items[0].Name, nil
	}
	// An app without a Suite is a team's too.
	for _, kind := range []struct {
		name string
		list client.ObjectList
	}{{"Docs", &lasuitev1alpha1.DocsList{}}, {"Drive", &lasuitev1alpha1.DriveList{}},
		{"Messages", &lasuitev1alpha1.MessagesList{}}, {"FileScanner", &lasuitev1alpha1.FileScannerList{}}, {"Grist", &lasuitev1alpha1.GristList{}}} {
		if err := r.List(ctx, kind.list, client.InNamespace(namespace)); err != nil {
			return "", err
		}
		if meta.LenList(kind.list) > 0 {
			return "a namespace with a " + kind.name + " that a team made", nil
		}
	}
	return "", nil
}

// checkRefNamespace checks the namespace of the referenced CloudNativePG cluster: the operator writes there (the role password
// Secret, the roles of the Cluster, the Database), so it does so only where the cluster admin enrolled it, never in a namespace
// of the cluster (ADR-0028), and never where the admins of a team read Secrets: not in a namespace of Suites or apps, nor one
// that is enrolled for a platform. It reports in IdentityReady, and returns stop when the reconcile must not go on.
func (r *SuitePlatformReconciler) checkRefNamespace(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, ns, name string) (bool, error) {
	// The namespace of another platform first, read live (P1b): nothing is written or deleted there, not even the role password
	// Secret that a namespace of teams would lose below.
	if reason, why := platformNamespaceVerdict(ctx, r.reader(), ns, sp.Name, roleCNPGRef); why != "" {
		setIdentity(sp, metav1.ConditionFalse, reason, fmt.Sprintf(
			"the CloudNativePG cluster %s/%s is in a namespace where the operator may not write: %s", ns, name, why))
		return true, nil
	}
	if r.Access == nil {
		return false, nil
	}
	refusal, err := r.Access.Managed(ctx, ns)
	if err != nil {
		return false, err
	}
	why, err := r.holdsSuites(ctx, ns)
	if err != nil {
		return false, err
	}
	if refusal != nil {
		setIdentity(sp, metav1.ConditionFalse, refusal.Reason, fmt.Sprintf(
			"the CloudNativePG cluster %s/%s is in a namespace where the operator may not write: %s", ns, name, refusal.Message))
		// A namespace that only lost its RoleBinding is the customer's own: its Secret is not exposed, and an admin who
		// removed it would break the managed role of CloudNativePG. Only a namespace of teams is a reason to act.
		if why != "" {
			r.removeRolePassword(ctx, sp, ns, false)
		}
		return true, nil
	}
	if why != "" {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonNamespaceRefused, fmt.Sprintf(
			"the CloudNativePG cluster %s/%s is in %s: the database Secret of Keycloak would be read by the team there, "+
				"and exposes every realm of the platform", ns, name, why))
		r.removeRolePassword(ctx, sp, ns, true)
		return true, nil
	}
	return false, nil
}
