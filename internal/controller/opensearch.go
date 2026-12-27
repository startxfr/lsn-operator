/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// +kubebuilder:rbac:groups=opensearch.org,resources=opensearchclusters;opensearchusers;opensearchroles;opensearchuserrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=localsubjectaccessreviews,verbs=create

// openSearchAdminUser is the admin of a managed OpenSearch cluster.
const openSearchAdminUser = "admin"

// applyControlled server-side applies obj, controlled by owner.
func applyControlled(ctx context.Context, c client.Client, scheme *runtime.Scheme, owner, obj client.Object) error {
	if err := controllerutil.SetControllerReference(owner, obj, scheme); err != nil {
		return err
	}
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return err
		}
		u = &unstructured.Unstructured{Object: m}
		dropEmpty(u.Object)
		delete(u.Object, "status")
	}
	return c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// generatedSecret returns the key password of a Secret, read without cache, and creates the Secret
// with a generated value, controlled by owner, when it does not exist: the value is never
// generated twice.
func generatedSecret(ctx context.Context, c client.Client, reader client.Reader, scheme *runtime.Scheme, owner client.Object,
	key client.ObjectKey, labels map[string]string, fixed map[string]string) ([]byte, error) {
	const generated = "password"
	s := &corev1.Secret{}
	err := reader.Get(ctx, key, s)
	if err == nil && !metav1.IsControlledBy(s, owner) {
		// Only a password that the operator made: one that someone else wrote is known to them. A Secret that a Suite of this
		// name released with deletionPolicy Retain (no controller, the label of the Suite) keeps the password of the kept cluster,
		// and nothing else: it is taken back with the rules of takeBackSecret, its whole content replaced but that password
		// (infrastructure.md, the known limit of Retain).
		_, isSuite := owner.(*lasuitev1alpha1.Suite)
		if !isSuite || metav1.GetControllerOf(s) != nil || s.Labels[infra.LabelSuite] != owner.GetName() ||
			len(s.Data[generated]) == 0 || s.Type != "" && s.Type != corev1.SecretTypeOpaque || s.Immutable != nil && *s.Immutable {
			return nil, &secretNotControlledError{name: key.Name}
		}
		data := map[string][]byte{generated: s.Data[generated]}
		for k, v := range fixed {
			data[k] = []byte(v)
		}
		s.Labels, s.Annotations, s.OwnerReferences, s.Finalizers = labels, nil, nil, nil
		s.Data, s.StringData = data, nil
		if err := controllerutil.SetControllerReference(owner, s, scheme); err != nil {
			return nil, err
		}
		if err := c.Update(ctx, s); err != nil {
			return nil, err
		}
	}
	switch {
	case err == nil && len(s.Data[generated]) > 0:
		return s.Data[generated], nil
	case err != nil && !apierrors.IsNotFound(err):
		return nil, err
	case err == nil:
		// Ours, without the key: it is not made twice, the Suite stops and says so.
		return nil, fmt.Errorf("the Secret %s has no %s", key.Name, generated)
	}
	value := infra.Password()
	data := map[string][]byte{generated: []byte(value)}
	for k, v := range fixed {
		data[k] = []byte(v)
	}
	s = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, Labels: labels},
		Type: corev1.SecretTypeOpaque, Data: data}
	if err := controllerutil.SetControllerReference(owner, s, scheme); err != nil {
		return nil, err
	}
	if err := c.Create(ctx, s); err != nil {
		return nil, err
	}
	return []byte(value), nil
}

// ensureOpenSearchCluster creates or updates a managed OpenSearch cluster, controlled by
// owner, with its admin Secret. On OpenShift it first checks that the pods may run, and
// returns why not, for ProviderAvailable.
func ensureOpenSearchCluster(ctx context.Context, c client.Client, reader client.Reader, scheme *runtime.Scheme,
	owner client.Object, spec infra.OpenSearchSpec) (string, error) {
	if spec.OpenShift {
		if msg, err := platform.OpenSearchAccessMissing(ctx, c, spec.Namespace); err != nil || msg != "" {
			return msg, err
		}
	}
	key := client.ObjectKey{Namespace: spec.Namespace, Name: infra.OpenSearchAdminSecretName(spec.Name)}
	if _, err := generatedSecret(ctx, c, reader, scheme, owner, key, spec.Labels,
		map[string]string{"username": openSearchAdminUser}); err != nil {
		return "", fmt.Errorf("the admin Secret of OpenSearch %s: %w", spec.Name, err)
	}
	obj, err := infra.OpenSearchClusterObject(spec)
	if err != nil {
		return "", err
	}
	if err := applyControlled(ctx, c, scheme, owner, obj); err != nil {
		return "", fmt.Errorf("apply the OpenSearch cluster %s/%s: %w", spec.Namespace, spec.Name, err)
	}
	return "", nil
}

// messagesEnabled tells whether a Suite enables Messages, the app that needs OpenSearch.
func messagesEnabled(s *lasuitev1alpha1.Suite) bool {
	return s.Spec.Apps.Messages != nil && s.Spec.Apps.Messages.Enabled
}

// reconcileSharedOpenSearch creates the shared OpenSearch cluster of a platform once a
// Suite of the platform needs it: Messages enabled, with a managed OpenSearch that is not
// dedicated. The cluster is kept when no Suite needs it anymore, and goes with the
// platform. It returns why the cluster cannot be created, for ProviderAvailable.
func (r *SuitePlatformReconciler) reconcileSharedOpenSearch(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	comp := infra.Effective(sp.Spec.Components, nil)[lasuitev1alpha1.ComponentOpenSearch]
	if !comp.Managed {
		return "", 0, nil
	}
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return "", 0, err
	}
	needed := false
	var messages []string
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.Spec.PlatformRef.Name != sp.Name || !s.DeletionTimestamp.IsZero() || !messagesEnabled(s) {
			continue
		}
		c := infra.Effective(sp.Spec.Components, s.Spec.Components)[lasuitev1alpha1.ComponentOpenSearch]
		if c.Managed && !c.Dedicated {
			needed = true
			messages = append(messages, s.Namespace)
		}
	}
	if !needed || r.Providers == nil {
		return "", 0, nil
	}
	provider := comp.Provider
	if provider == "" {
		provider = infra.DefaultProvider(lasuitev1alpha1.ComponentOpenSearch)
	}
	missing, err := r.Providers.Missing(ctx, lasuitev1alpha1.ComponentOpenSearch, provider)
	var pending *platform.PendingError
	if errors.As(err, &pending) || missing != "" {
		return "", 0, nil // ProviderAvailable reports it
	}
	if err != nil {
		return "", 0, err
	}
	spec := infra.OpenSearchSpec{
		Namespace: sp.Spec.Namespace, Name: infra.OpenSearchClusterName(sp.Name), Component: comp,
		Placement: sp.Spec.Placement, OpenShift: sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: sp.Name, lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue},
	}
	msg, err := ensureOpenSearchCluster(ctx, r.Client, r.reader(), r.Scheme, sp, spec)
	if msg != "" {
		return msg, keycloakPoll, err
	}
	if err != nil {
		return "", 0, err
	}
	return "", 0, r.openSearchPolicy(ctx, sp, spec, messages)
}

// openSearchPolicy applies the NetworkPolicy of the shared OpenSearch (ADR-0019), or
// deletes it when the platform turns its NetworkPolicies off.
func (r *SuitePlatformReconciler) openSearchPolicy(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	spec infra.OpenSearchSpec, messages []string) error {
	settings := sp.Spec.Network.Policies
	np := infra.OpenSearchPolicy(infra.OpenSearchPolicyParams{
		Namespace: spec.Namespace, Cluster: spec.Name, Labels: spec.Labels, OpenShift: spec.OpenShift,
		MonitoringNamespaceLabels:   settings.MonitoringNamespaceLabels,
		OperatorNamespace:           os.Getenv(EnvOperatorNamespace),
		OpenSearchOperatorNamespace: settings.OpenSearchOperatorNamespace,
		MessagesNamespaces:          messages,
	})
	if !settings.PoliciesEnabled() {
		return client.IgnoreNotFound(r.Delete(ctx, np))
	}
	if err := applyControlled(ctx, r.Client, r.Scheme, sp, np); err != nil {
		return fmt.Errorf("apply NetworkPolicy %s/%s: %w", np.Namespace, np.Name, err)
	}
	return nil
}

// reader reads without cache when the reconciler has an APIReader.
func (r *SuiteReconciler) reader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

// reconcileOpenSearch provides the search connection of Messages: the user, role and
// binding of the Suite in the shared cluster of its platform, or in a dedicated cluster of
// its own (dedicated: true), or an external OpenSearch; then the Secret with the URL, the
// credentials and the index prefix, and the CA of a managed cluster.
func (r *SuiteReconciler) reconcileOpenSearch(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	if !messagesEnabled(s) {
		return nil
	}
	prefix := infra.OpenSearchIndexPrefix(s.Namespace, s.Name)
	if !c.Managed {
		return r.externalOpenSearch(ctx, s, sp, c, prefix, st)
	}
	openShift := sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift
	var namespace, cluster, where string
	var owner client.Object
	if c.Dedicated {
		namespace, cluster, owner = s.Namespace, infra.OpenSearchClusterName(s.Name), s
		where = "the dedicated OpenSearch cluster " + cluster
		msg, err := ensureOpenSearchCluster(ctx, r.Client, r.reader(), r.Scheme, s, infra.OpenSearchSpec{
			Namespace: namespace, Name: cluster, Component: c, OpenShift: openShift, Labels: infra.Labels(s.Name),
			Placement: infra.MergePlacement(sp.Spec.Placement, s.Spec.Placement),
		})
		if err != nil {
			return err
		}
		if msg != "" {
			st.providerMissing = append(st.providerMissing, msg)
			return nil
		}
	} else {
		if why := r.sharedOpenSearchAllowed(ctx, s, sp); why != "" {
			st.checkFailed = append(st.checkFailed, why)
			return nil
		}
		namespace, cluster, owner = sp.Spec.Namespace, infra.OpenSearchClusterName(sp.Name), sp
		where = fmt.Sprintf("the shared OpenSearch cluster %s of SuitePlatform %s", cluster, sp.Name)
	}

	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.OpenSearchCluster)
	switch err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: cluster}, observed); {
	case apierrors.IsNotFound(err):
		st.notReady = append(st.notReady, "waiting for "+where)
		return nil
	case err != nil:
		return err
	}
	if ok, why := infra.OpenSearchReady(observed); !ok {
		st.notReady = append(st.notReady, why)
		return nil
	}

	user := infra.OpenSearchUserName(s.Namespace, s.Name)
	password, err := generatedSecret(ctx, r.Client, r.reader(), r.Scheme, owner,
		client.ObjectKey{Namespace: namespace, Name: infra.OpenSearchUserSecretName(s.Namespace, s.Name)},
		infra.Labels(s.Name), nil)
	if err != nil {
		return fmt.Errorf("the OpenSearch password of the Suite: %w", err)
	}
	for _, obj := range infra.OpenSearchAccess(namespace, cluster, s.Namespace, s.Name, infra.Labels(s.Name)) {
		if err := applyControlled(ctx, r.Client, r.Scheme, owner, obj); err != nil {
			return fmt.Errorf("apply the OpenSearch %s %s: %w", obj.GetKind(), obj.GetName(), err)
		}
		// Read back from the API server after the apply, not from the cache (S4 of the G1 audit of lsn-security). The state that it
		// reads says that the OpenSearch operator made the object once, not that it applied the last change (OpenSearchObjectReady).
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(obj.GroupVersionKind())
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(obj), got); err != nil {
			return err
		}
		if ok, why := infra.OpenSearchObjectReady(got); !ok {
			st.notReady = append(st.notReady, why)
			return nil
		}
	}
	ca, err := r.secretKey(ctx, namespace, infra.OpenSearchCASecretName(cluster), infra.KeyCACert)
	if err != nil {
		return err
	}
	if len(ca) == 0 {
		st.notReady = append(st.notReady, fmt.Sprintf("waiting for the CA of OpenSearch (Secret %s/%s)",
			namespace, infra.OpenSearchCASecretName(cluster)))
		return nil
	}
	if err := r.applyOwned(ctx, s, infra.OpenSearchCAConfigMap(s.Namespace, s.Name, ca)); err != nil {
		return err
	}
	rawURL, err := infra.OpenSearchURL(infra.OpenSearchServiceURL(namespace, cluster), user, string(password))
	if err != nil {
		return err
	}
	return r.applyOwned(ctx, s, infra.SearchSecret(s.Namespace, s.Name, rawURL, prefix, ca))
}

// sharedOpenSearchAllowed tells why a Suite cannot share the OpenSearch of its platform:
// its Messages must put the prefix of the Suite before its indices, which the suite release
// declares with the capability opensearch-index-prefix. Without it the Suite needs a
// dedicated cluster, which it asks for: the operator never falls back to one silently.
func (r *SuiteReconciler) sharedOpenSearchAllowed(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) string {
	version := versionInUse(s)
	// By the digest that the Suite recorded for it, so that the release is read from memory, not by tag.
	resolved, err := r.suiteRelease(ctx, sp, release.Ref{Version: version, Digest: s.Status.ReleaseDigests[version]}.String())
	if err != nil {
		return fmt.Sprintf("opensearch: cannot read the suite release %s: %v", version, err)
	}
	if resolved == nil {
		return ""
	}
	app, ok := resolved.Release.Apps[release.AppMessages]
	if !ok || !app.Has(release.CapabilityOpenSearchIndexPrefix) {
		return fmt.Sprintf("opensearch: the Messages of suite release %s does not declare the capability %s, "+
			"which a shared OpenSearch needs: set dedicated: true on the opensearch component of the Suite, "+
			"or use a release that declares it", version, release.CapabilityOpenSearchIndexPrefix)
	}
	return ""
}

// externalOpenSearch writes the search connection of an OpenSearch run by the customer,
// from its endpoint and the username and password of its credentials Secret.
func (r *SuiteReconciler) externalOpenSearch(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, prefix string, st *infraStatus) error {
	if c.External == nil {
		st.checkFailed = append(st.checkFailed, "opensearch: external settings are missing")
		return nil
	}
	ns := infra.ExternalNamespace(s.Spec.Components, lasuitev1alpha1.ComponentOpenSearch, s.Namespace, sp.Spec.Namespace)
	name := c.External.CredentialsSecretRef.Name
	user, err := r.secretKey(ctx, ns, name, "username")
	if err != nil {
		return err
	}
	password, err := r.secretKey(ctx, ns, name, "password")
	if err != nil {
		return err
	}
	if len(user) == 0 || len(password) == 0 {
		st.checkFailed = append(st.checkFailed, fmt.Sprintf(
			"opensearch: waiting for the credentials Secret %s/%s with username and password", ns, name))
		return nil
	}
	rawURL, err := infra.OpenSearchURL(c.External.Endpoint, string(user), string(password))
	if err != nil {
		st.checkFailed = append(st.checkFailed, "opensearch: "+err.Error())
		return nil
	}
	ping := r.OpenSearchPing
	if ping == nil {
		ping = infra.OpenSearchPing
	}
	outcome, text := st.externalCheckWith(ctx, s.Namespace, "opensearch", infra.EndpointLabel(c.External.Endpoint)+"/"+string(user),
		verdictInputs(c.External.Endpoint, string(user), string(password)), ns == s.Namespace, func(pctx context.Context) error {
			return ping(pctx, c.External.Endpoint, string(user), string(password))
		})
	switch outcome {
	case outcomeFailed:
		st.checkFailed = append(st.checkFailed, "opensearch: "+text)
		return nil
	case outcomeCut:
		return nil
	}
	return r.applyOwned(ctx, s, infra.SearchSecret(s.Namespace, s.Name, rawURL, prefix, nil))
}

// madeBySuite returns an object of the platform namespace as read when it carries the labels of the Suite that made it, or nil:
// an object that is absent, or that this Suite did not make, is not deleted (lsn-security S1).
func (r *SuiteReconciler) madeBySuite(ctx context.Context, obj *unstructured.Unstructured,
	s *lasuitev1alpha1.Suite) (*unstructured.Unstructured, error) {
	have := &unstructured.Unstructured{}
	have.SetGroupVersionKind(obj.GroupVersionKind())
	err := r.Get(ctx, client.ObjectKeyFromObject(obj), have)
	switch {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	want := infra.Labels(s.Name)
	for k, v := range want {
		if have.GetLabels()[k] != v {
			logf.FromContext(ctx).Info("the object was not made by this Suite, it stays", "kind", obj.GetKind(),
				"namespace", obj.GetNamespace(), "name", obj.GetName())
			return nil, nil
		}
	}
	return have, nil
}

// deleteOpenSearchAccess deletes the user, role and binding of a Suite in the shared
// OpenSearch of its platform, and the Secret of its password, when the Suite goes: they
// live next to the cluster, in the platform namespace, where the Suite cannot own them.
// Its indices stay in the cluster.
func (r *SuiteReconciler) deleteOpenSearchAccess(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); err != nil {
		return client.IgnoreNotFound(err)
	}
	return r.deleteOpenSearchAccessOf(ctx, s, sp)
}

// deleteOpenSearchAccessOf is deleteOpenSearchAccess on sp, the SuitePlatform that the caller read and checked (A1' of lsn-main's
// round-3 verdict).
func (r *SuiteReconciler) deleteOpenSearchAccessOf(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) error {
	ns := sp.Spec.Namespace
	objs := infra.OpenSearchAccess(ns, infra.OpenSearchClusterName(sp.Name), s.Namespace, s.Name, nil)
	secret := &unstructured.Unstructured{}
	secret.SetAPIVersion("v1")
	secret.SetKind("Secret")
	secret.SetNamespace(ns)
	secret.SetName(infra.OpenSearchUserSecretName(s.Namespace, s.Name))
	var left []string
	for _, obj := range append(objs, secret) {
		have, err := r.madeBySuite(ctx, obj, s)
		if err != nil {
			return err
		} else if have == nil {
			continue
		}
		// That very object: one made again under that name since the read is not deleted.
		uid := have.GetUID()
		err = r.Delete(ctx, obj, client.Preconditions{UID: &uid})
		if apierrors.IsForbidden(err) {
			// The operator writes in the platform namespace only while the cluster admin keeps it enrolled
			// (ADR-0028). Without the right, a Suite must not stay stuck in deletion for these objects: the cluster
			// admin removes what is left, and an event names it.
			left = append(left, obj.GetKind()+" "+obj.GetName())
			continue
		}
		if err != nil && !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) {
			return err
		}
	}
	if len(left) > 0 {
		logf.FromContext(ctx).Info("the operator has no right to delete the OpenSearch objects of the Suite",
			"namespace", ns, "objects", left)
		if r.Recorder != nil {
			r.Recorder.Eventf(sp, s, corev1.EventTypeWarning, "OpenSearchAccessLeft", "Delete",
				"the Suite %s/%s is gone but the operator has no right in the namespace %s: the cluster admin removes %s",
				s.Namespace, s.Name, ns, strings.Join(left, ", "))
		}
	}
	return nil
}
