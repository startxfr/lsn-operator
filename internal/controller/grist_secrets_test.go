/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// withManagers records, as the API server does, which field managers own the owner reference of the Grist: the apply of a manager is `Apply`, the create or update of a user is not.
func withManagers(g *lasuitev1alpha1.Grist, managers ...string) *lasuitev1alpha1.Grist {
	for _, m := range managers {
		op := metav1.ManagedFieldsOperationUpdate
		if m == suiteFieldOwner {
			op = metav1.ManagedFieldsOperationApply
		}
		g.ManagedFields = append(g.ManagedFields, metav1.ManagedFieldsEntry{Manager: m, Operation: op, APIVersion: lasuitev1alpha1.GroupVersion.String(),
			FieldsType: "FieldsV1", FieldsV1: metav1.NewFieldsV1(`{"f:metadata":{"f:ownerReferences":{"k:{\"uid\":\"u-with\"}":{}}}}`)})
	}
	return g
}

// TestGristOwnSecretsOnlyDoesNotTrustAnOwnerReference (review N2 of lsn-security): the check of the connection Secrets is skipped only for a Grist that a Suite of its namespace made: the Suite enables it
// and controls it, by name and UID. An owner reference that its user wrote decides nothing: a Grist that names a Suite that does not enable it, or an unrelated Suite, or a UID that is not the Suite's, is
// a Grist of a team, and the Secrets that the operator made for a Suite are refused to it.
func TestGristOwnSecretsOnlyDoesNotTrustAnOwnerReference(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	withGrist := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
		Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}}}
	withoutGrist := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "without", Namespace: "acme", UID: "u-without"},
		Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	// The secret that the operator made for a Suite, as the Secrets of its infrastructure carry the labels.
	made := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "suite-db", Namespace: "acme",
		Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "with"}}}
	// a Suite that is going away: it enables Grist, and its Grist is not its own any more
	now := metav1.Now()
	going := withGrist.DeepCopy()
	going.Name, going.UID, going.DeletionTimestamp, going.Finalizers = "going", "u-going", &now, []string{"lasuite.startx.fr/test"}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(withGrist, withoutGrist, made, going).Build(), app: gristApp{enabled: true}}

	grist := func(name string, owner *metav1.OwnerReference) *lasuitev1alpha1.Grist {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme"}}
		g.Spec.Connections.Database = &corev1.LocalObjectReference{Name: "suite-db"}
		if owner != nil {
			yes := true
			o := *owner
			o.APIVersion, o.Kind, o.Controller = lasuitev1alpha1.GroupVersion.String(), "Suite", &yes
			g.OwnerReferences = []metav1.OwnerReference{o}
		}
		return g
	}
	for _, tc := range []struct {
		name    string
		g       *lasuitev1alpha1.Grist
		refused bool
	}{
		{"a Grist of a team", grist("grist", nil), true},
		{"a forged owner: a Suite that does not enable Grist", grist("grist", &metav1.OwnerReference{Name: "without", UID: "u-without"}), true},
		{"a forged owner: a Suite that enables Grist, another name for the app", grist("mine", &metav1.OwnerReference{Name: "with", UID: "u-with"}), true},
		{"a forged owner: the right Suite, a UID that is not its", grist("grist", &metav1.OwnerReference{Name: "with", UID: "someone-elses"}), true},
		{"a forged owner: a Suite that does not exist", grist("grist", &metav1.OwnerReference{Name: "gone", UID: "u-gone"}), true},
		{"an owner that is not the controller", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			no := false
			g.OwnerReferences[0].Controller = &no
			return g
		}(), true},
		{"an owner of another kind with the name and the UID of the Suite", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			g.OwnerReferences[0].Kind = "Docs"
			return g
		}(), true},
		{"an owner of another API group with the name and the UID of the Suite", func() *lasuitev1alpha1.Grist {
			g := grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"})
			g.OwnerReferences[0].APIVersion = "example.com/v1"
			return g
		}(), true},
		{"the Suite is being deleted (review R5)", func() *lasuitev1alpha1.Grist {
			g := withManagers(grist("grist", &metav1.OwnerReference{Name: "going", UID: "u-going"}), suiteFieldOwner)
			return g
		}(), true},
		{"the controller has the name of another Suite", withManagers(grist("grist", &metav1.OwnerReference{Name: "without", UID: "u-with"}), suiteFieldOwner), true},
		{"an owner whose apiVersion does not parse", func() *lasuitev1alpha1.Grist {
			g := withManagers(grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"}), suiteFieldOwner)
			g.OwnerReferences[0].APIVersion = "a/b/c"
			return g
		}(), true},
		{"the right reference, but the Suite did not create the Grist (review Q1)", grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"}), true},
		{"the right reference, shared with the manager of a user", withManagers(grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"}), suiteFieldOwner, "kubectl"), true},
		{"the Grist that the Suite made: it enables it, controls it and created it", withManagers(grist("grist", &metav1.OwnerReference{Name: "with", UID: "u-with"}), suiteFieldOwner), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := gristApp{enabled: true}.ownSecretsOnly(context.Background(), r, tc.g)
			if tc.refused && (s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused) {
				t.Fatalf("the Secret of a Suite is taken: %+v", s)
			}
			if !tc.refused && s != nil {
				t.Fatalf("refused: %+v", s)
			}
		})
	}
}

// TestGristRefusesEverySecretThatTheOperatorOrItsOperandsMade (review S-E of lsn-security): a Secret of the operator is recognised by its labels, and by an owner reference to an object of the operator or of
// CloudNativePG, which survives the labels that its writer strips. All eight references of the connections are read, the ones that Grist does not use too (they are hashed into the pods).
func TestGristRefusesEverySecretThatTheOperatorOrItsOperandsMade(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	owner := func(apiVersion, kind string, controller bool) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: "x", UID: "u", Controller: &controller}}
	}
	secrets := map[string]*corev1.Secret{
		"plain":                      {},
		"made-by-label":              {ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}}},
		"suite-label":                {ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{infra.LabelSuite: "acme"}}},
		"suite-owner":                {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner(lasuitev1alpha1.GroupVersion.String(), "Suite", true)}},
		"suite-owner-not-controller": {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner(lasuitev1alpha1.GroupVersion.String(), "Suite", false)}},
		"suite-kind-other-group":     {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner("example.com/v1", "Suite", true)}},
		"app-owner":                  {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner(lasuitev1alpha1.GroupVersion.String(), "Docs", true)}},
		"cnpg-owner":                 {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner("postgresql.cnpg.io/v1", "Cluster", true)}},
		"external":                   {ObjectMeta: metav1.ObjectMeta{OwnerReferences: owner("external-secrets.io/v1", "ExternalSecret", true)}},
	}
	refused := map[string]bool{"made-by-label": true, "suite-label": true, "suite-owner": true, "suite-owner-not-controller": true, "suite-kind-other-group": true, "app-owner": true,
		"cnpg-owner": true}
	setters := map[string]func(c *lasuitev1alpha1.AppConnections, ref *corev1.LocalObjectReference){
		"database":              func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.Database = r },
		"collaborationDatabase": func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.CollaborationDatabase = r },
		"cache":                 func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.Cache = r },
		"durableCache":          func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.DurableCache = r },
		"objectStorage":         func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.ObjectStorage = r },
		"search":                func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.Search = r },
		"oidc":                  func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.OIDC = r },
		"apps":                  func(c *lasuitev1alpha1.AppConnections, r *corev1.LocalObjectReference) { c.Apps = r },
	}
	for sname, secret := range secrets {
		secret.Name, secret.Namespace = sname, "acme"
		for field, set := range setters {
			r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret.DeepCopy()).Build(), app: gristApp{enabled: true}}
			g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
			set(&g.Spec.Connections, &corev1.LocalObjectReference{Name: sname})
			s := gristApp{enabled: true}.ownSecretsOnly(context.Background(), r, g)
			if refused[sname] && (s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused) {
				t.Errorf("%s as %s: taken by a Grist of a team", sname, field)
			}
			if !refused[sname] && s != nil {
				t.Errorf("%s as %s: refused: %+v", sname, field, s)
			}
		}
	}
}

// TestGristTheSuiteOwnsTheAdminEmailOfItsGrist (review Q1 of lsn-security, ruling of lsn-main): on a Grist that a Suite made (it enables it, controls it, created it) the pods get the address of the Suite, whatever the
// leaf of the Grist holds: a delegated administrator of the app cannot make themselves the administrator of the install; with none in the Suite the pods get the reserved address. A Grist that no Suite made keeps its
// own address, written by the administrator of its namespace.
func TestGristTheSuiteOwnsTheAdminEmailOfItsGrist(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	suite := func(admin string) *lasuitev1alpha1.Suite {
		return &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "with", Namespace: "acme", UID: "u-with"},
			Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{AdminEmail: admin}}}}}
	}
	grist := func(leaf string, managers ...string) *lasuitev1alpha1.Grist {
		yes := true
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", OwnerReferences: []metav1.OwnerReference{{
			APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "with", UID: "u-with", Controller: &yes}}}}
		g.Spec.AdminEmail = leaf
		return withManagers(g, managers...)
	}
	for _, tc := range []struct {
		name, suiteAdmin string
		g                *lasuitev1alpha1.Grist
		want             string
	}{
		{"a leaf that the user wrote on the Grist of the Suite", "suite.admin@example.org", grist("evil@example.org", suiteFieldOwner), "suite.admin@example.org"},
		{"a Suite that sets none, a leaf that the user wrote", "", grist("evil@example.org", suiteFieldOwner), ""},
		{"the Suite and the leaf agree", "suite.admin@example.org", grist("suite.admin@example.org", suiteFieldOwner), "suite.admin@example.org"},
		{"a Grist that the Suite did not create keeps its own address", "suite.admin@example.org", grist("own@example.org", "kubectl"), "own@example.org"},
		{"a Grist with no reference keeps its own address", "suite.admin@example.org", &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"},
			Spec: lasuitev1alpha1.GristSpec{GristSettings: lasuitev1alpha1.GristSettings{AdminEmail: "own@example.org"}}}, "own@example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(suite(tc.suiteAdmin)).Build(), app: gristApp{enabled: true}}
			got, st := effectiveAdminEmail(context.Background(), r, tc.g)
			if st != nil || got != tc.want {
				t.Errorf("the pods get %q (step %v), want %q", got, st, tc.want)
			}
		})
	}
}
