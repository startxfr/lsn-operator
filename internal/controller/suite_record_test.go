/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// The record of the apps of a Suite against stale reads and conflicts (lsn-security review of P4, reviewer B: R1, R2, R3, N1).

func recordScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// TestADisabledAppIsDeletedOnlyAsItWasRead checks R1: the cache holds the old Messages of the Suite (m1), and the object of that
// name is now a standalone Messages of a team (m2). The delete holds for m1 only: m2 and its salt key stay, and no event says that
// Messages was deleted.
func TestADisabledAppIsDeletedOnlyAsItWasRead(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	s.Spec.Apps.Messages = nil
	isController := true
	live := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns", UID: "m2"}}
	stale := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns", UID: "m1",
		ResourceVersion: "1", OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(),
			Kind: "Suite", Name: s.Name, UID: s.UID, Controller: &isController}}}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, live).WithStatusSubresource(s).Build()
	recorder := events.NewFakeRecorder(4)
	r := &SuiteReconciler{Client: c, Scheme: scheme, Recorder: recorder}
	app, _ := suiteAppFor(release.AppMessages, release.AppMessages)
	err := r.deleteDisabledApp(context.Background(), s, app, stale, true)
	if !apierrors.IsConflict(err) {
		t.Errorf("a delete from a stale read: %v, want a Conflict that reads again", err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(live), &lasuitev1alpha1.Messages{}); err != nil {
		t.Errorf("the standalone Messages m2 is gone: %v", err)
	}
	if len(recorder.Events) != 0 {
		t.Errorf("an event for a delete that did not happen: %s", <-recorder.Events)
	}

	// The very object that was read is deleted, with its event.
	gone := live.DeepCopy()
	gone.UID, gone.OwnerReferences = "m3", stale.OwnerReferences
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, gone).WithStatusSubresource(s).Build()
	r = &SuiteReconciler{Client: c, Scheme: scheme, Recorder: recorder}
	read := &lasuitev1alpha1.Messages{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(gone), read); err != nil {
		t.Fatal(err)
	}
	if err := r.deleteDisabledApp(context.Background(), s, app, read, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(gone), read); !apierrors.IsNotFound(err) {
		t.Errorf("the Messages of the Suite is still there: %v", err)
	}
	if len(recorder.Events) != 1 {
		t.Errorf("%d events, want MessagesDeleted", len(recorder.Events))
	}
}

// createOnly gives each created object a UID, as the API server does, and counts the applies.
func createOnly(applies *int) interceptor.Funcs {
	return interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if obj.GetUID() == "" {
				obj.SetUID(types.UID("uid-" + obj.GetName()))
			}
			return cl.Create(ctx, obj, opts...)
		},
		Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			*applies++
			return cl.Apply(ctx, obj, opts...)
		},
	}
}

// TestACreatedAppIsRecordedThroughAConflict checks R2: the status write that records a created app meets a Conflict (someone wrote
// the Suite in between, here a new hostname of Docs). The record is written again over a fresh read, so the next pass applies the
// new spec instead of an AppConflict for good.
func TestACreatedAppIsRecordedThroughAConflict(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.ResourceVersion = ""
	conflicts := 1
	var applies int
	funcs := createOnly(&applies)
	funcs.SubResourceUpdate = func(ctx context.Context, cl client.Client, sub string, obj client.Object,
		opts ...client.SubResourceUpdateOption) error {
		if conflicts > 0 {
			conflicts--
			// The writer that wins: a new hostname for Docs.
			fresh := &lasuitev1alpha1.Suite{}
			if err := cl.Get(ctx, client.ObjectKeyFromObject(obj), fresh); err != nil {
				return err
			}
			fresh.Spec.Apps.Docs.Hostname = "docs2.example.com"
			if err := cl.Update(ctx, fresh); err != nil {
				return err
			}
			return apierrors.NewConflict(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suites"}, obj.GetName(), nil)
		}
		return cl.SubResource(sub).Update(ctx, obj, opts...)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp).WithStatusSubresource(s).WithInterceptorFuncs(funcs).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	ctx := context.Background()
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	desired := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9)
	conflict, err := r.putApp(ctx, s, app, desired, nil, app.kind.newObject())
	if err != nil || conflict != "" {
		t.Fatalf("first pass: %q %v", conflict, err)
	}
	if applies != 0 {
		t.Errorf("the first pass applied %d times: a resource that the cache does not see is created, never applied", applies)
	}
	stored := &lasuitev1alpha1.Suite{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.CreatedApps["docs"] != "uid-docs" {
		t.Fatalf("the created Docs is not recorded through the Conflict: %v", stored.Status.CreatedApps)
	}
	if s.ResourceVersion == stored.ResourceVersion {
		t.Errorf("the pass took the version of a Suite that changed under it: its last write must fail")
	}

	// The next pass, on the new spec: the Docs is recorded, so the new hostname is applied.
	existing := app.kind.newObject()
	if err := c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "docs"}, existing); err != nil {
		t.Fatal(err)
	}
	desired = suiteAppObject(stored, sp, app, stored.Spec.Apps.Docs, false, a9)
	current := app.kind.newObject()
	conflict, err = r.putApp(ctx, stored, app, desired, existing, current)
	if err != nil || conflict != "" {
		t.Fatalf("second pass: %q %v", conflict, err)
	}
	if current.GetAppSpec().Hostname != "docs2.example.com" {
		t.Errorf("the new hostname is not applied: %s", current.GetAppSpec().Hostname)
	}
}

// TestAStaleNotFoundDoesNotAdoptATeamApp checks R3: the cache has not seen the standalone Docs that a team just created. The Suite
// creates, the create fails with AlreadyExists, and the team's Docs is neither taken over nor recorded.
func TestAStaleNotFoundDoesNotAdoptATeamApp(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.ResourceVersion = ""
	team := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "ns", UID: "team1"}}
	team.Spec.Hostname = "team.example.com"
	team.Spec.Version = a9
	var applies int
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, team).WithStatusSubresource(s).
		WithInterceptorFuncs(createOnly(&applies)).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	ctx := context.Background()
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	desired := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9)
	_, err := r.putApp(ctx, s, app, desired, nil, app.kind.newObject())
	if !apierrors.IsAlreadyExists(err) {
		t.Errorf("a create over the team's Docs: %v, want AlreadyExists", err)
	}
	got := &lasuitev1alpha1.Docs{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(team), got); err != nil {
		t.Fatal(err)
	}
	stored := &lasuitev1alpha1.Suite{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), stored); err != nil {
		t.Fatal(err)
	}
	if metav1.IsControlledBy(got, s) || got.Spec.Hostname != "team.example.com" || len(stored.Status.CreatedApps) != 0 {
		t.Errorf("the team's Docs was taken over: controlled %v, hostname %s, record %v", metav1.IsControlledBy(got, s),
			got.Spec.Hostname, stored.Status.CreatedApps)
	}
}

// TestARecordedV010DriveWaitsForItsTurn checks N1 of reviewer B: a Drive of v0.10 recorded at the upgrade, waiting for its turn,
// keeps what v0.10 wrote until the Suite applies its own spec. It waits; it is not a refusal.
func TestARecordedV010DriveWaitsForItsTurn(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	app, _ := suiteAppFor(release.AppDrive, release.AppDrive)
	want := suiteAppObject(s, sp, app, s.Spec.Apps.Drive, false, a9)
	have := want.DeepCopyObject().(*lasuitev1alpha1.Drive)
	have.UID = "dr1"
	have.Spec.SuiteValues = v010DriveSDKValues(s, want.GetAppSpec().SuiteValues)
	s.Status.CreatedApps = map[string]types.UID{"drive": "dr1"}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build()
	r := &appReconciler{Client: c, app: driveApp{}}
	st := r.suiteManagedStep(context.Background(), have, s, func(string, bool, string, string) {})
	if st == nil || st.state != stateProgressing {
		t.Errorf("a recorded v0.10 Drive waiting for its turn: %+v, want Progressing", st)
	}
}

// TestAGeneratedSecretIsTakenOnlyByItsApp checks S2 of reviewer A: an app takes an existing <name>-generated Secret only when it
// controls it, or when an admin names its UID in AnnotationGeneratedFor; it then becomes its controller.
func TestAGeneratedSecretIsTakenOnlyByItsApp(t *testing.T) {
	scheme := recordScheme(t)
	d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "ns", UID: "d2"}}
	d.SetGroupVersionKind(lasuitev1alpha1.GroupVersion.WithKind("Docs"))
	isController := true
	owned := func(uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Docs", Name: "docs", UID: uid,
			Controller: &isController}}
	}
	for _, tc := range []struct {
		name        string
		owners      []metav1.OwnerReference
		annotations map[string]string
		taken       bool
	}{
		{name: "controlled by the app", owners: owned("d2"), taken: true},
		{name: "of no app (a team, a restore)"},
		{name: "of the app of a Suite of the same name", owners: owned("d1")},
		{name: "named for another app", annotations: map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "d1"}},
		{name: "named for this app", annotations: map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "d2"}, taken: true},
		{name: "named for this app, controlled by another", owners: owned("d1"),
			annotations: map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "d2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "docs-generated", Namespace: "ns",
				OwnerReferences: tc.owners, Annotations: tc.annotations}, Data: map[string][]byte{"k": []byte("known")}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(d, secret).Build()
			r := &appReconciler{Client: c, apiReader: c, scheme: scheme, app: docsApp{}}
			data, stop := r.generatedStep(context.Background(), d)
			if !tc.taken {
				if stop == nil || stop.reason != lasuitev1alpha1.ReasonPolicyRefused || data != nil {
					t.Fatalf("taken: %+v", stop)
				}
				return
			}
			if stop != nil || string(data["k"]) != "known" {
				t.Fatalf("not taken: %+v", stop)
			}
			got := &corev1.Secret{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), got); err != nil {
				t.Fatal(err)
			}
			if !metav1.IsControlledBy(got, d) || got.Annotations[lasuitev1alpha1.AnnotationGeneratedFor] != "" {
				t.Errorf("after the take: owners %v, annotations %v", got.OwnerReferences, got.Annotations)
			}
		})
	}
}

// TestAStandaloneAppCannotTakeTheNameOfASuiteApp checks S2 of reviewer A: a standalone app named like an app that a Suite of its
// namespace enables is refused, whatever its kind.
func TestAStandaloneAppCannotTakeTheNameOfASuiteApp(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).Build()
	r := &appReconciler{Client: c, app: driveApp{}}
	named := func(name, namespace string) *lasuitev1alpha1.Drive {
		return &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	}
	if st := r.nameOfASuiteApp(context.Background(), named("docs", "ns")); st == nil || st.reason != lasuitev1alpha1.ReasonPolicyRefused {
		t.Errorf("a standalone Drive named docs: %+v", st)
	}
	if st := r.nameOfASuiteApp(context.Background(), named("drive", "ns")); st == nil {
		t.Errorf("a standalone Drive named drive: accepted")
	}
	if st := r.nameOfASuiteApp(context.Background(), named("team-drive", "ns")); st != nil {
		t.Errorf("another name: %+v", st)
	}
	if st := r.nameOfASuiteApp(context.Background(), named("docs", "other")); st != nil {
		t.Errorf("another namespace: %+v", st)
	}
	s.Spec.Apps.Docs.Enabled = false
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).Build()
	r = &appReconciler{Client: c, app: driveApp{}}
	if st := r.nameOfASuiteApp(context.Background(), named("docs", "ns")); st != nil {
		t.Errorf("the name of an app that the Suite does not enable: %+v", st)
	}
}

// TestTheSuiteTakesOverNoSecretOfSomeoneElse checks S3 of reviewer A: a Secret of the name of a connection Secret of the Suite that
// the Suite does not control is not applied over.
func TestTheSuiteTakesOverNoSecretOfSomeoneElse(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	isController := true
	foreign := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-database", Namespace: "ns"},
		Data: map[string][]byte{"password": []byte("team")}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, foreign).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	desired := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-database", Namespace: "ns"}, Data: map[string][]byte{"password": []byte("suite")}}
	if err := r.applyOwned(context.Background(), s, desired.DeepCopy()); err == nil {
		t.Errorf("the Suite applied over a Secret of someone else")
	}
	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(foreign), got); err != nil {
		t.Fatal(err)
	}
	if string(got.Data["password"]) != "team" || metav1.IsControlledBy(got, s) {
		t.Errorf("the Secret was taken over: %v", got.OwnerReferences)
	}
	mine := foreign.DeepCopy()
	mine.ResourceVersion = ""
	mine.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s.Name,
		UID: s.UID, Controller: &isController}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, mine).Build()
	r = &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.applyOwned(context.Background(), s, desired.DeepCopy()); err != nil {
		t.Errorf("the Suite cannot apply its own Secret: %v", err)
	}

	// Released by a Suite of that name with deletionPolicy Retain: no controller, the label of the Suite. Taken back.
	released := foreign.DeepCopy()
	released.ResourceVersion = ""
	released.Labels = map[string]string{infra.LabelSuite: s.Name}
	other := released.DeepCopy()
	other.Labels[infra.LabelSuite] = "another"
	for _, tc := range []struct {
		secret *corev1.Secret
		taken  bool
	}{{released, true}, {other, false}} {
		c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, tc.secret).Build()
		r = &SuiteReconciler{Client: c, Scheme: scheme}
		if err := r.applyOwned(context.Background(), s, desired.DeepCopy()); (err == nil) != tc.taken {
			t.Errorf("a Secret labelled for the Suite %s: %v", tc.secret.Labels[infra.LabelSuite], err)
		}
	}
}

// TestAStandaloneAppStopsOnAMissingSecret checks N2 of reviewer B: a connection Secret that cannot be found stops the check of the
// Secrets of a standalone app, instead of being left to a later read that a Secret made in between would pass unchecked.
func TestAStandaloneAppStopsOnAMissingSecret(t *testing.T) {
	scheme := recordScheme(t)
	mine := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "mine-db", Namespace: "ns"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(mine).Build()
	r := &appReconciler{Client: c, app: docsApp{}}
	d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "team-docs", Namespace: "ns"}}
	d.Spec.Connections = lasuitev1alpha1.AppConnections{Database: &corev1.LocalObjectReference{Name: "mine-db"},
		Cache: &corev1.LocalObjectReference{Name: "mine-cache"}}
	st := r.ownSecretsOnly(context.Background(), d, func(string, bool, string, string) {})
	if st == nil || st.reason != lasuitev1alpha1.ReasonConnectionMissing || !strings.Contains(st.message, "mine-cache") {
		t.Errorf("a missing connection Secret: %+v", st)
	}
	if err := c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "mine-cache", Namespace: "ns"}}); err != nil {
		t.Fatal(err)
	}
	if st := r.ownSecretsOnly(context.Background(), d, func(string, bool, string, string) {}); st != nil {
		t.Errorf("every Secret of the team is there: %+v", st)
	}
}

// TestTheSuiteCarriesOnWithItsOwnAppThatTheCacheMissed checks S-3 of the independent review: the cache has not seen the app that
// the Suite created and recorded in its last pass. The create meets AlreadyExists, the live object is the Suite's and recorded, so
// the pass applies instead of stopping.
func TestTheSuiteCarriesOnWithItsOwnAppThatTheCacheMissed(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.ResourceVersion = ""
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	mine := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9).(*lasuitev1alpha1.Docs)
	mine.UID = "d1"
	isController := true
	mine.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
		Name: s.Name, UID: s.UID, Controller: &isController}}
	s.Status.CreatedApps = map[string]types.UID{"docs": "d1"}
	var applies int
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, mine).WithStatusSubresource(s).
		WithInterceptorFuncs(createOnly(&applies)).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	ctx := context.Background()
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	desired := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9)
	conflict, err := r.putApp(ctx, s, app, desired, nil, app.kind.newObject())
	if err != nil || conflict != "" || applies != 1 {
		t.Errorf("its own app, missed by the cache: %q %v, %d applies", conflict, err, applies)
	}
}

// TestACreatedAppThatCannotBeRecordedGoes checks S-4 of the independent review: when the record of a created app cannot be written,
// the app is deleted by its UID, so that no controlled and unrecorded app is left to become an AppConflict.
func TestACreatedAppThatCannotBeRecordedGoes(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.ResourceVersion = ""
	var applies int
	funcs := createOnly(&applies)
	funcs.SubResourceUpdate = func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
		return apierrors.NewInternalError(context.DeadlineExceeded)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp).WithStatusSubresource(s).WithInterceptorFuncs(funcs).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	ctx := context.Background()
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	desired := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9)
	if _, err := r.putApp(ctx, s, app, desired, nil, app.kind.newObject()); err == nil {
		t.Fatal("a record that cannot be written is not an error")
	}
	err := c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "docs"}, &lasuitev1alpha1.Docs{})
	if !apierrors.IsNotFound(err) {
		t.Errorf("the unrecorded Docs is still there: %v", err)
	}
}
