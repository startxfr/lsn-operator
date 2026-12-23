/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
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
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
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

// The fake client enforces the resource-version precondition of a delete, not the UID one (controller-runtime v0.25.3): the tests
// below prove the resource-version part; the UID part, which controller-runtime sends to the API server, is verified by reading.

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

// TestAGeneratedSecretIsTakenOnlyByItsApp checks S2 of reviewer A and F2 of reviewer B: an app takes an existing <name>-generated
// Secret only when it controls it. Docs, Drive and the scanner never take another; a Messages takes one only on the two halves of
// a restore (the Secret names the UID of the Messages, the Messages names the UID of the Secret, and no other object controls it).
func TestAGeneratedSecretIsTakenOnlyByItsApp(t *testing.T) {
	scheme := recordScheme(t)
	isController := true
	owned := func(kind string, uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: kind, Name: "app", UID: uid,
			Controller: &isController}}
	}
	forApp := map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "a2"}
	for _, tc := range []struct {
		name        string
		messages    bool
		owners      []metav1.OwnerReference
		annotations map[string]string
		adopt       string
		taken       bool
	}{
		{name: "Docs, controlled by the app", owners: owned("Docs", "a2"), taken: true},
		{name: "Docs, of no app"},
		{name: "Docs, of the app of a Suite of the same name", owners: owned("Docs", "a1")},
		{name: "Docs, with both halves of a restore", annotations: forApp, adopt: "s1"},
		{name: "Messages, controlled by the app", messages: true, owners: owned("Messages", "a2"), taken: true},
		{name: "Messages, of no app", messages: true},
		{name: "Messages, the Secret half only", messages: true, annotations: forApp},
		{name: "Messages, the app half only", messages: true, adopt: "s1"},
		{name: "Messages, another Secret named by the app", messages: true, annotations: forApp, adopt: "s9"},
		{name: "Messages, the Secret names another app", messages: true,
			annotations: map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "a1"}, adopt: "s1"},
		{name: "Messages, both halves", messages: true, annotations: forApp, adopt: "s1", taken: true},
		{name: "Messages, both halves, controlled by another", messages: true, owners: owned("Messages", "a1"),
			annotations: forApp, adopt: "s1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a appObject
			var kind appKind
			if tc.messages {
				a, kind = &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "ns", UID: "a2"}}, messagesApp{}
			} else {
				a, kind = &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "ns", UID: "a2"}}, docsApp{}
			}
			if tc.adopt != "" {
				a.SetAnnotations(map[string]string{lasuitev1alpha1.AnnotationAdoptGenerated: tc.adopt})
			}
			name, _, _ := kind.generatedSecret("app")
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", UID: "s1",
				OwnerReferences: tc.owners, Annotations: tc.annotations}, Data: map[string][]byte{"k": []byte("known")}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(a, secret).Build()
			r := &appReconciler{Client: c, apiReader: c, scheme: scheme, app: kind}
			// What the pass set in memory (the spec that the Suite gives) must survive the take (S5 of the review of e1634845).
			a.GetAppSpec().Hostname = "in-memory.example.com"
			data, stop := r.generatedStep(context.Background(), a)
			if a.GetAppSpec().Hostname != "in-memory.example.com" {
				t.Errorf("the take read the app back over the spec of the pass")
			}
			if !tc.taken {
				if stop == nil || stop.reason != lasuitev1alpha1.ReasonPolicyRefused || data != nil {
					t.Fatalf("taken: %+v", stop)
				}
				if strings.Contains(stop.message, "known") {
					t.Errorf("the message holds a value: %s", stop.message)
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
			if !metav1.IsControlledBy(got, a) || got.Annotations[lasuitev1alpha1.AnnotationGeneratedFor] != "" {
				t.Errorf("after the take: owners %v, annotations %v", got.OwnerReferences, got.Annotations)
			}
			after := a.DeepCopyObject().(appObject)
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(a), after); err != nil {
				t.Fatal(err)
			}
			if after.GetAnnotations()[lasuitev1alpha1.AnnotationAdoptGenerated] != "" {
				t.Errorf("the app keeps %s", lasuitev1alpha1.AnnotationAdoptGenerated)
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

	var notControlled *secretNotControlledError
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, foreign.DeepCopy()).Build()
	r = &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.applyOwned(context.Background(), s, desired.DeepCopy()); !errors.As(err, &notControlled) {
		t.Errorf("the refusal is not a secretNotControlledError, which the Suite reports in its conditions: %v", err)
	}

	// Released by a Suite of that name with deletionPolicy Retain: no controller, the label of the Suite. Taken back with its
	// whole content replaced (F2 of lsn-security): a key planted in it does not survive.
	released := foreign.DeepCopy()
	released.ResourceVersion = ""
	released.Labels = map[string]string{infra.LabelSuite: s.Name}
	released.Data = map[string][]byte{"password": []byte("team"), "PLANTED": []byte("x")}
	released.Finalizers = []string{"example.com/planted"}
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
		if !tc.taken {
			continue
		}
		got := &corev1.Secret{}
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(tc.secret), got); err != nil {
			t.Fatal(err)
		}
		if !metav1.IsControlledBy(got, s) || len(got.Data) != 1 || string(got.Data["password"]) != "suite" || len(got.Finalizers) != 0 {
			t.Errorf("taken back without replacing its content: keys %d, controlled %v", len(got.Data), metav1.IsControlledBy(got, s))
		}
	}
}

// TestTheSuiteReadsAndDeletesOnlyItsOwnSecrets checks F3 of lsn-security: the keys of the file scanner and the apps Secret are
// used or deleted only when the Suite controls them.
func TestTheSuiteReadsAndDeletesOnlyItsOwnSecrets(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	// Every key is there: the Suite would write nothing, and would use the planted seeds as they are.
	planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: filescanner.KeysSecretName(s.Name), Namespace: "ns"},
		Data: map[string][]byte{filescanner.KeysSigningKey: []byte("known"), filescanner.KeysSigningKID: []byte("k"),
			filescanner.AppKey("docs"): []byte("known")}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, planted).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	var notControlled *secretNotControlledError
	if data, err := r.fileScannerKeys(context.Background(), s, []string{"docs"}); !errors.As(err, &notControlled) || data != nil {
		t.Errorf("the planted keys of the file scanner: %v", err)
	}

	// The apps Secret of Messages, of someone else, while the Suite runs no Drive: left alone.
	s.Spec.Apps.Drive = nil
	foreign := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-messages-apps", Namespace: "ns"}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, foreign).Build()
	r = &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.writeAppsSecrets(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(foreign), &corev1.Secret{}); err != nil {
		t.Errorf("a Secret of someone else was deleted: %v", err)
	}
	// Its own goes.
	isController := true
	own := foreign.DeepCopy()
	own.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s.Name,
		UID: s.UID, Controller: &isController}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, own).Build()
	r = &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.writeAppsSecrets(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(own), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Errorf("its own apps Secret is still there: %v", err)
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

// TestTheSuiteAppliesOnlyToTheAppThatItRead checks F4 of reviewer B: the cache holds the Docs of the Suite, the live object of that
// name is a Docs that a team made again since. The pass stops before it records or applies anything.
func TestTheSuiteAppliesOnlyToTheAppThatItRead(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.ResourceVersion = ""
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	team := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "ns", UID: "team2"}}
	team.Spec.Hostname = "team.example.com"
	var applies int
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, team).WithStatusSubresource(s).
		WithInterceptorFuncs(createOnly(&applies)).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	ctx := context.Background()
	if err := c.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	stale := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9).(*lasuitev1alpha1.Docs)
	stale.UID = "d1"
	isController := true
	stale.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
		Name: s.Name, UID: s.UID, Controller: &isController}}
	desired := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, a9)
	if _, err := r.putApp(ctx, s, app, desired, stale, app.kind.newObject()); err == nil {
		t.Error("a stale read of the app: no error")
	}
	got := &lasuitev1alpha1.Docs{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(team), got); err != nil {
		t.Fatal(err)
	}
	if applies != 0 || metav1.IsControlledBy(got, s) || got.Spec.Hostname != "team.example.com" || len(s.Status.CreatedApps) != 0 {
		t.Errorf("the team's Docs was touched: %d applies, controlled %v, record %v", applies, metav1.IsControlledBy(got, s),
			s.Status.CreatedApps)
	}
}

// TestADisabledAppThatIsGoingIsNotDeletedTwice checks F6 of reviewer B: a disabled app that a finalizer of someone else holds is
// deleted once; the next passes only forget its record, and say nothing more.
func TestADisabledAppThatIsGoingIsNotDeletedTwice(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	s.Spec.Apps.Messages = nil
	s.Status.CreatedApps = map[string]types.UID{"messages": "m1"}
	isController := true
	now := metav1.Now()
	going := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns", UID: "m1",
		DeletionTimestamp: &now, Finalizers: []string{"example.com/hold"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: s.Name, UID: s.UID, Controller: &isController}}}}
	deletes := 0
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, going).WithStatusSubresource(s).
		WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			deletes++
			return cl.Delete(ctx, obj, opts...)
		}}).Build()
	recorder := events.NewFakeRecorder(4)
	r := &SuiteReconciler{Client: c, Scheme: scheme, Recorder: recorder}
	read := &lasuitev1alpha1.Messages{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(going), read); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	app, _ := suiteAppFor(release.AppMessages, release.AppMessages)
	if err := r.deleteDisabledApp(context.Background(), s, app, read, true); err != nil {
		t.Fatal(err)
	}
	if deletes != 0 || len(recorder.Events) != 0 || len(s.Status.CreatedApps) != 0 {
		t.Errorf("%d deletes, %d events, record %v", deletes, len(recorder.Events), s.Status.CreatedApps)
	}
}

// TestAPlantedSecretDoesNotKeepADisabledAppRunning checks F1 of reviewer B: a Secret planted under the name of the apps Secret of
// Messages stops the step of the apps with an error that the Suite reports, and the app that the Suite no longer enables is still
// deleted.
func TestAPlantedSecretDoesNotKeepADisabledAppRunning(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	s.Spec.Apps.Docs = nil
	isController := true
	docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "ns", UID: "d1",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: s.Name, UID: s.UID, Controller: &isController}}}}
	planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-messages-apps", Namespace: "ns"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, docs, planted).WithStatusSubresource(s).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	_, _, err := r.reconcileApps(context.Background(), s, sp)
	var notControlled *secretNotControlledError
	if !errors.As(err, &notControlled) || notControlled.name != "acme-messages-apps" {
		t.Errorf("the planted apps Secret: %v", err)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(docs), &lasuitev1alpha1.Docs{}); !apierrors.IsNotFound(err) {
		t.Errorf("the disabled Docs is still there: %v", err)
	}
}

// TestATakeThatFailsLeavesNoHalfBehind checks M1 of reviewer B (fbe7acac): the half of a restore on the Messages goes before the
// Secret is taken, so a take that fails leaves nothing that one role could complete; and a half left on an app whose Secret is
// already its own is removed.
func TestATakeThatFailsLeavesNoHalfBehind(t *testing.T) {
	scheme := recordScheme(t)
	newPair := func() (*lasuitev1alpha1.Messages, *corev1.Secret) {
		m := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns", UID: "a2",
			Annotations: map[string]string{lasuitev1alpha1.AnnotationAdoptGenerated: "s1"}}}
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "messages-generated", Namespace: "ns", UID: "s1",
			Annotations: map[string]string{lasuitev1alpha1.AnnotationGeneratedFor: "a2"}}, Data: map[string][]byte{"k": []byte("v")}}
		return m, s
	}
	// The patch of the app fails: the Secret is not taken.
	m, sec := newPair()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(m, sec).WithInterceptorFuncs(interceptor.Funcs{
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return apierrors.NewInternalError(context.DeadlineExceeded)
		}}).Build()
	r := &appReconciler{Client: c, apiReader: c, scheme: scheme, app: messagesApp{}}
	if _, stop := r.generatedStep(context.Background(), m); stop == nil {
		t.Fatal("a failed patch of the app: taken anyway")
	}
	got := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(sec), got); err != nil {
		t.Fatal(err)
	}
	if metav1.GetControllerOf(got) != nil {
		t.Errorf("the Secret was taken although the half on the app is still there")
	}

	// The Secret is the app's already, the half on the app stays from an old restore: it is removed.
	m, sec = newPair()
	isController := true
	sec.Annotations = nil
	sec.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Messages",
		Name: "messages", UID: "a2", Controller: &isController}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(m, sec).Build()
	r = &appReconciler{Client: c, apiReader: c, scheme: scheme, app: messagesApp{}}
	if _, stop := r.generatedStep(context.Background(), m); stop != nil {
		t.Fatalf("its own Secret: %+v", stop)
	}
	after := &lasuitev1alpha1.Messages{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(m), after); err != nil {
		t.Fatal(err)
	}
	if after.Annotations[lasuitev1alpha1.AnnotationAdoptGenerated] != "" {
		t.Errorf("a stale half stays on the app")
	}
	// The pass goes on with the version that the patch made: its status is still written (F3 of reviewer B, e630e6f5).
	if m.ResourceVersion != after.ResourceVersion {
		t.Errorf("the app of the pass keeps version %s, the server has %s", m.ResourceVersion, after.ResourceVersion)
	}

	// The admin took the half on the app back after the pass read it: the take does not overrule it (F2).
	m, sec = newPair()
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(m, sec).Build()
	r = &appReconciler{Client: c, apiReader: c, scheme: scheme, app: messagesApp{}}
	read := &lasuitev1alpha1.Messages{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(m), read); err != nil {
		t.Fatal(err)
	}
	revoked := read.DeepCopy()
	revoked.Annotations = nil
	if err := c.Update(context.Background(), revoked); err != nil {
		t.Fatal(err)
	}
	if _, stop := r.generatedStep(context.Background(), read); stop == nil {
		t.Errorf("a half that the admin took back: taken anyway")
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(sec), got); err != nil {
		t.Fatal(err)
	}
	if metav1.GetControllerOf(got) != nil {
		t.Errorf("the Secret was taken on a half that the admin took back")
	}
}

// TestTheSuiteUsesNoPasswordOrHostThatSomeoneElseWrote checks M2 and L1 of reviewer B (fbe7acac): the password Secret of a
// dedicated OpenSearch and the object storage Secret that gives the scanner its hosts count only when the Suite controls them.
func TestTheSuiteUsesNoPasswordOrHostThatSomeoneElseWrote(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-search-admin", Namespace: "ns"},
		Data: map[string][]byte{"password": []byte("known-to-team")}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, planted).Build()
	var notControlled *secretNotControlledError
	key := client.ObjectKeyFromObject(planted)
	if got, err := generatedSecret(context.Background(), c, c, scheme, s, key, nil, nil); !errors.As(err, &notControlled) ||
		got != nil {
		t.Errorf("a planted password: %v", err)
	}
	// Released by a Suite of that name with Retain: the password of the kept cluster is taken back, and nothing else
	// (F1 of reviewer B, review of e630e6f5): the rest of its content is the Suite's.
	released := planted.DeepCopy()
	released.ResourceVersion = ""
	released.Labels = map[string]string{infra.LabelSuite: s.Name, "planted": "x"}
	released.Annotations = map[string]string{"planted": "x"}
	released.Finalizers = []string{"example.com/planted"}
	released.Data["PLANTED"], released.Data["username"] = []byte("x"), []byte("eve")
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, released).Build()
	labels := map[string]string{infra.LabelSuite: s.Name}
	if got, err := generatedSecret(context.Background(), c, c, scheme, s, key, labels, map[string]string{"username": "admin"}); err != nil ||
		string(got) != "known-to-team" {
		t.Errorf("a released password: %v", err)
	}
	taken := &corev1.Secret{}
	if err := c.Get(context.Background(), key, taken); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(taken, s) || len(taken.Data) != 2 || string(taken.Data["username"]) != "admin" ||
		len(taken.Annotations) != 0 || len(taken.Finalizers) != 0 || taken.Labels["planted"] != "" {
		t.Errorf("taken back with what was planted: keys %d, annotations %v, finalizers %v, labels %v", len(taken.Data),
			taken.Annotations, taken.Finalizers, taken.Labels)
	}
	// Released, but of another type, immutable, or with an owner reference that is not a controller (C-F4 of lsn-security).
	isController := false
	for name, change := range map[string]func(*corev1.Secret){
		"of another type": func(x *corev1.Secret) { x.Type = corev1.SecretTypeBasicAuth },
		"immutable":       func(x *corev1.Secret) { immutable := true; x.Immutable = &immutable },
	} {
		odd := planted.DeepCopy()
		odd.ResourceVersion = ""
		odd.Labels = map[string]string{infra.LabelSuite: s.Name}
		change(odd)
		c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, odd).Build()
		if _, err := generatedSecret(context.Background(), c, c, scheme, s, key, labels, nil); !errors.As(err, &notControlled) {
			t.Errorf("a released Secret %s: %v", name, err)
		}
	}
	other := planted.DeepCopy()
	other.ResourceVersion = ""
	other.Labels = map[string]string{infra.LabelSuite: s.Name}
	other.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "x1", Controller: &isController}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, other).Build()
	if _, err := generatedSecret(context.Background(), c, c, scheme, s, key, labels, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), key, taken); err != nil {
		t.Fatal(err)
	}
	if len(taken.OwnerReferences) != 1 || !metav1.IsControlledBy(taken, s) {
		t.Errorf("an owner reference that is not a controller survives the take: %v", taken.OwnerReferences)
	}
	// Released, without a password: refused before anything is taken.
	empty := planted.DeepCopy()
	empty.ResourceVersion, empty.Data = "", nil
	empty.Labels = map[string]string{infra.LabelSuite: s.Name}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, empty).Build()
	if _, err := generatedSecret(context.Background(), c, c, scheme, s, key, labels, nil); !errors.As(err, &notControlled) {
		t.Errorf("a released Secret without a password: %v", err)
	}
	if err := c.Get(context.Background(), key, taken); err != nil || metav1.GetControllerOf(taken) != nil {
		t.Errorf("taken before the check of its password: %v", err)
	}

	host := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-object-storage", Namespace: "ns"},
		Data: map[string][]byte{"endpoint": []byte("https://planted.example.org")}}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, host).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	if hosts, err := r.objectStorageHosts(context.Background(), s, []string{"docs"}); err != nil || len(hosts) != 0 {
		t.Errorf("the host of a Secret of someone else: %v %v", hosts, err)
	}
}

// TestTheGuardOfAnAppChecksTheTechnicalDomain checks A-S3 of lsn-security (fbe7acac): the guardrails of the platform, read again for
// each app, take the technical domain of a Messages with its hostname and its mail domains.
func TestTheGuardOfAnAppChecksTheTechnicalDomain(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	sp.Spec.AllowedDomains = []string{"example.com", "*.example.com"}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns).Build()
	r := &appReconciler{Client: c, app: messagesApp{}}
	m := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns"}}
	m.Spec.Hostname = "messages.example.com"
	m.Spec.TechnicalDomain = "mail.example.com"
	if refusal, err := r.guardApp(context.Background(), m, s, func(string, bool, string, string) {}); err != nil || refusal != nil {
		t.Errorf("an allowed technical domain: %v %v", refusal, err)
	}
	m.Spec.TechnicalDomain = "mail.example.org"
	refusal, err := r.guardApp(context.Background(), m, s, func(string, bool, string, string) {})
	if err != nil || refusal == nil || refusal.Reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("a technical domain outside allowedDomains: %v %v", refusal, err)
	}
}

// TestASecretPlantedBetweenTheReadAndTheWriteIsNotTaken checks F4 of reviewer B (e630e6f5): the reads of the Suite find no Secret,
// someone makes one at that moment, and the Suite creates rather than applies: the create fails, the Secret stays as it was.
func TestASecretPlantedBetweenTheReadAndTheWriteIsNotTaken(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-database", Namespace: "ns"},
		Data: map[string][]byte{"password": []byte("team"), "PLANTED": []byte("x")}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, planted).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && key.Name == planted.Name {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
			}
			return cl.Get(ctx, key, obj, opts...)
		}}).Build()
	r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
	err := r.applyOwned(context.Background(), s, &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: planted.Name, Namespace: "ns"}, Data: map[string][]byte{"password": []byte("suite")}})
	if !apierrors.IsAlreadyExists(err) {
		t.Errorf("a Secret made between the read and the write: %v, want AlreadyExists", err)
	}
	// The reads of the test go around the Get that hides it: a List.
	list := &corev1.SecretList{}
	if err := c.List(context.Background(), list, client.InNamespace("ns")); err != nil || len(list.Items) != 1 {
		t.Fatalf("Secrets: %v %d", err, len(list.Items))
	}
	got := list.Items[0]
	if metav1.GetControllerOf(&got) != nil || string(got.Data["password"]) != "team" || string(got.Data["PLANTED"]) != "x" {
		t.Errorf("the Secret made between the read and the write was taken: controller %v, keys %d", metav1.GetControllerOf(&got),
			len(got.Data))
	}
}

// TestAClientThatGoesTakesOnlyItsOwnSecret checks C-2 of reviewer C (e630e6f5): the client Secret of a client that the Suite no
// longer has is deleted only when the Suite controls it.
func TestAClientThatGoesTakesOnlyItsOwnSecret(t *testing.T) {
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	isController := true
	for _, tc := range []struct {
		name    string
		owners  []metav1.OwnerReference
		deleted bool
	}{
		{name: "of the Suite", owners: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: s.Name, UID: s.UID, Controller: &isController}}, deleted: true},
		{name: "of someone else"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-old-oidc", Namespace: "ns", OwnerReferences: tc.owners}}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sec).Build()
			r := &SuiteReconciler{Client: c, APIReader: c, Scheme: scheme}
			admin := keycloak.NewFake()
			if err := admin.CreateRealm(context.Background(), keycloak.Realm{Name: "realm"}); err != nil {
				t.Fatal(err)
			}
			client := keycloak.OIDCClient{ClientID: "old", Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}
			id, err := admin.CreateClient(context.Background(), "realm", client)
			if err != nil {
				t.Fatal(err)
			}
			client.ID = id
			if _, err := r.deleteUnwantedClients(context.Background(), admin, s, "realm", []keycloak.OIDCClient{client},
				map[string]bool{}); err != nil {
				t.Fatal(err)
			}
			err = c.Get(context.Background(), client2key(sec), &corev1.Secret{})
			if gone := apierrors.IsNotFound(err); gone != tc.deleted {
				t.Errorf("deleted %v, want %v (%v)", gone, tc.deleted, err)
			}
		})
	}
}

func client2key(o client.Object) client.ObjectKey { return client.ObjectKeyFromObject(o) }

// TestTheAccessToOpenSearchGoesByUID checks F6 of reviewer B (e630e6f5) and C-F4: the Secret of the OpenSearch user of a Suite, in
// the platform namespace, is deleted with the UID of the object read.
func TestTheAccessToOpenSearchGoesByUID(t *testing.T) {
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	sp.Spec.Namespace = "platform"
	user := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "platform", Name: infra.OpenSearchUserSecretName(s.Namespace, s.Name),
		UID: "user1", Labels: infra.Labels(s.Name)}}
	var preconditions []*metav1.Preconditions
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, user).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			o := &client.DeleteOptions{}
			o.ApplyOptions(opts)
			preconditions = append(preconditions, o.Preconditions)
			return cl.Delete(ctx, obj, opts...)
		}}).Build()
	r := &SuiteReconciler{Client: c, Scheme: scheme}
	if err := r.deleteOpenSearchAccess(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(preconditions) != 1 || preconditions[0] == nil || preconditions[0].UID == nil || *preconditions[0].UID != "user1" {
		t.Errorf("the delete of the user Secret: preconditions %v", preconditions)
	}
}
