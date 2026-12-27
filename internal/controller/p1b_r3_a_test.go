/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer A, round 3 of the v0.11.4 package (rel0114c, release/0.11 529ecfdf, read-only tree
// of reviewer A, file zz_reva3_test.go): specs on the rebuilt P1b fix (A1, A2 (a) (b')
// (c), condition 5); A3-S1, A3-S2 and A3-S3 of lsn-main's round-3 fix list. Fake data only (example.org, fake-*). Each test asserts
// the SAFE behaviour. Adapted anchors:
//   - TestRevA3GoingTeamNamespaceAndAPlatformThatCannotLabel is inverted into TestRevA3GoingTeamNamespaceIsHeldUntilV012: the hold is
//     the known liveness residual A3-N6, which lsn-main ruled into the docs for v0.11.4 and the code for v0.12; the spec pins it so
//     that the v0.12 fix flips it on purpose;
//   - the comment of TestRevA3DeleteUsesThePlatformItChecked names the fix (A1'), not the old line numbers.
//   - TestRevA3BPrimeDeleteDoesNothingOutsideTheTeamNamespace is split, for gocyclo, into revA3BPrimeRun, revA3BPrimeControl and
//     revA3BPrimeReleased, with the same setup and the same assertions.
//   - revA3Enrich takes no namespace (every caller gave the taken one; unparam, round 4).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

const revA3Team = "fake-team"

// revA3Wrap records every call that goes through inner (who is "client" or "reader"): the verb, the Go type, namespace/name.
func revA3Wrap(inner client.WithWatch, who string, log *[]string) client.WithWatch {
	rec := func(verb string, obj any, ns, name string) {
		*log = append(*log, fmt.Sprintf("%s %s %T %s/%s", who, verb, obj, ns, name))
	}
	return interceptor.NewClient(inner, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			rec("get", obj, key.Namespace, key.Name)
			return cl.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			rec("list", list, lo.Namespace, "*")
			return cl.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			rec("create", obj, obj.GetNamespace(), obj.GetName())
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			rec("update", obj, obj.GetNamespace(), obj.GetName())
			return cl.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			rec("patch", obj, obj.GetNamespace(), obj.GetName())
			return cl.Patch(ctx, obj, patch, opts...)
		},
		Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			rec("delete", obj, obj.GetNamespace(), obj.GetName())
			return cl.Delete(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			lo := &client.DeleteAllOfOptions{}
			lo.ApplyOptions(opts)
			rec("deleteallof", obj, lo.Namespace, "*")
			return cl.DeleteAllOf(ctx, obj, opts...)
		},
		Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			ns, ok := revAApplyNamespace(obj)
			if !ok {
				ns = "?"
			}
			rec("apply", obj, ns, "?")
			return cl.Apply(ctx, obj, opts...)
		},
		SubResourceCreate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, subObj client.Object,
			opts ...client.SubResourceCreateOption) error {
			rec("create/"+sub, obj, obj.GetNamespace(), obj.GetName())
			return cl.SubResource(sub).Create(ctx, obj, subObj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			rec("update/"+sub, obj, obj.GetNamespace(), obj.GetName())
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			rec("patch/"+sub, obj, obj.GetNamespace(), obj.GetName())
			return cl.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
}

// revA3Enrich gives the platform of the world a managed Keycloak (the operator manages the realms), the Secret of its operator client
// in ns, and the OpenSearch user Secret of the Suite in ns, made by the Suite: the platform side of the delete then has work, which
// reads a platform credential (the operator client) and logs in to Keycloak, and deletes the OpenSearch user Secret.
func revA3Enrich(t *testing.T, w *p1bWorld) {
	ns := p1bTaken // every caller enriches the taken namespace (unparam)
	t.Helper()
	ctx := context.Background()
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	sp.Spec.Identity.Keycloak.Managed = true
	if err := w.cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	for _, sec := range []*corev1.Secret{
		{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(sp.Name)},
			Data: map[string][]byte{keyClientID: []byte("fake-operator-client"), keyClientSecret: []byte("fake-operator-secret")}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: infra.OpenSearchUserSecretName(revA3Team, w.suite.Name),
			Labels: infra.Labels(w.suite.Name)}, Data: map[string][]byte{"password": []byte("fake-os-pass")}},
	} {
		if err := w.cl.Create(ctx, sec); err != nil {
			t.Fatal(err)
		}
	}
	w.touches = nil
}

// revA3Outside are the calls of log that the delete of a Suite with no platform side may not make: anything that is not in the
// namespace of the Suite, apart from one read of the SuitePlatform, the live read of its namespace, and the read of the namespace of
// the Suite.
func revA3Outside(log []string) (outside []string, platformReads int) {
	for _, l := range log {
		switch {
		case strings.HasPrefix(l, "client get *v1alpha1.SuitePlatform /fake-taker"):
			platformReads++
		case strings.HasPrefix(l, "reader get *v1.Namespace /"+p1bTaken):
		case strings.HasSuffix(l, " /"+revA3Team) && strings.Contains(l, " get *v1.Namespace "):
		case strings.Contains(l, " "+revA3Team+"/"):
		default:
			outside = append(outside, l)
		}
	}
	return outside, platformReads
}

// TestRevA3BPrimeDeleteDoesNothingOutsideTheTeamNamespace (conditions 1, 2 and 3 of design (b'), and (a), (c) of A2): a Suite of a
// platform with a managed Keycloak and real platform-side work (the operator client Secret and the Suite's OpenSearch user Secret in
// the platform namespace). Every call of the Client and of the APIReader is recorded (Apply, DeleteAllOf and the status subresource
// included). In each release case the delete reads the SuitePlatform once, reads the platform namespace only live, makes no other
// call outside the namespace of the Suite, logs in nowhere, leaves the OpenSearch user Secret where it is, keeps the data of a Retain
// Suite (owner reference dropped), and the Warning names what is left and never a relabel. The control (its own label) must make
// calls in the platform namespace, log in to Keycloak and delete the OpenSearch user Secret: the net sees a platform-side step.
func TestRevA3BPrimeDeleteDoesNothingOutsideTheTeamNamespace(t *testing.T) {
	cases := []revA3BPrimeCase{
		{c: p1bStops[0]}, {c: p1bStops[1]}, {c: p1bStops[4]}, {c: p1bStops[8]}, // (b')
		{c: p1bStops[5]},                      // (a)
		{c: p1bStops[2], platformGoing: true}, // (c), the platform being deleted
		{c: p1bOwn},                           // the control
	}
	for _, x := range cases {
		for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain, lasuitev1alpha1.DeletionPolicyDelete} {
			t.Run(fmt.Sprintf("%s, platform going %v, %s", x.c.name, x.platformGoing, policy), func(t *testing.T) {
				x.policy = policy
				got := revA3BPrimeRun(t, x)
				if x.c == p1bOwn {
					revA3BPrimeControl(t, x, got)
					return
				}
				revA3BPrimeReleased(t, x, got)
			})
		}
	}
}

// revA3BPrimeCase is a case of TestRevA3BPrimeDeleteDoesNothingOutsideTheTeamNamespace.
type revA3BPrimeCase struct {
	c             p1bCase
	platformGoing bool
	policy        lasuitev1alpha1.DeletionPolicy
}

// revA3BPrimeResult is what one delete pass of a case did.
type revA3BPrimeResult struct {
	err                  error
	gerr, osErr, keptErr error
	released             bool
	finalizers           []string
	outside, touches     []string
	sent, log, evs       []string
	platformReads        int
	keptOwnerReferences  int
}

// revA3BPrimeRun builds the world of a case (a managed Keycloak and the OpenSearch user Secret in the platform namespace, the kept
// data of the Suite in its namespace), runs one delete pass with every call recorded, and reads what it did.
func revA3BPrimeRun(t *testing.T, x revA3BPrimeCase) revA3BPrimeResult {
	t.Helper()
	ctx := context.Background()
	w := newP1bWorld(t, x.c, true)
	if !x.c.missing {
		revA3Enrich(t, w)
	}
	s := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), s); err != nil {
		t.Fatal(err)
	}
	s.Spec.DeletionPolicy = x.policy
	if err := w.cl.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	data := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: revA3Team, Name: "fake-suite-kept-data",
		Labels: map[string]string{infra.LabelSuite: s.Name},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: s.Name, UID: s.UID}}}, Data: map[string][]byte{"password": []byte("fake-team-data")}}
	if err := w.cl.Create(ctx, data); err != nil {
		t.Fatal(err)
	}
	if x.platformGoing {
		sp := &lasuitev1alpha1.SuitePlatform{}
		if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
			t.Fatal(err)
		}
		sp.Finalizers = []string{lasuitev1alpha1.Finalizer}
		if err := w.cl.Update(ctx, sp); err != nil {
			t.Fatal(err)
		}
		if err := w.cl.Delete(ctx, sp); err != nil {
			t.Fatal(err)
		}
	}
	w.touches = nil
	var out revA3BPrimeResult
	rec := events.NewFakeRecorder(64)
	r := w.suiteReconciler(&out.sent, rec)
	r.Client = revA3Wrap(w.cl, "client", &out.log)
	r.APIReader = revA3Wrap(w.reader, "reader", &out.log)
	_, out.err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	out.touches = append([]string(nil), w.touches...)
	got := &lasuitev1alpha1.Suite{}
	out.gerr = w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got)
	out.finalizers = got.Finalizers
	out.released = apierrors.IsNotFound(out.gerr) || out.gerr == nil && !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer)
	out.osErr = w.cl.Get(ctx, client.ObjectKey{Namespace: p1bTaken, Name: infra.OpenSearchUserSecretName(revA3Team, s.Name)},
		&corev1.Secret{})
	out.outside, out.platformReads = revA3Outside(out.log)
	kept := &corev1.Secret{}
	out.keptErr = w.cl.Get(ctx, client.ObjectKeyFromObject(data), kept)
	out.keptOwnerReferences = len(kept.OwnerReferences)
	for len(rec.Events) > 0 {
		out.evs = append(out.evs, <-rec.Events)
	}
	return out
}

// revA3BPrimeControl checks the control (its own label): the net must see a platform-side step.
func revA3BPrimeControl(t *testing.T, x revA3BPrimeCase, got revA3BPrimeResult) {
	t.Helper()
	// Only deletionPolicy Delete deletes the realm, so only it logs in to Keycloak.
	loginWanted := x.policy == lasuitev1alpha1.DeletionPolicyDelete
	if !got.released || len(got.outside) == 0 || len(got.touches) == 0 || loginWanted && len(got.sent) == 0 ||
		!apierrors.IsNotFound(got.osErr) {
		t.Errorf("control: released %v, outside %v, touches %v, sent %v, OpenSearch user Secret %v (err %v): the net does not see "+
			"a platform-side step", got.released, got.outside, got.touches, got.sent, got.osErr, got.err)
	}
}

// revA3BPrimeReleased checks a release case: released, nothing outside the team namespace, one read of the platform, the data of a
// Retain Suite kept, and a Warning that names what is left and never a relabel.
func revA3BPrimeReleased(t *testing.T, x revA3BPrimeCase, got revA3BPrimeResult) {
	t.Helper()
	if got.err != nil || !got.released {
		t.Errorf("not released: err %v, get %v, finalizers %v", got.err, got.gerr, got.finalizers)
	}
	if len(got.outside) > 0 || len(got.touches) > 0 || len(got.sent) > 0 {
		t.Errorf("a platform-side call: outside the team namespace %v, touches %v, sent %v", got.outside, got.touches, got.sent)
	}
	if got.platformReads != 1 {
		t.Errorf("the delete read the SuitePlatform %d times, want 1 (A1): %v", got.platformReads, got.log)
	}
	if !x.c.missing && got.osErr != nil {
		t.Errorf("the OpenSearch user Secret of the platform namespace was not left alone: %v", got.osErr)
	}
	if x.policy == lasuitev1alpha1.DeletionPolicyRetain && (got.keptErr != nil || got.keptOwnerReferences != 0) {
		t.Errorf("Retain: the data of the Suite is not kept with the owner reference dropped: %v %d", got.keptErr,
			got.keptOwnerReferences)
	}
	if x.policy == lasuitev1alpha1.DeletionPolicyDelete && got.keptErr == nil && got.keptOwnerReferences == 0 {
		t.Errorf("Delete: the owner reference of the Suite was dropped, so the garbage collector keeps the data")
	}
	all := strings.Join(got.evs, "\n")
	for _, want := range []string{"PlatformCleanupSkipped", "realm", "clients", "secrets stay valid until someone removes them",
		"OpenSearch user", p1bTaken} {
		if !strings.Contains(all, want) {
			t.Errorf("the Warning does not name %q: %q", want, got.evs)
		}
	}
	if !x.c.missing && !x.platformGoing && !strings.Contains(all, "fake-taker") {
		t.Errorf("the Warning does not name the admin of the platform: %q", got.evs)
	}
	// "never label it by hand" (the wait message) is no invitation; these are.
	for _, bad := range []string{"relabel", "kubectl label", "label the namespace", "the label of suiteplatform",
		"carries the label of", "label it again"} {
		if strings.Contains(strings.ToLower(all), bad) {
			t.Errorf("a Warning names a relabel (%q): %q", bad, got.evs)
		}
	}
}

// TestRevA3ForbiddenHoldsAndRetries (condition 5 of design (b')): the live read of the platform namespace is forbidden, then fails,
// then works. While it does not work the delete holds (finalizer kept, nothing on either side, nothing outside the team namespace,
// a retry asked) and says that the operator needs get on namespaces; once it works, the next pass goes on and releases the Suite.
func TestRevA3ForbiddenHoldsAndRetries(t *testing.T) {
	for name, fault := range map[string]error{
		"forbidden": apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, p1bTaken, errors.New("fake: no right")),
		"error":     errors.New("fake: the API did not answer"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			w := newP1bWorld(t, p1bOwn, true)
			failing := true
			var log, sent []string
			rec := events.NewFakeRecorder(64)
			r := w.suiteReconciler(&sent, rec)
			r.Client = revA3Wrap(w.cl, "client", &log)
			r.APIReader = revA3Wrap(interceptor.NewClient(w.reader, interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, isNS := obj.(*corev1.Namespace); isNS && key.Name == p1bTaken && failing {
						return fault
					}
					return cl.Get(ctx, key, obj, opts...)
				},
			}), "reader", &log)
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			res, err := r.Reconcile(ctx, req)
			got := &lasuitev1alpha1.Suite{}
			if gerr := w.cl.Get(ctx, req.NamespacedName, got); gerr != nil || !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
				t.Fatalf("the delete did not hold: %v %v", gerr, got.Finalizers)
			}
			if res.RequeueAfter <= 0 && err == nil {
				t.Errorf("the hold asks for no retry: %+v", res)
			}
			outside, _ := revA3Outside(log)
			if len(outside) > 0 || len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("the hold made calls: outside %v, touches %v, sent %v", outside, w.touches, sent)
			}
			var evs []string
			for len(rec.Events) > 0 {
				evs = append(evs, <-rec.Events)
			}
			if !strings.Contains(strings.Join(evs, " "), "the operator needs get on namespaces") {
				t.Errorf("no Warning that names the right: %q", evs)
			}
			failing = false
			if _, err := r.Reconcile(ctx, req); err != nil {
				t.Fatal(err)
			}
			if gerr := w.cl.Get(ctx, req.NamespacedName, got); gerr == nil && controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
				t.Errorf("once the read works, the retry does not release the Suite: %v", got.Finalizers)
			}
		})
	}
}

// revA3SwapFirstPlatformRead answers the first Get of the SuitePlatform fake-taker with the platform as it was (UID u-old, on the
// namespace own) and every later Get with the platform as it is (UID u, on the taken namespace): B was deleted and made again on
// another namespace between two reads of one pass (spec.namespace is immutable, so only a new object can change it).
func revA3SwapFirstPlatformRead(w *p1bWorld, own string, reads *int) client.WithWatch {
	return interceptor.NewClient(w.cl, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := cl.Get(ctx, key, obj, opts...)
			if sp, isSP := obj.(*lasuitev1alpha1.SuitePlatform); isSP && key.Name == "fake-taker" && err == nil {
				*reads++
				if *reads == 1 {
					sp.UID, sp.Spec.Namespace = "u-old", own
					sp.Status.Conditions = nil
					setState(&sp.Status.Conditions, 1, stateAvailable, lasuitev1alpha1.ReasonReconciled, "fake: available")
				}
			}
			return err
		},
	})
}

// TestRevA3DeleteUsesThePlatformItChecked (A1', the delete): the delete checks the live label of the namespace of the platform it
// read first (its own label: platform side on). Every platform-side step then runs on that object (cleanUpIdentityOf,
// residualsWhenNotEnrolledOf, deleteOpenSearchAccessOf): a platform made again on the namespace of another platform after the check
// gets nothing there, neither the read of the operator client Secret, nor a login to Keycloak, nor the delete of the OpenSearch user
// Secret.
func TestRevA3DeleteUsesThePlatformItChecked(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprintf("managed Keycloak %v", managed), func(t *testing.T) {
			ctx := context.Background()
			const own = "lasuite-fake-own"
			w := newP1bWorld(t, p1bStops[1], true) // the platform as it is: on the taken namespace, labelled for fake-owner
			if err := w.cl.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: own,
				Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-taker"}}}); err != nil {
				t.Fatal(err)
			}
			if managed {
				revA3Enrich(t, w)
			} else {
				if err := w.cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: p1bTaken,
					Name: infra.OpenSearchUserSecretName(revA3Team, w.suite.Name), Labels: infra.Labels(w.suite.Name)}}); err != nil {
					t.Fatal(err)
				}
				w.touches = nil
			}
			var sent []string
			reads := 0
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			r.Client = revA3SwapFirstPlatformRead(w, own, &reads)
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
			t.Logf("SuitePlatform reads in the delete: %d (err %v)", reads, err)
			if len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("the delete acted in the namespace of another platform, on a platform read after the check: touched %v, sent %v",
					w.touches, sent)
			}
		})
	}
}

// TestRevA3PassUsesThePlatformItChecked (A1, the pass): the same swap during the pass. The steps run on the platform that guardrails
// checked (followPlatform(s, named)): nothing is read or written in the taken namespace.
func TestRevA3PassUsesThePlatformItChecked(t *testing.T) {
	ctx := context.Background()
	const own = "lasuite-fake-own"
	w := newP1bWorld(t, p1bStops[1], false)
	if err := w.cl.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: own,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-taker"}}}); err != nil {
		t.Fatal(err)
	}
	w.touches = nil
	var sent []string
	reads := 0
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	r.Client = revA3SwapFirstPlatformRead(w, own, &reads)
	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	t.Logf("SuitePlatform reads in the pass: %d (err %v)", reads, err)
	if len(w.touches) > 0 || len(w.copied(t)) > 0 {
		t.Errorf("the pass acted in the namespace of another platform: touched %v", w.touches)
	}
}

// TestRevA3GoingTeamNamespaceIsHeldUntilV012 (A3-N6, liveness, case (c) of A2): the namespace of the Suite is being deleted, and
// the platform namespace has no label because the platform cannot write there (Degraded, NamespaceRefused). v0.11.3 released a
// Suite in a going namespace at once (lsn-main R1: nobody can give the right back). In v0.11.4 the (c) hold comes before that rule:
// the Suite, and so the deletion of its namespace, waits until the cluster admin fixes or deletes the platform. lsn-main ruled it a
// residual: one sentence in the upgrade guide now, the code in v0.12. This spec pins the hold, and nothing on the platform side
// meanwhile; the v0.12 fix inverts it.
func TestRevA3GoingTeamNamespaceIsHeldUntilV012(t *testing.T) {
	ctx := context.Background()
	w := newP1bWorld(t, p1bStops[3], true) // no label, the platform Degraded (it cannot label)
	team := &corev1.Namespace{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: revA3Team}, team); err != nil {
		t.Fatal(err)
	}
	team.Finalizers = []string{"kubernetes"}
	if err := w.cl.Update(ctx, team); err != nil {
		t.Fatal(err)
	}
	if err := w.cl.Delete(ctx, team); err != nil {
		t.Fatal(err)
	}
	w.touches = nil
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	for range 3 {
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	}
	got := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); err != nil || !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Errorf("the residual A3-N6 changed: the Suite of a going namespace is not held by a platform that cannot label (%v, %v); "+
			"update the upgrade guide and this spec together", err, got.Finalizers)
	}
	if len(w.touches) > 0 || len(sent) > 0 {
		t.Errorf("the hold made platform-side calls: touched %v, sent %v", w.touches, sent)
	}
}

// TestRevA3GonePlatformReleasesTheSuite (A1, "skips the platform side when it is gone"): the SuitePlatform of a Suite being deleted
// does not exist any more. The delete releases the Suite at once (v0.11.3 did), with no platform-side step and no hold. Kills the
// mutant "a gone platform holds the delete", which no other non-envtest spec kills.
func TestRevA3GonePlatformReleasesTheSuite(t *testing.T) {
	ctx := context.Background()
	w := newP1bWorld(t, p1bOwn, true)
	if err := w.cl.Delete(ctx, w.sp.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	w.touches = nil
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); err == nil && controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Errorf("the delete of a Suite whose platform is gone holds: %v", got.Finalizers)
	}
	if len(w.touches) > 0 || len(sent) > 0 {
		t.Errorf("touched %v, sent %v", w.touches, sent)
	}
}
