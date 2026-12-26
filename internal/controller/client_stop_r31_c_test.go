/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 55ee97a5 (zz_revc31_test.go), as given unless said below.
// Changed: revc31Reconcile hands the annotations of the Secret of the client to revc31Annotations (gocyclo), with no change of
// what they are.

// Reviewer C of lsn-security's gate on 55ee97a5 (round 31, Q3 and Q4). Fake data only (example.org, fake-* names); no network: the
// probe of the Route is never reached (the Route is not in the fake client, so routeIsOurs answers first).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc31Transport is what finishKeycloak reads besides the pass of the client: the TLS of Keycloak and the recorded transport.
type revc31Transport struct {
	tls   identity.KeycloakTLS
	https string // sp.Status.IdentityTransport
}

// revc31Transports are the transports of a managed Keycloak: plain (the only one of revc29Reconcile), the try of HTTPS (not recorded:
// the Route must answer first), HTTPS recorded with HTTP still open, and a note of the TLS of Keycloak.
var revc31Transports = map[string]revc31Transport{
	"plain":                  {},
	"the try of HTTPS":       {tls: identity.KeycloakTLS{Secret: "fake-serving"}},
	"HTTPS, HTTP still open": {tls: identity.KeycloakTLS{Secret: "fake-serving"}, https: identity.TransportHTTPS},
	"plain, a TLS note":      {tls: identity.KeycloakTLS{Note: "fake: a note of the TLS"}},
}

// revc31Hook, when set, builds the client of revc31Reconcile in place of tag30Client (a spec sets it, then clears it).
var revc31Hook func(b *fake.ClientBuilder, given string) *fake.ClientBuilder

// revc31Annotations are the annotations of the Secret of the client in revc31Reconcile (moved out of it as written, for gocyclo).
func revc31Annotations(st tag30State, mark, marker string) map[string]string {
	ann := map[string]string{}
	switch {
	case st.switched:
		ann[annotationBootstrapped] = marker + "-old"
	case !st.fresh:
		ann[annotationBootstrapped] = marker
	}
	switch mark {
	case "own":
		ann[annotationLegacyPending] = marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	if st.refused {
		ann[annotationClientRefused] = marker
	}
	if st.givenUsed {
		ann[annotationGivenUsed] = marker
	}
	return ann
}

// revc31Reconcile is revc29Reconcile on a Keycloak that the operator runs, with the two inputs that revc29Reconcile fixes by hand given
// back to the reconciler: the ready text of the Keycloak resource (identity.KeycloakReady on a resource that is Ready, as
// reconcileKeycloak passes it) and the transport. It returns IdentityReady as written, and the message that the reason and the note
// of the pass, with the transport notes of finishKeycloak, compose.
func revc31Reconcile(t *testing.T, mark string, st tag30State, tr revc31Transport) (string, string) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	sp.Spec.Identity.Keycloak.Hostname = "kc.example.org"
	sp.Status.IdentityTransport = tr.https
	endpoint := identity.AdminEndpoint(sp)
	kc := &unstructured.Unstructured{}
	kc.SetAPIVersion("k8s.keycloak.org/v2alpha1")
	kc.SetKind("Keycloak")
	kc.SetName(identity.KeycloakName("dev"))
	kc.SetNamespace("lasuite-dev")
	kc.SetUID("kc-uid")
	if err := unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True"}}, "status",
		"conditions"); err != nil {
		t.Fatal(err)
	}
	ready, kmsg := identity.KeycloakReady(kc)
	if !ready {
		t.Fatalf("setup: the Keycloak resource is not ready: %q", kmsg)
	}
	target := managedTarget(sp, kc)
	ann := revc31Annotations(st, mark, target.marker)
	clientID := identity.OperatorClientID("dev")
	if st.legacy {
		clientID = identity.LegacyOperatorClientID
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte("fake")}}}
	if st.admins {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.givenSecret},
			Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}})
	}
	if st.shared {
		other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-other", UID: "o"}}
		other.Spec.Namespace = "lasuite-other"
		other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: endpoint,
			RealmManagement: lasuitev1alpha1.RealmManagementManaged}
		objs = append(objs, other)
	}
	f := keycloak.NewFake()
	if !st.fresh && !st.switched {
		owner := "dev"
		if st.legacy {
			owner = keycloak.LegacyOwner
		}
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
			Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: owner}}); err != nil {
			t.Fatal(err)
		}
	}
	tag30Extras(f, st, clientID)
	cl := tag30Client(scheme, objs, st, target.givenSecret)
	if revc31Hook != nil {
		cl = revc31Hook(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...), target.givenSecret).Build()
	}
	r := &SuitePlatformReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(64)}
	r.RouteProbe = func(context.Context, string, string, []byte) error {
		t.Fatal("setup: the probe of the Route was reached")
		return nil
	}
	always := func() bool { return true }
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		var a keycloak.Admin = f
		if st.findErr != nil {
			a = tag30FindErr{Admin: f, err: st.findErr}
		}
		if pw, ok := cr.(keycloak.AdminPassword); ok {
			switch {
			case st.givenRefused && pw.Username == "fake-given", st.initialRefused && pw.Username == "fake-admin":
				return refusing{Admin: a, refuse: always, err: wrongPassword()}, nil
			case st.adminErr == nil:
				return a, nil
			}
			return refusing{Admin: a, refuse: always, err: st.adminErr}, nil
		}
		switch {
		case st.clientErr != nil:
			return refusing{Admin: a, refuse: always, err: st.clientErr}, nil
		case st.apiErr != nil:
			return tag30API{Admin: a, err: st.apiErr}, nil
		}
		return a, nil
	}
	ctx := context.Background()
	if _, err := r.finishKeycloak(ctx, sp, kc, true, "", tr.tls, "fake-ca", nil, kmsg); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil {
		t.Fatalf("setup: no IdentityReady")
	}
	// The composition: the reason of the pass alone, or the ready text with the note of the pass and the transport notes.
	why, note := tag30Pass(t, false, mark, st)
	if why != "" {
		return c.Message, capCondition(why)
	}
	routeWhy := r.routeAnswers(ctx, sp, "fake-ca", nil)
	switch {
	case tr.tls.Secret != "" && tr.https == "":
		note = joinNotes(note, "waiting for the Route of Keycloak to answer through the router before the URLs move to HTTPS: "+routeWhy)
	case tr.tls.Secret != "" && !tr.tls.HTTPOff:
		note = joinNotes(note, "waiting for the Route of Keycloak to answer through the router before its HTTP port is closed: "+routeWhy)
		note = joinNotes(note, "HTTP stays open until the Suites that sign in through this Keycloak use the URL and the CA of HTTPS")
	}
	if tr.tls.Note != "" {
		note = joinNotes(note, tr.tls.Note)
	}
	return c.Message, capCondition("Keycloak dev-keycloak is ready; the lsn-operator client works" + withNote(note))
}

// TestRevC31IdentityReadyIsTheReasonInEveryTransport (Q3, closure point 1): revc29Reconcile, on which the digests of the matrix are
// taken, calls finishKeycloak with no TLS and a ready text written by hand ("Keycloak dev-keycloak is ready"), so the transport notes
// that finishKeycloak joins to the note (the Route of HTTPS that does not answer yet, HTTP still open, the note of the TLS) and the ready
// text of internal/identity (KeycloakReady) are in no digest: an ask there reaches IdentityReady (mutants X3T and X4R). Here, in every
// state, mark and transport, IdentityReady is the reason of the pass, or the ready text of the resource with the note of the pass and
// the transport notes, nothing more, and it has a gate before every ask.
func TestRevC31IdentityReadyIsTheReasonInEveryTransport(t *testing.T) {
	n := 0
	for tname, tr := range revc31Transports {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				got, want := revc31Reconcile(t, mark, st, tr)
				n++
				if got != want {
					t.Errorf("%s, %s, mark %q: IdentityReady is not the reason of the pass:\n got %q\nwant %q", name, tname, mark, got, want)
				}
				if bad := tag30Ungated(revc29Fold(got)); len(bad) > 0 {
					t.Errorf("%s, %s, mark %q: asks with no gate before them in IdentityReady %q: %q", name, tname, mark, bad, got)
				}
			}
		}
	}
	t.Logf("%d messages of IdentityReady read", n)
}

// revc31Blocks cuts a page into its paragraphs and list items, blanks folded, the marks of markdown kept (as tag23Doc folds the page,
// on which the digests are taken).
func revc31Blocks(text string) []string {
	var out, cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(strings.Fields(strings.Join(cur, " ")), " "))
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "- ") || len(trim) > 2 && trim[0] >= '0' && trim[0] <= '9' && strings.HasPrefix(trim[1:], ". ") {
			flush()
		}
		if trim != "" {
			cur = append(cur, line)
		}
	}
	flush()
	return out
}

// revc31Gated tells a block that holds a gate of step d: the doubt of another platform on a tagged lsn-operator, or step d named.
func revc31Gated(b string) bool {
	low := strings.ToLower(b)
	return strings.Contains(low, "may log in with a tagged") || strings.Contains(low, "step d")
}

// TestRevC31EveryGatedDocBlockIsInADigest (Q3, closure point 3): every paragraph or list item of the user guide that holds a gate of
// step d lies whole inside a digest: the section of the step (TestRevC26TheStepSectionIsWhole), the four binding paragraphs
// (TestTheBindingParagraphsAreWhole) or the eight of revc29Paragraphs. A block outside every digest is listed with its page.
func TestRevC31EveryGatedDocBlockIsInADigest(t *testing.T) {
	type span struct{ from, to int }
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: %v %v", pages, err)
	}
	gated, outside := 0, 0
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		page := filepath.Base(p)
		folded := strings.Join(strings.Fields(string(raw)), " ")
		var spans []span
		add := func(start, end string) {
			i := strings.Index(folded, start)
			if i < 0 {
				t.Fatalf("setup: %s: no %q", page, start)
			}
			j := strings.Index(folded[i:], end)
			if j < 0 {
				t.Fatalf("setup: %s: no %q after %q", page, end, start)
			}
			spans = append(spans, span{i, i + j})
		}
		if page == "identity.md" {
			add("**The step of `v0.5` on a former Keycloak**.", "An initial admin that Keycloak refuses")
			for _, d := range tag42Paragraphs {
				add(d.start, d.end)
			}
		}
		for _, d := range revc29Paragraphs {
			if d.page == page {
				add(d.start, d.end)
			}
		}
		for _, b := range revc31Blocks(string(raw)) {
			if !revc31Gated(b) {
				continue
			}
			gated++
			at := strings.Index(folded, b)
			if at < 0 {
				t.Errorf("setup: %s: a block is not in the folded page: %.90q", page, b)
				continue
			}
			// Covered when every byte of the block is inside the union of the spans.
			covered := true
			for i := at; i < at+len(b) && covered; {
				next := -1
				for _, s := range spans {
					if i >= s.from && i < s.to && s.to > next {
						next = s.to
					}
				}
				if next < 0 {
					covered = false
				}
				i = next
			}
			if !covered {
				outside++
				t.Errorf("%s: a block with a gate of step d is outside every digest (%d bytes): %.160q", page, len(b), b)
			}
		}
	}
	t.Logf("%d blocks with a gate read, %d outside every digest", gated, outside)
}

// TestRevC31OneStateForCoverage is a driver, not a check: it runs the passes that tag44Texts digests (both targets, every mark, the
// reason, the note, the events and IdentityReady as revc29Reconcile writes it) for the state named in REVC31_STATE ("*": every
// state), so that a cover profile of the run shows which branches that state reaches. It skips with no REVC31_STATE.
func TestRevC31OneStateForCoverage(t *testing.T) {
	want := os.Getenv("REVC31_STATE")
	if want == "" {
		t.Skip("REVC31_STATE is not set")
	}
	ran := 0
	for name, st := range tag30States {
		if want != "*" && want != name {
			continue
		}
		ran++
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "foreign", "own"} {
				tag30PassAll(t, external, mark, st)
				revc29Reconcile(t, external, mark, st)
			}
		}
		t.Logf("state %q", name)
	}
	if ran == 0 {
		t.Fatalf("no state %q", want)
	}
}

// revc31GivenReads is a pass of a state through finishKeycloak (plain transport, no mark) whose client answers the k-th read of the
// given Secret through change: the Secret changed, or not there yet, between the reads of one pass. It returns IdentityReady.
func revc31GivenReads(t *testing.T, st tag30State, k int, change func(obj client.Object, err error) error) string {
	t.Helper()
	n := 0
	revc31Hook = func(b *fake.ClientBuilder, given string) *fake.ClientBuilder {
		return b.WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey,
			obj client.Object, opts ...client.GetOption) error {
			err := c.Get(ctx, key, obj, opts...)
			if _, ok := obj.(*corev1.Secret); ok && key.Name == given {
				if n++; n == k {
					return change(obj, err)
				}
			}
			return err
		}})
	}
	defer func() { revc31Hook = nil }()
	msg, _ := revc31Reconcile(t, "", st, revc31Transports["plain"])
	return msg
}

// TestRevC31TheBranchesOfAGivenSecretThatMovesHaveNoAsk (Q3, closure point 2): finishGiven has three branches for a used given
// Secret that moves during the pass; the state "a given Secret that changes" reaches only the conflict of the Delete. The other two,
// the Secret changed between the first read and finishGiven's (its UID or its version), and the Secret that appeared after the first
// read, are reached by no state of the matrix, so an ask there (mutants TW1 and TW1A) reaches IdentityReady out of every digest. Here
// each branch is reached (the k-th read of the given Secret answers otherwise) and IdentityReady holds no ask without a gate.
func TestRevC31TheBranchesOfAGivenSecretThatMovesHaveNoAsk(t *testing.T) {
	st := tag30States["a used given admin"]
	for name, c := range map[string]struct {
		text   string
		change func(obj client.Object, err error) error
	}{
		"changed between the reads": {"of the bootstrap admin changed during this pass: the next pass checks it",
			func(obj client.Object, err error) error {
				obj.SetResourceVersion("999999")
				return err
			}},
		"appeared after the first read": {"of the bootstrap admin is kept: it appeared during this pass, after its first read",
			func(obj client.Object, err error) error {
				return apierrors.NewNotFound(corev1.Resource("secrets"), obj.GetName())
			}},
	} {
		reached := false
		for k := 1; k <= 8 && !reached; k++ {
			msg := revc31GivenReads(t, st, k, c.change)
			if !strings.Contains(msg, c.text) {
				continue
			}
			reached = true
			t.Logf("%s (read %d): %q", name, k, msg)
			if bad := tag30Ungated(revc29Fold(msg)); len(bad) > 0 {
				t.Errorf("%s: asks with no gate before them in IdentityReady %q: %q", name, bad, msg)
			}
		}
		if !reached {
			t.Errorf("setup: %s: the branch is not reached", name)
		}
	}
}

// TestRevC31TheMarkParagraphIsWhole (Q3, closure point 3): the paragraph "A mark on the Secret of the client" of identity.md holds a
// gate of step d (the doubt of d for an unused given Secret, S7) and lies outside every digest of the commit (TestRevC31EveryGated-
// DocBlockIsInADigest), so an ungated ask added there passes every spec (mutant ND11). Its digest, taken on 55ee97a5 after a whole
// read.
func TestRevC31TheMarkParagraphIsWhole(t *testing.T) {
	const digest = "3b1412c48d61fac18003db4c16df7b27291dff4b5193d6942a696ad4f8c3cb58"
	sum := sha256.Sum256([]byte(between(t, tag23Doc(t), "A mark on the Secret of the client (`lasuite.startx.fr/legacy-client-pending`)",
		"At the move, a client of `v0.5` whose lookup is empty")))
	if got := hex.EncodeToString(sum[:]); got != digest {
		t.Errorf("the paragraph of the mark changed (digest %s): read it whole, then update its digest", got)
	}
}

// TestRevC31TheUntaggedClientTextHasNoAsk (Q3, closure point 2): the text of bootstrap() for an untagged client of the same name (S5 of
// the verdict) is reached by no state of the matrix, and TestAnUntaggedClientIsToBeRemovedNeverTagged reads a part of it only, so an
// ask appended to it reaches IdentityReady out of every digest (mutant S5X). Here the reason ends with the clause of S5, and holds no
// ask without a gate.
func TestRevC31TheUntaggedClientTextHasNoAsk(t *testing.T) {
	d := newD3(t)
	d.pass()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	delete(c.Attributes, keycloak.ManagedAttribute)
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, _ := d.pass()
	if !strings.Contains(why, "that the operator did not create") {
		t.Fatalf("setup: %q", why)
	}
	// Adapted (B1 of lsn-main's verdict on 11809675): on a Keycloak that the operator runs, the remove comes after the strip of step d.
	if !strings.HasSuffix(why, "otherwise, after the strip of step d, remove it (tagging it would make the operator take it over, with its roles)") {
		t.Errorf("the text of an untagged client does not end with its clause: %q", why)
	}
	if bad := tag30Ungated(revc29Fold(why)); len(bad) > 0 {
		t.Errorf("asks with no gate before them: %q: %q", bad, why)
	}
}
