package controller

// The stop of the operator, the None clean-up and the pointer texts: specs adapted from lsn-security's reviewers B and C on ff94f655
// (lsn-main's addendum 1 to its verdict on ff94f655).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"text/template"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func stopScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func externalPlatform(rm lasuitev1alpha1.RealmManagement) *lasuitev1alpha1.SuitePlatform {
	e := &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org", RealmManagement: rm}
	if rm == lasuitev1alpha1.RealmManagementManaged { // the CRD refuses adminSecretRef under None
		e.AdminSecretRef = &corev1.LocalObjectReference{Name: "kc-admin"}
	}
	return &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: false, External: e}}}}
}

// TestNoneNeverCallsTheAdminAPI (after reviewer B): identity.md says that under None the operator never bootstraps again. A platform
// under realmManagement None whose Secret still holds every mark (bootstrapped, client refused, step of v0.5 pending) and whose
// admin Secret is there makes no Admin API client, leaves the Secret as it is, and asks for no timed pass.
func TestNoneNeverCallsTheAdminAPI(t *testing.T) {
	scheme := stopScheme(t)
	sp := externalPlatform(lasuitev1alpha1.RealmManagementNone)
	marker := "url:" + identity.AdminEndpoint(sp)
	ann := map[string]string{annotationBootstrapped: marker, annotationClientRefused: marker, annotationLegacyPending: marker}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: ann}, Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-admin"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}).Build()
	calls := 0
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme,
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			calls++
			return keycloak.NewFake(), nil
		}}
	for range 3 {
		_, retry, err := r.checkIdentity(context.Background(), sp)
		if err != nil || retry != 0 {
			t.Fatalf("retry %v, %v", retry, err)
		}
	}
	s := &corev1.Secret{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")},
		s); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if calls != 0 || len(s.Annotations) != len(ann) || cond == nil || cond.Reason != lasuitev1alpha1.ReasonConnectionOnly {
		t.Errorf("under None: %d Admin API clients, annotations %v, condition %v", calls, s.Annotations, cond)
	}
}

// TestTheStopStartsAPassBeforeItChecks (after reviewer B's TestRevBThirtySecondsIsNoBoundOnAHealthyPlatform): a healthy external
// platform asks for no timed pass at all, so "the next pass (30 seconds)" is no bound where a stop starts; the stop says that the
// next pass comes at any moment, and starts one with an annotation before it reads IdentityReady.
func TestTheStopStartsAPassBeforeItChecks(t *testing.T) {
	sp := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
	// Healthy: the marking of decision I is complete on this Keycloak, as after the first passes of a platform. Until then the
	// platform asks for a pass in keycloakRecheck (TestTheMarkingAsksForAPassUntilItIsComplete).
	sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp),
		Since: metav1.NewTime(time.Now().Add(-time.Hour)), Complete: true}
	r, _ := healthyExternalPlatform(t, sp)
	healthy, err := r.reconcileExternalKeycloak(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if healthy != 0 {
		t.Errorf("a healthy external platform asks for a timed pass in %v: the stop text says none", healthy)
	}
	p := stopParagraph(t)
	if strings.Contains(p, "30 seconds") {
		t.Errorf("the stop bounds the next pass by 30 seconds: %q", p)
	}
	// R3-10 of round 2: the poll while the marking of decision I is open (stampingRetry on a managed Keycloak, keycloakRecheck on an
	// external one).
	if stampingRetry.String() != "2m0s" {
		t.Errorf("stampingRetry is %v: the stop text says 2 minutes", stampingRetry)
	}
	for _, want := range []string{"The next pass comes at any moment (a change of a Suite or of the platform, or the poll: none on a " +
		"healthy external Keycloak, about every 3 minutes on a healthy managed one; while the marking of decision I is not " +
		"complete, every 3 minutes on an external one and every 2 minutes on a managed one), so start one first",
		"`kubectl annotate suiteplatform <name> lasuite.startx.fr/recheck=\"$(date +%s)\" --overwrite`, wait for that pass (about a " +
			"minute), then read `IdentityReady`"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in the stop", want)
		}
	}
	if keycloakRecheck.String() != "3m0s" {
		t.Errorf("the healthy poll of a managed Keycloak is %v, the stop says 3 minutes", keycloakRecheck)
	}
}

// healthyExternalPlatform is a reconciler of the external platform sp whose own client works, with no Suite.
func healthyExternalPlatform(t *testing.T, sp *lasuitev1alpha1.SuitePlatform) (*SuitePlatformReconciler, client.Client) {
	t.Helper()
	scheme := stopScheme(t)
	marker := "url:" + identity.AdminEndpoint(sp)
	f := keycloak.NewFake()
	if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, ServiceAccountsEnabled: true, Secret: "fake-own",
		Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationBootstrapped: marker}},
			Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake-own")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-admin"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}).
		WithStatusSubresource(sp).Build()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme,
		NewKeycloakAdmin: func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := cr.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: f, f: f, creds: cc}, nil
			}
			return f, nil
		}}
	return r, c
}

// TestTheMarkingAsksForAPassUntilItIsComplete: a healthy external platform whose marking of decision I is not complete asks for a
// pass in keycloakRecheck: its first pass writes the start and marks nothing (C8 of lsn-security's kit), and the next one, which
// reads that start back, completes it (no Suite here); then it asks for no timed pass.
func TestTheMarkingAsksForAPassUntilItIsComplete(t *testing.T) {
	ctx := context.Background()
	sp := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
	r, c := healthyExternalPlatform(t, sp)
	if err := c.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	r.ensureFirstStart(ctx, sp) // as the reconcile does, before the Keycloak
	if after, err := r.reconcileExternalKeycloak(ctx, sp); err != nil || after != keycloakRecheck {
		t.Fatalf("the first pass: %v %v, want a pass in %v", after, err, keycloakRecheck)
	}
	if st := sp.Status.IdentityStamping; st == nil || st.Since.IsZero() || st.Complete {
		t.Fatalf("after the first pass: %+v, want a start, not complete", st)
	}
	if err := c.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if after, err := r.reconcileExternalKeycloak(ctx, sp); err != nil || after != 0 {
		t.Fatalf("the second pass: %v %v, want no timed pass", after, err)
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Fatal("not complete after the second pass")
	}
}

// managedStopWithAGivenAdmin follows the stop on a Keycloak that the operator runs, after a move from the client of v0.5 whose lookup
// after the delete failed, so the operator keeps the admins that it holds (the given one, and the initial admin never retired)
// (after reviewer B's revbStop). It deletes the given Secret and revokes its admin, revokes the initial admin when alsoInitial,
// regenerates, deletes the Secret, and returns whether the operator holds a working client at the end.
func managedStopWithAGivenAdmin(t *testing.T, alsoInitial bool) bool {
	t.Helper()
	d := newD3(t)
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	deleted := false
	revoked := map[string]bool{}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		switch cr := creds.(type) {
		case keycloak.AdminPassword:
			return refusing{Admin: legacyStep{Admin: d.fake, how: "lookup after the delete", deleted: &deleted},
				refuse: func() bool { return revoked[cr.Username] }, err: wrongPassword()}, nil
		case keycloak.ClientCredentials:
			return keycloak26{Admin: d.fake, f: d.fake, creds: cr}, nil
		}
		return nil, errors.New("unexpected credentials")
	}
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "so the operator keeps the admins of the master realm that it holds") ||
		d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Fatalf("setup: why %q, note %q", why, note)
	}
	if why, _ := d.pass(); why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("setup: the own client does not work: %q", why)
	}
	if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.BootstrapAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	revoked["boot-admin"] = true
	revoked["temp-admin"] = alsoInitial
	d.pass()
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
	if why, _ := d.pass(); !strings.Contains(why, "unauthorized_client") {
		t.Fatalf("after the regenerate: %q", why)
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		d.pass()
	}
	cl := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	return cl != nil && cl.Enabled && cl.Secret == string(mustCreds(t, d).Data[keyClientSecret])
}

// TestTheManagedStopRevokesAnInitialAdminNeverRetired (after reviewer B's TestRevBStopListMissesAnInitialAdminNeverRetired and
// reviewer C's TestRevCTheManagedStopListsEveryAdmin): while the step of the client of v0.5 fails, the initial admin is never
// retired, so it is not "enabled again"; the stop lists it, and with it revoked the stop holds; left enabled, it makes the client
// again (the reason of the clause).
func TestTheManagedStopRevokesAnInitialAdminNeverRetired(t *testing.T) {
	if managedStopWithAGivenAdmin(t, true) {
		t.Error("every admin revoked as the stop lists them, the operator holds a working client again")
	}
	if !managedStopWithAGivenAdmin(t, false) {
		t.Error("the initial admin left enabled should make the client again (the reason of the clause)")
	}
	if !strings.Contains(stopParagraph(t), "and the initial admin as in step d of **The step of `v0.5` on a former Keycloak** (read only its user name; disable it only if it carries `is_temporary_admin` and is named `temp-admin`; otherwise never disable it: tell that user's owner)") {
		t.Errorf("the stop does not list an initial admin that was never retired: %q", stopParagraph(t))
	}
}

// TestTheStopSaysWhatARotationPolicyKeeps (reviewer C): the stop regenerates the secret of the client and says what a rotation
// policy keeps valid.
func TestTheStopSaysWhatARotationPolicyKeeps(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	start := strings.Index(text, "To stop the operator, in this order:")
	if start < 0 {
		t.Fatal("no stop order")
	}
	end := strings.Index(text[start:], "On an external Keycloak whose step of the client of `v0.5` is still to do")
	if end < 0 {
		t.Fatal("no end of the stop paragraph")
	}
	if stop := text[start : start+end]; strings.Contains(stop, "regenerate") && !strings.Contains(stop, "rotated") {
		t.Errorf("the stop order regenerates the secret and says nothing of a rotation policy: %q", stop)
	}
}

// TestTheAnnotationCheckPrintsNoPassword (after reviewer C): the check that no last-applied annotation is there, read from
// identity.md and run as kubectl's -o go-template runs it (text/template on the object as JSON), prints the names of the
// annotations only: never the last-applied copy of the Secret, so never its password.
func TestTheAnnotationCheckPrintsNoPassword(t *testing.T) {
	var m []string
	for _, c := range regexp.MustCompile("`KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true "+
		"-o go-template='([^']+)'`").FindAllStringSubmatch(identityDoc(t), -1) {
		if strings.Contains(c[1], "println") {
			m = c
		}
	}
	if m == nil {
		t.Fatal("no annotation check by go-template in identity.md")
	}
	const password = "fake-admin-password"
	applied, err := json.Marshal(&corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Namespace: "lasuite-dev"},
		Data:       map[string][]byte{"username": []byte("fake-admin"), "password": []byte(password)}})
	if err != nil {
		t.Fatal(err)
	}
	live, err := json.Marshal(&corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Namespace: "lasuite-dev", Annotations: map[string]string{
			"kubectl.kubernetes.io/last-applied-configuration": string(applied) + "\n", "example.org/other": "fake-value"}},
		Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte(password)}})
	if err != nil {
		t.Fatal(err)
	}
	var obj any
	if err := json.Unmarshal(live, &obj); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	tpl, err := template.New("check").Parse(m[1]) // a template of identity.md: a parse error fails the spec, never panics
	if err != nil {
		t.Fatal(err)
	}
	if err := tpl.Execute(&out, obj); err != nil {
		t.Fatal(err)
	}
	if b64 := base64.StdEncoding.EncodeToString([]byte(password)); strings.Contains(out.String(), b64) ||
		strings.Contains(out.String(), "fake-value") {
		t.Errorf("the check prints a value: %d bytes", out.Len())
	}
	if out.String() != "example.org/other\nkubectl.kubernetes.io/last-applied-configuration\n" {
		t.Errorf("the check prints %q, not the names of the annotations", out.String())
	}
}

// TestThePointerTextsKeepTheirGuards (lsn-main's addendum 1 on ff94f655, mutants M7, M18, M19, M20 and MU1): every text that sends a
// person to the hand step of the client of v0.5 names it and keeps the client of v0.5 until no other platform of this Keycloak uses it.
func TestThePointerTextsKeepTheirGuards(t *testing.T) {
	ctx := context.Background()
	const step = "The client of v0.5 by hand"
	const guard = "only once no other platform of this Keycloak, of any cluster, may still log in with it" // S3 of lsn-main's verdict on 5442041a
	for name, s := range map[string]string{
		"rolesWhy, own roles":  rolesWhy(ctx, "lsn-operator-dev", &ownTooManyRoles{own: "lsn-operator-dev", count: 9000}),
		"rolesWhy, v0.5 roles": rolesWhy(ctx, "lsn-operator-dev", fmt.Errorf("read the role mappings: %w", keycloak.ErrTooManyRoles)),
		"legacyNote":           legacyNote(ctx, "lsn-operator-dev", &ownTooManyRoles{own: "lsn-operator-dev"}),
		"sharedLegacyNote":     sharedLegacyNote,
		"legacyClause external": legacyClause(externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "kc-admin"),
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{
				annotationLegacyPending: "url:https://kc.example.org"}}}),
	} {
		if !strings.Contains(s, step) || !strings.Contains(s, guard) {
			t.Errorf("%s: no pointer or no guard: %q", name, s)
		}
	}
	managed := legacyClause(bootstrapTarget{givenSecret: "y", marker: "kc-uid"},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: "kc-uid"}}})
	if !strings.Contains(managed, "(identity.md, "+step+")") {
		t.Errorf("legacyClause managed: no pointer: %q", managed)
	}
	// A mark of another Keycloak: the clean-up of the former Keycloak, never the hand grant there (MUST 9 of lsn-main's addendum on
	// 4bbaa403), and never "the operator checks it again".
	for name, s := range map[string]string{
		"foreignLegacyNote": strings.Split(foreignLegacyNote("kc-uid", tag32Managed()), "; then the client lsn-operator of v0.5 here")[0],
		"legacyClause foreign": legacyClause(externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "kc-admin"),
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: "kc-uid"}}}),
		"legacyClause foreign, managed": legacyClause(bootstrapTarget{givenSecret: "y", marker: "kc-uid"},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: "url:x"}}}),
	} {
		if !strings.Contains(s, "(identity.md, The step of v0.5 on a former Keycloak)") || strings.Contains(s, step) ||
			strings.Contains(s, "checks it again") {
			t.Errorf("%s: %q", name, s)
		}
	}
}

// TestTheValuesReadIsOneKeyAtATime (SHOULD 7 of lsn-main's verdict on e7df48ba, replacing its SHOULD 3 on 4bbaa403): the values of
// the annotations that a person sets back after the delete are read one named key at a time, after the names-only read: a copy of the
// whole object that a tool keeps in an annotation of its own (kubectl's last-applied, or another) is never printed unless named. Run
// as kubectl's -o go-template runs it, the read prints the value of the key named, and nothing on a Secret with no annotation, with
// the flag on.
func TestTheValuesReadIsOneKeyAtATime(t *testing.T) {
	var tpl string
	for _, c := range regexp.MustCompile("`KUBERC=off command kubectl get secret <adminSecretRef> -n <namespace> --allow-missing-template-keys=true "+
		"-o go-template='([^']+)'( \\| cat -v)?`").FindAllStringSubmatch(identityDoc(t), -1) {
		if strings.Contains(c[1], "index") {
			tpl = c[1]
		}
		if strings.Contains(c[1], "{{$v}}") {
			t.Errorf("a read of the annotations prints their values: %q", c[1])
		}
	}
	if tpl != `{{with .metadata.annotations}}{{index . "<key>"}}{{end}}{{"\n"}}` {
		t.Fatalf("the read of one annotation: %q", tpl)
	}
	copyOf, err := json.Marshal(&corev1.Secret{Data: map[string][]byte{"password": []byte("fake-admin-password")}})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("fake-admin-password"))
	for _, c := range []struct {
		annotations map[string]string
		want        string
	}{
		{map[string]string{"kubectl.kubernetes.io/last-applied-configuration": string(copyOf), "example.org/copy": string(copyOf),
			"example.org/other": "fake-value"}, "fake-value\n"},
		{nil, "\n"},
	} {
		live := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Annotations: c.annotations},
			Data:       map[string][]byte{"password": []byte("fake-admin-password")}}
		out, err := kubectlGoTemplate(strings.ReplaceAll(tpl, "<key>", "example.org/other"), true, live)
		if err != nil || out != c.want || strings.Contains(out, b64) {
			t.Errorf("annotations %v: the read prints %q (%v)", c.annotations, out, err)
		}
	}
}
