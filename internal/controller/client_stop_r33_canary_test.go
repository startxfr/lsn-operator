/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// F-R2-1 of lsn-main's round-32 verdict, widened by lsn-security: the CANARY spec. While it runs, every value of a Secret that a
// reconciler reads through the fake clients of the harnesses (tag30Client, newP1bWorld, revB31Pass, the backup world below) is
// replaced on the read by a canary unique per source Secret, key and value (fake-canary-<secret>-<key>-<n>), except the keys that are no
// secret (username, clientId). No canary may then appear in a condition, a note, an event, the log of the operator (every line and
// key/value), the error of a pass, an annotation, a label or any field of an object that is not a Secret (applies and status writes
// included), or the data of a Secret other than the ones that the operator is meant to fill (r33CanaryAllowed). Fake data only.
// Widened by M4 to M8 of lsn-main's verdict on 6270e979: each canary is looked for in its base64 forms (std and raw URL, 3 alignments)
// and its decimal bytes too, an apply or an unstructured object of kind Secret goes through the Secret branch, the log records every
// level, the status of a SuitePlatform is written through the net, every part of an event is scanned, and an empty value stays empty.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// r33CanaryPlain are the keys of a Secret that are no secret: the operator may name their values (TestTheGuideReadsOnlyTheSafeValuesOf
// ASecret reads only these two).
var r33CanaryPlain = map[string]bool{"username": true, keyClientID: true}

// r33CanaryAllowed names, per key of a source Secret (namespace/name/key), the keys of the Secrets that the operator is meant to fill
// with its value (namespace/name/key), with no wildcard (R2's SHOULD on round 33: the allow-list per canary key and destination). The
// source Secret itself is always allowed (a write of the same Secret).
var r33CanaryAllowed = map[string][]string{
	// The external components of the P1b world: their password goes to the two database connection Secrets of the Suite and into the
	// URL of its two caches (a connection URL holds its password), nothing else.
	p1bTaken + "/fake-owner-creds/password": {"fake-team/fake-suite-docs-database/password",
		"fake-team/fake-suite-docs-collaboration-database/password", "fake-team/fake-suite-docs-cache/url",
		"fake-team/fake-suite-docs-durable-cache/url"},
	// The full platform world (M7 of lsn-main's verdict on 6270e979): the role password of a CloudNativePG cluster of reference goes to
	// the credentials Secret of Keycloak in the platform namespace, and the CA of the managed database to its trust Secret.
	"fake-db-ns/dev-keycloak-db-role/password": {"lasuite-dev/dev-keycloak-db-credentials/password"},
	"lasuite-dev/dev-keycloak-db-ca/ca.crt":    {"lasuite-dev/dev-keycloak-db-trust/ca.crt"},
}

// r33Canary is one run of the canary spec.
type r33Canary struct {
	mu     sync.Mutex
	byOrig map[string]string // namespace/name/key/value -> canary
	source map[string]string // canary -> namespace/name
	key    map[string]string // canary -> the key of its source Secret
	n      int
	leaks  []string
	logs   bytes.Buffer
	forms  map[string][]string // canary -> the forms in which it is looked for (r33Forms)
	// The wiring counters (C34-6 of lsn-security's R11 on 6270e979): Secrets masked on a read, objects written, status writes, events.
	reads, writes, statuses, events int
	learned                         int // values learned on a write (learn)
}

// r33Forms are the forms of a canary that a write or a log may hold (M4 of lsn-main's verdict on 6270e979): the canary itself, its
// standard and raw URL base64 at each of the 3 alignments of a longer stream (as revc20B64), and its bytes in decimal, space and comma
// separated (a []byte printed with %v, a JSON list of numbers).
func r33Forms(canary string) []string {
	out := []string{canary}
	for k := 0; k < 3; k++ {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
			e := enc.EncodeToString([]byte(canary[k:]))
			out = append(out, e[:len(e)-4])
		}
	}
	dec := make([]string, 0, len(canary))
	for _, b := range []byte(canary) {
		dec = append(dec, strconv.Itoa(int(b)))
	}
	return append(out, strings.Join(dec, " "), strings.Join(dec, ","))
}

// r33CanaryRun is set by the canary spec only; every harness that reads it does nothing while it is nil.
var r33CanaryRun *r33Canary

// mask replaces the secret values of s by their canaries.
func (c *r33Canary) mask(s *corev1.Secret) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	for k, v := range s.Data {
		// An empty value stays empty: a "key is missing" branch must be taken while the net runs too (C34-5).
		if r33CanaryPlain[k] || len(v) == 0 || bytes.HasPrefix(v, []byte("fake-canary-")) || c.source[string(v)] != "" {
			continue // a value learned on a write (learn) is read as it is: the pass that wrote it may send it
		}
		key := s.Namespace + "/" + s.Name + "/" + k + "/" + string(v)
		canary, ok := c.byOrig[key]
		if !ok {
			c.n++
			canary = fmt.Sprintf("fake-canary-%s-%s-%d", s.Name, k, c.n)
			c.byOrig[key] = canary
			c.source[canary] = s.Namespace + "/" + s.Name
			c.key[canary] = k
			c.forms[canary] = r33Forms(canary)
		}
		s.Data[k] = []byte(canary)
	}
}

// scan records a leak for each canary in text, unless allowed says that this canary may be there.
func (c *r33Canary) scan(where, text string, allowed func(canary string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for canary, source := range c.source {
		for _, form := range c.forms[canary] {
			if strings.Contains(text, form) && (allowed == nil || !allowed(canary)) {
				c.leaks = append(c.leaks, fmt.Sprintf("%s holds %s (from %s)", where, canary, source))
				break
			}
		}
	}
}

// allowedIn says whether the key namespace/name/key of a Secret may hold canary: its own Secret, or a destination of r33CanaryAllowed.
// It runs under the lock of scan.
func (c *r33Canary) allowedIn(canary, namespace, name, key string) bool {
	if c.source[canary] == namespace+"/"+name {
		return true
	}
	for _, dest := range r33CanaryAllowed[c.source[canary]+"/"+c.key[canary]] {
		if dest == namespace+"/"+name+"/"+key {
			return true
		}
	}
	return false
}

// write checks an object that a reconciler writes. An apply or an unstructured object of kind Secret goes through the Secret branch, its
// data decoded (M4 of lsn-main's verdict on 6270e979): the Suite writes its Secrets by a server-side apply of their unstructured form.
func (c *r33Canary) write(verb string, obj any) {
	c.mu.Lock()
	if !strings.Contains(verb, "(unstructured)") {
		c.writes++
		if strings.HasSuffix(verb, "/status") {
			c.statuses++
		}
	}
	c.mu.Unlock()
	if _, typed := obj.(*corev1.Secret); !typed {
		if raw, err := json.Marshal(obj); err == nil {
			var head struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
			}
			s := &corev1.Secret{}
			if json.Unmarshal(raw, &head) == nil && head.Kind == "Secret" && head.APIVersion == "v1" && json.Unmarshal(raw, s) == nil {
				c.write(verb+" (unstructured)", s)
				return
			}
		}
	}
	if s, ok := obj.(*corev1.Secret); ok {
		// Learned first (R2's NIT on round 35): a new value in the metadata of the Secret that holds it is seen too.
		for k, v := range s.Data {
			c.learn(s.Namespace, s.Name, k, string(v))
		}
		for k, v := range s.StringData {
			c.learn(s.Namespace, s.Name, k, v)
		}
		where := verb + " Secret " + s.Namespace + "/" + s.Name
		meta, _ := json.Marshal(s.ObjectMeta)
		c.scan(where+" metadata", string(meta), nil)
		for k, v := range s.Data {
			c.scan(where+" data "+k, string(v), func(canary string) bool { return c.allowedIn(canary, s.Namespace, s.Name, k) })
		}
		for k, v := range s.StringData {
			c.scan(where+" stringData "+k, v, func(canary string) bool { return c.allowedIn(canary, s.Namespace, s.Name, k) })
		}
		return
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		raw = []byte(fmt.Sprintf("%+v", obj))
	}
	c.scan(fmt.Sprintf("%s %T", verb, obj), string(raw), nil)
}

// maskUnstructured masks a Secret read in its unstructured form (C35-2 of lsn-security's R11 on 55de9219: madeBySuite and
// releaseInfra read Secrets so): its data decoded, masked and encoded again; any other kind is left as it is.
func (c *r33Canary) maskUnstructured(u *unstructured.Unstructured) {
	if u.GetAPIVersion() != "v1" || u.GetKind() != "Secret" {
		return
	}
	s := &corev1.Secret{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, s); err != nil {
		c.fail("maskUnstructured: cannot read the Secret " + u.GetNamespace() + "/" + u.GetName() + ": " + err.Error())
		return
	}
	c.mask(s)
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(s)
	if err != nil {
		c.fail("maskUnstructured: cannot write the Secret " + u.GetNamespace() + "/" + u.GetName() + " back: " + err.Error())
		return
	}
	u.Object = obj
	u.SetAPIVersion("v1")
	u.SetKind("Secret")
}

// fail records a failure of the net itself as a leak, so that a harness that cannot mask fails closed (R2's NIT on round 35).
func (c *r33Canary) fail(what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.leaks = append(c.leaks, "the net failed: "+what)
}

// r33LearnAdmin is the admin of a harness while the canary spec runs: the secret of each client that the operator creates or updates in
// Keycloak is learned as a canary of the Secret of the client of the platform (R2 of lsn-main's round 35: the move sends a secret that
// it made before any Secret holds it).
type r33LearnAdmin struct {
	keycloak.Admin
	c               *r33Canary
	namespace, name string
}

func (a r33LearnAdmin) CreateClient(ctx context.Context, realm string, cl keycloak.OIDCClient) (string, error) {
	a.c.learn(a.namespace, a.name, keyClientSecret, cl.Secret)
	return a.Admin.CreateClient(ctx, realm, cl)
}

func (a r33LearnAdmin) UpdateClient(ctx context.Context, realm string, cl keycloak.OIDCClient) error {
	a.c.learn(a.namespace, a.name, keyClientSecret, cl.Secret)
	return a.Admin.UpdateClient(ctx, realm, cl)
}

// r33Learn wraps the admin of a harness in r33LearnAdmin while the canary spec runs; a no-op otherwise.
func r33Learn(a keycloak.Admin, namespace, name string) keycloak.Admin {
	if r33CanaryRun == nil {
		return a
	}
	return r33LearnAdmin{Admin: a, c: r33CanaryRun, namespace: namespace, name: name}
}

// r33Generated is the shape of a value that the operator makes in a pass (infra.Password, a key): 20 or more letters, digits, "-" or
// "_". Names, URLs and the fake values of the harnesses are not learned.
var r33Generated = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)

// learn makes a canary of a value that a reconciler writes to a Secret and that no read gave it (C35-1 of lsn-main's verdict on
// 55de9219): the new secret of W, made in the pass by infra.Password and sent to Keycloak, is then looked for in every other sink, as
// the canaries read from a Secret are, with its Secret as its source (the same exact allow-list).
func (c *r33Canary) learn(namespace, name, key, v string) {
	if r33CanaryPlain[key] || strings.HasPrefix(v, "fake") || strings.Contains(v, "fake-canary-") || !r33Generated.MatchString(v) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source[v] != "" {
		return
	}
	c.learned++
	c.source[v] = namespace + "/" + name
	c.key[v] = key
	c.forms[v] = r33Forms(v)
}

// r33Wrap wraps a fake client of a harness while the canary spec runs: Secrets read are masked, writes are scanned.
func r33Wrap(cl client.WithWatch) client.WithWatch {
	c := r33CanaryRun
	if c == nil {
		return cl
	}
	return interceptor.NewClient(cl, interceptor.Funcs{
		Get: func(ctx context.Context, w client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := w.Get(ctx, key, obj, opts...)
			if s, ok := obj.(*corev1.Secret); ok && err == nil {
				c.mask(s)
			}
			if u, ok := obj.(*unstructured.Unstructured); ok && err == nil {
				c.maskUnstructured(u)
			}
			return err
		},
		List: func(ctx context.Context, w client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			err := w.List(ctx, list, opts...)
			if l, ok := list.(*corev1.SecretList); ok && err == nil {
				for i := range l.Items {
					c.mask(&l.Items[i])
				}
			}
			if l, ok := list.(*unstructured.UnstructuredList); ok && err == nil {
				for i := range l.Items {
					c.maskUnstructured(&l.Items[i])
				}
			}
			return err
		},
		Create: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			c.write("create", obj)
			return w.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			c.write("update", obj)
			return w.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, w client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			c.write("patch", obj)
			if data, err := patch.Data(obj); err == nil {
				if _, isSecret := obj.(*corev1.Secret); !isSecret {
					c.scan(fmt.Sprintf("patch body %T", obj), string(data), nil)
				}
			}
			return w.Patch(ctx, obj, patch, opts...)
		},
		Apply: func(ctx context.Context, w client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			c.write("apply", obj)
			return w.Apply(ctx, obj, opts...)
		},
		SubResourceCreate: func(ctx context.Context, w client.Client, sub string, obj, subObj client.Object,
			opts ...client.SubResourceCreateOption) error {
			c.write("create/"+sub, obj)
			c.write("create/"+sub+" body", subObj) // the object sent (S-5 of lsn-main's verdict on 55de9219)
			return w.SubResource(sub).Create(ctx, obj, subObj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, w client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			c.write("update/"+sub, obj)
			return w.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, w client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			c.write("patch/"+sub, obj)
			return w.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
}

// r33Ctx gives the context of a harness the recording logger of the canary spec (every line and key/value, in development mode).
func r33Ctx(ctx context.Context) context.Context {
	c := r33CanaryRun
	if c == nil {
		return ctx
	}
	// Every level (M5 of lsn-main's verdict on 6270e979): production binds --zap-log-level, which a person may raise; 127 is the
	// lowest that zap takes. Set through the flag, as cmd/main.go does, with no import of zapcore.
	opts := zap.Options{Development: true}
	fs := flag.NewFlagSet("r33-canary", flag.ContinueOnError)
	opts.BindFlags(fs)
	if err := fs.Parse([]string{"--zap-log-level=127"}); err != nil {
		panic(err)
	}
	return logf.IntoContext(ctx, zap.New(zap.UseFlagOptions(&opts), zap.WriteTo(&r33LockedWriter{c: c})))
}

// r33Rec wraps the event recorder of a harness while the canary spec runs: the objects that an event names, its type, reason, action
// and note are scanned (M8 of lsn-main's verdict on 6270e979: the fake recorder keeps the type, the reason and the note only), then the
// event goes to rec.
func r33Rec(rec events.EventRecorder) events.EventRecorder {
	c := r33CanaryRun
	if c == nil {
		return rec
	}
	return r33Recorder{c: c, next: rec}
}

// r33Recorder is r33Rec's recorder.
type r33Recorder struct {
	c    *r33Canary
	next events.EventRecorder
}

func (r r33Recorder) Eventf(regarding, related runtime.Object, eventtype, reason, action, note string, args ...any) {
	r.c.mu.Lock()
	r.c.events++
	r.c.mu.Unlock()
	for i, o := range []runtime.Object{regarding, related} {
		if o == nil {
			continue
		}
		if raw, err := json.Marshal(o); err == nil {
			r.c.scan(fmt.Sprintf("event object %d", i), string(raw), nil)
		}
	}
	r.c.scan("event", strings.Join([]string{eventtype, reason, action, fmt.Sprintf(note, args...)}, " | "), nil)
	if r.next != nil {
		r.next.Eventf(regarding, related, eventtype, reason, action, note, args...)
	}
}

// r33LockedWriter writes into the log buffer of a run under its lock.
type r33LockedWriter struct{ c *r33Canary }

func (w *r33LockedWriter) Write(p []byte) (int, error) {
	w.c.mu.Lock()
	defer w.c.mu.Unlock()
	return w.c.logs.Write(p)
}

// r33Start starts a canary run for the test, and ends it with the test.
func r33Start(t *testing.T) *r33Canary {
	t.Helper()
	c := &r33Canary{byOrig: map[string]string{}, source: map[string]string{}, key: map[string]string{}, forms: map[string][]string{}}
	r33CanaryRun = c
	t.Cleanup(func() { r33CanaryRun = nil })
	return c
}

// r33BackupWorld runs reconcileDatabaseBackup on a managed Keycloak whose backup credentials Secret has its secret key and no access
// key id: the condition that waits for the keys names the keys, never a value (P6b of lsn-main's R2 on round 32).
func r33BackupWorld(t *testing.T, data map[string][]byte) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "dev-uid"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Database: &lasuitev1alpha1.KeycloakDatabase{Managed: true,
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://fake-kc-backups",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "fake-kc-s3"}}}}}}}
	cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: "fake-kc-s3", ResourceVersion: "5"}, Data: data}).Build())
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Providers: platform.StaticProviders{
		infra.ProviderBarmanCloud: true, infra.ProviderCNPG: true},
		S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: true}, nil
		}}
	resetBucketChecks()
	msg, _, _, err := r.reconcileDatabaseBackup(r33Ctx(context.Background()), sp)
	text := msg
	if err != nil {
		text += " " + err.Error()
	}
	for _, c := range sp.Status.Conditions {
		text += " " + c.Type + ": " + c.Message
	}
	return text
}

// TestR33NoCanaryLeavesTheReconcilers is the canary spec over the matrix of tag30States (both targets, every mark: the why, the note,
// the events, IdentityReady as the reconcilers write it), the matrix of R33 (revB31Pass), the backup world, and the P1b worlds (the
// Suite reconciler: its events, conditions and error, in the pass and in the delete).
func TestR33NoCanaryLeavesTheReconcilers(t *testing.T) {
	c := r33Start(t)
	reached := 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				where := fmt.Sprintf("%s, external %v, mark %q", name, external, mark)
				why, note, more := tag30PassAll(t, external, mark, st)
				c.scan(where+": why", why, nil)
				c.scan(where+": note", note, nil)
				for i, m := range more {
					c.scan(fmt.Sprintf("%s: text %d", where, i), m, nil)
				}
				c.scan(where+": IdentityReady", revc29Reconcile(t, external, mark, st), nil)
				reached++
			}
		}
	}
	for sname, st := range map[string]revB31World{
		"first refused pass":  {bootstrapped: true, clientErr: invalidClient()},
		"second refused pass": {bootstrapped: true, refused: true, clientErr: invalidClient()},
		"neither":             {clientErr: invalidClient()},
	} {
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "own", "foreign"} {
				for aname, admins := range r33Admins {
					w := st
					w.external, w.adminRef, w.mark = external, "fake-admin-ref", mark
					admins(&w)
					why, note := revB31Pass(t, "dev", "lasuite-dev", w)
					where := fmt.Sprintf("R33 %s, external %v, mark %q, admins %s", sname, external, mark, aname)
					c.scan(where+": why", why, nil)
					c.scan(where+": note", note, nil)
					reached++
				}
			}
		}
	}
	for _, data := range []map[string][]byte{
		{infra.KeySecretAccessKey: []byte("fake-secret-key")},
		{infra.KeyAccessKeyID: []byte("fake-key-id")},
		{infra.KeyAccessKeyID: []byte(""), infra.KeySecretAccessKey: []byte("fake-secret-key")},
	} {
		c.scan("the backup world", r33BackupWorld(t, data), nil)
		reached++
	}
	for _, deleting := range []bool{false, true} {
		for _, pc := range append([]p1bCase{p1bOwn}, p1bStops...) {
			w := newP1bWorld(t, pc, deleting)
			rec := events.NewFakeRecorder(64)
			var sent []string
			r := w.suiteReconciler(&sent, r33Rec(rec))
			_, err := r.Reconcile(r33Ctx(context.Background()), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
			where := fmt.Sprintf("P1b %s, deleting %v", pc.name, deleting)
			if err != nil {
				c.scan(where+": error", err.Error(), nil)
			}
			for len(rec.Events) > 0 {
				c.scan(where+": event", <-rec.Events, nil)
			}
			got := &lasuitev1alpha1.Suite{}
			if err := w.cl.Get(context.Background(), client.ObjectKeyFromObject(w.suite), got); err == nil {
				for _, cond := range got.Status.Conditions {
					c.scan(where+": condition "+cond.Type, cond.Message, nil)
				}
			}
			reached++
		}
	}
	c.scan("the log of the operator", c.logs.String(), nil)
	// C36-3 of lsn-security's round 35: W's new secret is learned from the Secret of the client of the platform on a W state.
	wLearned := 0
	for v, src := range c.source {
		if !strings.HasPrefix(v, "fake-canary-") && src == "lasuite-dev/dev-keycloak-operator-client" && c.key[v] == keyClientSecret {
			wLearned++
		}
	}
	if len(c.source) < 10 || reached < 200 || wLearned == 0 {
		t.Errorf("the canary run reached too little: %d canaries (%d learned, %d of them W's secret), %d states", len(c.source),
			c.learned, wLearned, reached)
	}
	sort.Strings(c.leaks)
	for i, l := range c.leaks {
		if i >= 40 {
			t.Errorf("... and %d more", len(c.leaks)-40)
			break
		}
		t.Errorf("a canary left the reconciler: %s", l)
	}
	t.Logf("%d canaries over %d states, %d bytes of log", len(c.source), reached, c.logs.Len())
}

// TestR33TheCanaryNetSeesALeak is the control of the net: a reconciler that would write a value read from a Secret into a condition,
// a log line, an annotation of a ConfigMap or another Secret is seen by each sink.
func TestR33TheCanaryNetSeesALeak(t *testing.T) {
	c := r33Start(t)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: "fake-src"}, Data: map[string][]byte{"password": []byte("fake-value")}}).Build())
	ctx := r33Ctx(context.Background())
	s := &corev1.Secret{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-src"}, s); err != nil {
		t.Fatal(err)
	}
	value := string(s.Data["password"])
	if !strings.HasPrefix(value, "fake-canary-fake-src-password-") {
		t.Fatalf("the read is not masked: %q", value)
	}
	logf.FromContext(ctx).Info("fake", "value", value)
	if err := cl.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm",
		Annotations: map[string]string{"fake": value}}}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-other", Name: "fake-dst"},
		Data: map[string][]byte{"x": []byte(value)}}); err != nil {
		t.Fatal(err)
	}
	c.scan("a condition", "waiting for "+value, nil)
	c.scan("the log", c.logs.String(), nil)
	for _, want := range []string{"a condition", "the log", "create *v1.ConfigMap", "create Secret lasuite-other/fake-dst data x"} {
		found := false
		for _, l := range c.leaks {
			found = found || strings.HasPrefix(l, want)
		}
		if !found {
			t.Errorf("the net does not see the leak into %s: %v", want, c.leaks)
		}
	}
}
