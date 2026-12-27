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

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	"github.com/startxfr/lsn-operator/internal/platform"
)

// r33CanaryPlain are the keys of a Secret that are no secret: the operator may name their values (TestTheGuideReadsOnlyTheSafeValuesOf
// ASecret reads only these two).
var r33CanaryPlain = map[string]bool{"username": true, keyClientID: true}

// r33CanaryAllowed names, per source Secret, the Secrets that the operator is meant to fill with its values (namespace/name; "*" for
// any name of that namespace). The source Secret itself is always allowed (a write of the same Secret).
var r33CanaryAllowed = map[string][]string{
	// The external components of the P1b world: the connection Secrets of the Suite, in its own namespace (the control, its own label).
	p1bTaken + "/fake-owner-creds": {"fake-team/*"},
}

// r33Canary is one run of the canary spec.
type r33Canary struct {
	mu     sync.Mutex
	byOrig map[string]string // namespace/name/key/value -> canary
	source map[string]string // canary -> namespace/name
	n      int
	leaks  []string
	logs   bytes.Buffer
}

// r33CanaryRun is set by the canary spec only; every harness that reads it does nothing while it is nil.
var r33CanaryRun *r33Canary

// mask replaces the secret values of s by their canaries.
func (c *r33Canary) mask(s *corev1.Secret) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range s.Data {
		if r33CanaryPlain[k] || bytes.HasPrefix(v, []byte("fake-canary-")) {
			continue
		}
		key := s.Namespace + "/" + s.Name + "/" + k + "/" + string(v)
		canary, ok := c.byOrig[key]
		if !ok {
			c.n++
			canary = fmt.Sprintf("fake-canary-%s-%s-%d", s.Name, k, c.n)
			c.byOrig[key] = canary
			c.source[canary] = s.Namespace + "/" + s.Name
		}
		s.Data[k] = []byte(canary)
	}
}

// scan records a leak for each canary in text, unless allowed says that its source may be there.
func (c *r33Canary) scan(where, text string, allowed func(source string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for canary, source := range c.source {
		if strings.Contains(text, canary) && (allowed == nil || !allowed(source)) {
			c.leaks = append(c.leaks, fmt.Sprintf("%s holds %s (from %s)", where, canary, source))
		}
	}
}

// secretAllowed says whether a Secret namespace/name may hold the values of source.
func r33SecretAllowed(source, namespace, name string) bool {
	if source == namespace+"/"+name {
		return true
	}
	for _, dest := range r33CanaryAllowed[source] {
		if dest == namespace+"/"+name || dest == namespace+"/*" {
			return true
		}
	}
	return false
}

// write checks an object that a reconciler writes.
func (c *r33Canary) write(verb string, obj any) {
	if s, ok := obj.(*corev1.Secret); ok {
		where := verb + " Secret " + s.Namespace + "/" + s.Name
		meta, _ := json.Marshal(s.ObjectMeta)
		c.scan(where+" metadata", string(meta), nil)
		for k, v := range s.Data {
			c.scan(where+" data "+k, string(v), func(src string) bool { return r33SecretAllowed(src, s.Namespace, s.Name) })
		}
		for k, v := range s.StringData {
			c.scan(where+" stringData "+k, v, func(src string) bool { return r33SecretAllowed(src, s.Namespace, s.Name) })
		}
		return
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		raw = []byte(fmt.Sprintf("%+v", obj))
	}
	c.scan(fmt.Sprintf("%s %T", verb, obj), string(raw), nil)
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
			return err
		},
		List: func(ctx context.Context, w client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			err := w.List(ctx, list, opts...)
			if l, ok := list.(*corev1.SecretList); ok && err == nil {
				for i := range l.Items {
					c.mask(&l.Items[i])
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
	return logf.IntoContext(ctx, zap.New(zap.WriteTo(&r33LockedWriter{c: c}), zap.UseDevMode(true)))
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
	c := &r33Canary{byOrig: map[string]string{}, source: map[string]string{}}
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
			r := w.suiteReconciler(&sent, rec)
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
	if len(c.source) < 10 || reached < 200 {
		t.Errorf("the canary run reached too little: %d canaries, %d states", len(c.source), reached)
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
