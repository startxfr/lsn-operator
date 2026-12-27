/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security (round 34), file zz_revc34_canary_test.go. Adapted anchors (lint, on
// adoption): the counter events of TestRevC34TheCanaryMatrixHasEvents is nEvents (it shadowed the import).
// Reviewer C of lsn-security, round on 6270e979 (QC1): the sinks and the fidelity of the canary net of
// TestR33NoCanaryLeavesTheReconcilers. Each TestRevC34TheNet... spec asks the net to see one leak; a FAIL is a sink that the net does
// not watch. Fake data only.

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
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
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// revc34Leaked says whether the run recorded a leak whose text starts with where.
func revc34Leaked(c *r33Canary, where string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range c.leaks {
		if strings.HasPrefix(l, where) {
			return true
		}
	}
	return false
}

// revc34Read starts a run and reads the Secret lasuite-dev/fake-src with data through a wrapped fake client.
func revc34Read(t *testing.T, data map[string][]byte) (*r33Canary, client.WithWatch, context.Context, *corev1.Secret) {
	t.Helper()
	c := r33Start(t)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cl := r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: "fake-src"}, Data: data}).Build())
	ctx := r33Ctx(context.Background())
	s := &corev1.Secret{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "fake-src"}, s); err != nil {
		t.Fatal(err)
	}
	return c, cl, ctx, s
}

// TestRevC34TheNetSeesEveryLogLevel: the operator runs with a level that a person may raise (--zap-log-level); a value logged at
// V(2) or more is then a line of its log. The recording sink of the net is zap in development mode, whose level is Debug (V(1)).
func TestRevC34TheNetSeesEveryLogLevel(t *testing.T) {
	for _, v := range []int{0, 1, 2, 4} {
		t.Run(fmt.Sprintf("V(%d)", v), func(t *testing.T) {
			c, _, ctx, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
			logf.FromContext(ctx).V(v).Info("fake", "value", string(s.Data["password"]))
			c.scan("the log", c.logs.String(), nil)
			if !revc34Leaked(c, "the log") {
				t.Errorf("a value logged at V(%d) is not seen by the net", v)
			}
		})
	}
}

// TestRevC34TheNetSeesASecretApply: the Suite writes its Secrets by a server-side apply of their unstructured form
// (serverSideApply, after createOwnedSecret); the data of that form is base64. A value applied into a Secret that is not allowed for
// its source must be seen, as the typed create of the same Secret is (the control).
func TestRevC34TheNetSeesASecretApply(t *testing.T) {
	c, cl, ctx, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
	value := s.Data["password"]
	typed := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-other", Name: "fake-typed"}, Data: map[string][]byte{"x": value}}
	_ = cl.Create(ctx, typed)
	applied := typed.DeepCopy()
	applied.Name = "fake-applied"
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(applied)
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{Object: m}
	if got, _, _ := unstructured.NestedString(u.Object, "data", "x"); got != base64.StdEncoding.EncodeToString(value) {
		t.Fatalf("setup: the unstructured data is not base64: %q", got)
	}
	_ = cl.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner("fake"), client.ForceOwnership)
	if !revc34Leaked(c, "create Secret lasuite-other/fake-typed data x") {
		t.Errorf("control: the typed create is not seen: %v", c.leaks)
	}
	if !revc34Leaked(c, "apply") {
		t.Errorf("a canary applied into the Secret lasuite-other/fake-applied is not seen: %v", c.leaks)
	}
}

// TestRevC34TheNetSeesBinaryData: a canary in the binaryData of a ConfigMap (base64 in its JSON form).
func TestRevC34TheNetSeesBinaryData(t *testing.T) {
	c, cl, ctx, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
	_ = cl.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-cm"},
		BinaryData: map[string][]byte{"x": s.Data["password"]}})
	if !revc34Leaked(c, "create *v1.ConfigMap") {
		t.Errorf("a canary in binaryData is not seen: %v", c.leaks)
	}
}

// TestRevC34TheNetSeesAPartOfAValue: the first 16 bytes of a value (a cut such as capText or infra.Shorten); log only, the
// canaries share their prefix by design.
func TestRevC34TheNetSeesAPartOfAValue(t *testing.T) {
	c, _, _, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
	c.scan("a condition", "waiting for "+string(s.Data["password"])[:16]+"…", nil)
	t.Logf("a cut of 16 bytes seen: %v (%q)", revc34Leaked(c, "a condition"), string(s.Data["password"])[:16])
}

// TestRevC34TheMaskKeepsAnEmptyValue: the mask must not change what a reconciler decides: an empty key stays empty, or a "key is
// missing" branch is never taken while the net runs (the third case of the backup world of the shipped spec).
func TestRevC34TheMaskKeepsAnEmptyValue(t *testing.T) {
	data := func() map[string][]byte {
		return map[string][]byte{infra.KeyAccessKeyID: []byte(""), infra.KeySecretAccessKey: []byte("fake-secret-key")}
	}
	plain := r33BackupWorld(t, data()) // no run yet: no mask
	_, _, _, s := revc34Read(t, data())
	if v := s.Data[infra.KeyAccessKeyID]; len(v) != 0 {
		t.Errorf("an empty value is masked into %q", v)
	}
	masked := r33BackupWorld(t, data())
	if plain != masked {
		t.Errorf("the backup world with an empty access key id decides otherwise under the mask:\nplain  %.300q\nmasked %.300q", plain,
			masked)
	}
}

// TestRevC34WhatTheP1bOwnWorldWrites logs what the pass of the Suite in the P1b world of its own platform reads and writes, and the
// canaries that each Secret holds after it (log only).
func TestRevC34WhatTheP1bOwnWorldWrites(t *testing.T) {
	c := r33Start(t)
	w := newP1bWorld(t, p1bOwn, false)
	var writes []string
	rec := func(verb string, obj any) {
		if o, ok := obj.(client.Object); ok {
			writes = append(writes, fmt.Sprintf("%s %T %s/%s", verb, obj, o.GetNamespace(), o.GetName()))
			return
		}
		writes = append(writes, fmt.Sprintf("%s %T", verb, obj))
	}
	w.cl = interceptor.NewClient(w.cl, interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			rec("create", obj)
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			rec("update", obj)
			return cl.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			rec("patch", obj)
			return cl.Patch(ctx, obj, patch, opts...)
		},
		Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			if u, ok := obj.(interface{ GetName() *string }); ok && u.GetName() != nil {
				writes = append(writes, fmt.Sprintf("apply %T %s", obj, *u.GetName()))
			} else {
				rec("apply", obj)
			}
			return cl.Apply(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, cl client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			rec("update/"+sub, obj)
			return cl.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, cl client.Client, sub string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption) error {
			rec("patch/"+sub, obj)
			return cl.SubResource(sub).Patch(ctx, obj, patch, opts...)
		},
	})
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	_, err := r.Reconcile(r33Ctx(context.Background()), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	t.Logf("err %v; sent %v", err, sent)
	for _, l := range writes {
		t.Logf("write: %s", l)
	}
	srcs := make([]string, 0, len(c.source))
	for canary, src := range c.source {
		srcs = append(srcs, canary+" <- "+src)
	}
	sort.Strings(srcs)
	t.Logf("canaries: %v", srcs)
	for _, ns := range []string{"fake-team", p1bTaken} {
		secs := &corev1.SecretList{}
		if err := w.cl.List(context.Background(), secs, client.InNamespace(ns)); err != nil {
			t.Fatal(err)
		}
		for _, s := range secs.Items {
			var held []string
			for k, v := range s.Data {
				if strings.HasPrefix(string(v), "fake-canary-") {
					held = append(held, k)
				}
			}
			sort.Strings(held)
			t.Logf("Secret %s/%s holds canaries in %v", ns, s.Name, held)
		}
	}
	t.Logf("leaks: %v", c.leaks)
}

// TestRevC34TheCanaryMatrixHasEvents: the events of the SuitePlatform reconciler are a sink of the net (tag30PassAll drains them);
// the net watches it only if some state of the matrix records one (LegacyClientStepRan: a step that ran, or a move with its step).
func TestRevC34TheCanaryMatrixHasEvents(t *testing.T) {
	nEvents, states := 0, 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for _, st := range tag30States {
				_, _, more := tag30PassAll(t, external, mark, st)
				nEvents += len(more) - 1 // more[0] is the condition message
				states++
			}
		}
	}
	t.Logf("%d events of the SuitePlatform reconciler over %d states of tag30States", nEvents, states)
	if nEvents == 0 {
		t.Errorf("no state of the canary matrix records an event of the SuitePlatform reconciler: its event sink is never exercised")
	}
}

// TestRevC34TheNetSeesALoggedDataMap: a log key/value that holds the data of a Secret (a map of bytes, or the Secret itself): the
// encoder writes the bytes as base64, which the older net of reviewer C (revc20B64) looks for and this one does not.
func TestRevC34TheNetSeesALoggedDataMap(t *testing.T) {
	for name, kv := range map[string]func(s *corev1.Secret) any{
		"the data map": func(s *corev1.Secret) any { return s.Data },
		"the Secret":   func(s *corev1.Secret) any { return s },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, ctx, s := revc34Read(t, map[string][]byte{"password": []byte("fake-value")})
			logf.FromContext(ctx).Info("fake", "value", kv(s))
			c.scan("the log", c.logs.String(), nil)
			if !revc34Leaked(c, "the log") {
				t.Errorf("%s logged is not seen by the net: %.300q", name, c.logs.String())
			}
		})
	}
}
