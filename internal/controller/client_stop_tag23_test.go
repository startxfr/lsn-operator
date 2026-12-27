/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on 3fbec79a (MUST 11, MUST 13, SHOULD 1-7 and the nits) and of its precision on the switch between
// a managed and an external Keycloak.

// tag23Doc is identity.md with its blanks folded, as the reader sees it.
func tag23Doc(t *testing.T) string {
	t.Helper()
	return strings.Join(strings.Fields(identityDoc(t)), " ")
}

// TestEverySecretCommandTurnsTheKubercOff (SHOULD 2, and C's N1 of lsn-security's R11): every kubectl get, delete, create or
// annotate of a Secret in identity.md runs as KUBERC=off command kubectl: no default of a kuberc, and no shell alias or function
// named kubectl, adds a -v of 8 or more, which logs the answer, the whole Secret (a DELETE answers with the object), or a -o yaml.
func TestEverySecretCommandTurnsTheKubercOff(t *testing.T) {
	raw := strings.ReplaceAll(identityDoc(t), "\\\n", " ")
	// kubectl at the start of a line or of a code span too, then a separate check of what comes before it on its line (X9 of lsn-main's
	// addendum 2 on d11615fd: a span that began with a bare kubectl had a backtick before it, which the former regex never matched).
	// Any flags between kubectl and the verb, and every verb that reads or writes a Secret (T6 of lsn-main's verdict on 85ea908a);
	// flags between the verb and the kind, a list of kinds (configmap,secret), and oc too (N6 of lsn-security's addendum 1 on 7fb78708).
	cmd := regexp.MustCompile("(?m)(^|[\\s`])(kubectl|oc)\\b[^`\\n]*?\\b(get|delete|create|annotate|edit|patch|replace|label)\\s" +
		"(?:-[^\\s`]*\\s+(?:[^-\\s`][^\\s`]*\\s+)?)*(?:[a-z.]+,)*secrets?\\b")
	n := 0
	for _, loc := range cmd.FindAllStringIndex(raw, -1) {
		n++
		start := loc[0]
		if raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\n' || raw[start] == '`' {
			start++ // the blank or the backtick before kubectl
		}
		line := raw[strings.LastIndex(raw[:start], "\n")+1 : start]
		if !strings.HasSuffix(line, "KUBERC=off command ") {
			t.Errorf("a command on a Secret without KUBERC=off command: %q", raw[start:min(len(raw), start+80)])
		}
	}
	// The real count, on purpose: a command on a Secret that loses its prefix changes it (X9), and any new command on a Secret in
	// identity.md must update this count, so that its prefix is checked by a person too.
	// 19: the read of the user name of the initial admin (M1 of lsn-main's verdict on 55ee97a5).
	// 25: the six copies of R3-3's check that the Secret of adminSecretRef stays gone (lsn-main's round-32 verdict): the three notes of
	// the next pass, To stop the operator, the stop of the tries of a revoked admin, and the rule of the keep in A refused client.
	if n != 25 {
		t.Errorf("%d commands on a Secret, want 25: update this count with the doc", n)
	}
}

// TestTheTag23DocSentences (lsn-main's nits on 3fbec79a).
func TestTheTag23DocSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"(`cat -vet` shows the control bytes of the client id, a tab as `^I`, and a trailing newline as `$`:",
		"not a secret; `cat -vet` shows its control bytes, a tab as `^I`, and a trailing newline as `$`);",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"cat -A", "with nothing made", "the new `kid` there shows the same Keycloak"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// markedCreds is a Secret of the client of the operator with the mark given.
func markedCreds(mark string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
		Annotations: map[string]string{annotationLegacyPending: mark}}}
}

// TestARebootstrapKeepsAnEqualMarkForTheStep (SHOULD 6): on an external Keycloak, a Secret that names lsn-operator-dev, gone in
// Keycloak, with a mark of this target, bootstraps again with the admin of adminSecretRef; the mark is kept through that bootstrap,
// so the step copies the roles of the tagged lsn-operator and deletes it, then the mark goes. A clear at the bootstrap would skip the
// step and leave lsn-operator with its roles. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a Secret recorded on
// this target writes nothing to a gone client, so the bootstrap again is the unrecorded one (bootstrapped on another target), which
// keeps the mark of this target in the same way.
func TestARebootstrapKeepsAnEqualMarkForTheStep(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-old", tg.marker)
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = "url:https://kc-former.example.org"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	whys, notes := passes(t, d, tg, 1)
	if whys[0] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		t.Fatalf("no new bootstrap: %q %q", whys, notes)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!holdsRealm(heldRoles(t, d), "other-realm") {
		t.Errorf("the step did not run after the new bootstrap: notes %q", notes)
	}
	if mark := d.annotations()[annotationLegacyPending]; mark != "" {
		t.Errorf("the mark stays after the step: %q", mark)
	}
}

// TestTheNotesOfAMoveFollowTheStepOfD3 (lsn-main's nit on 3fbec79a): on a Keycloak that the operator runs, a move from another
// client where the check of D3 then finds a tagged lsn-operator says that the step ran, never "check it by hand"; with no lsn-operator
// there, the note says when the check runs. On an external Keycloak, a kept foreign mark with lsn-operator gone never asks to check
// it here.
func TestTheNotesOfAMoveFollowTheStepOfD3(t *testing.T) {
	for _, present := range []bool{true, false} {
		d := newD3(t)
		withKeycloak26(d)
		if present {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		}
		markedOperatorSecret(t, d, "fake-other", "fake-x", "")
		why, note := d.pass()
		if why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("present %v: no move: %q %q", present, why, note)
		}
		if present {
			if !strings.Contains(note, d3RanNote) || strings.Contains(note, "by hand (identity.md, The client of v0.5 by hand)") ||
				d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
				t.Errorf("a step of D3 in the pass of the move: %q", note)
			}
			continue
		}
		if !strings.Contains(note, otherLegacyNoteFor(managedTarget(d.sp, d.kc))) || strings.Contains(note, d3RanNote) ||
			strings.Contains(note, otherLegacyNote) {
			t.Errorf("no step of D3: %q", note)
		}
	}
	d := newD3(t)
	withKeycloak26(d)
	tg := testTarget()
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "url:https://old.example.org")
	whys, notes := passes(t, d, tg, 1)
	if whys[0] != "" || !strings.Contains(notes[0], keptForeignNote(tg, true)) || strings.Contains(notes[0], "once you remove that mark") {
		t.Errorf("a kept foreign mark with lsn-operator gone: %q %q", whys, notes)
	}
}

// TestAMarkWriteNeverOverwritesAConcurrentOne (R2's NIT-1 and lsn-main's nit on 3fbec79a): the mark of the check is written under
// the optimistic lock, so a mark that another writer put meanwhile gives a conflict, logged once, and stays.
func TestAMarkWriteNeverOverwritesAConcurrentOne(t *testing.T) {
	for _, value := range []string{testTarget().marker, ""} {
		d := newD3(t)
		markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "")
		stale := mustCreds(t, d)
		fresh := mustCreds(t, d)
		fresh.Annotations[annotationLegacyPending] = "url:https://other.example.org"
		if err := d.c.Update(context.Background(), fresh); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var logs bytes.Buffer
		ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
		if err := d.r.setLegacyPending(ctx, stale, value); !apierrors.IsConflict(err) {
			t.Errorf("value %q: a write over a concurrent mark: %v", value, err)
		}
		if got := d.annotations()[annotationLegacyPending]; got != "url:https://other.example.org" {
			t.Errorf("value %q: the concurrent mark is lost: %q", value, got)
		}
		mu.Lock()
		if n := strings.Count(logs.String(), "changed during the pass"); n != 1 {
			t.Errorf("value %q: the conflict is logged %d times: %q", value, n, logs.String())
		}
		mu.Unlock()
	}
}

// TestTheProofIsCutAtASpaceWithin64Bytes (lsn-main's nit on 3fbec79a): a space exactly 64 bytes before the bound is the cut, one 65
// bytes before is not.
func TestTheProofIsCutAtASpaceWithin64Bytes(t *testing.T) {
	cut := maxProof - len("…")
	at64 := strings.Repeat("x", cut-maxWordCut) + " " + strings.Repeat("y", 3000)
	if got := capProof(at64); got != at64[:cut-maxWordCut]+"…" {
		t.Errorf("a space at the bound minus 64: %d bytes, %q", len(got), got[max(0, len(got)-10):])
	}
	at65 := strings.Repeat("x", cut-maxWordCut-1) + " " + strings.Repeat("y", 3000)
	if got := capProof(at65); got != at65[:cut]+"…" {
		t.Errorf("a space at the bound minus 65: %d bytes, %q", len(got), got[max(0, len(got)-10):])
	}
}

// TestAWriteWithNoResourceVersionGivesAFixedError (B's NIT-1 of lsn-security's R11 on 3fbec79a): the error of controller-runtime for
// an optimistic lock with no resourceVersion prints the whole object, its data included; both writes under the lock give a fixed
// error instead, and write nothing.
func TestAWriteWithNoResourceVersionGivesAFixedError(t *testing.T) {
	d := newD3(t)
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own-secret", "")
	before := mustCreds(t, d)
	for name, write := range map[string]func(*corev1.Secret) error{
		"markBootstrapped": func(c *corev1.Secret) error {
			return d.r.markBootstrapped(context.Background(), c, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
				Secret: "fake-own-secret"}, testTarget().marker, false, setLegacyMark)
		},
		"setLegacyPending": func(c *corev1.Secret) error {
			return d.r.setLegacyPending(context.Background(), c, testTarget().marker)
		},
	} {
		creds := before.DeepCopy()
		creds.ResourceVersion = ""
		err := write(creds)
		if !errors.Is(err, errNoResourceVersion) || strings.Contains(err.Error(), "fake-own-secret") {
			t.Errorf("%s: %v", name, err)
		}
		if after := mustCreds(t, d); after.ResourceVersion != before.ResourceVersion {
			t.Errorf("%s: a write with no resourceVersion", name)
		}
	}
}
