package controller

// The stop of a platform still on v0.5, a new Keycloak resource, and a v0.5 mark of another Keycloak: specs adapted from
// lsn-security's R11 reviewers A, B and C on 4bbaa403 (lsn-main's verdict on 4bbaa403, MUST 7 to 9, and its addendum 1).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"text/template"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/jsonpath"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func regenerateClient(t *testing.T, d *d3, clientID string) {
	t.Helper()
	c := *mustClient(t, d.fake, clientID)
	c.Secret = "fake-regenerated"
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
		t.Fatal(err)
	}
}

// TestAStoppedV05PlatformStaysStoppedWhenAnAdminComesBack (MUST 7 (a) and MUST 8, after reviewers A's RA17-1 and B's RB1, managed and
// external): a platform still on the client of v0.5 whose move waits for an admin, stopped as identity.md says (every admin revoked,
// then the secret of lsn-operator regenerated; the Secret kept), then an admin that works again: the move waits for a person, with the
// reason of the client of v0.5; the operator does not run again.
func TestAStoppedV05PlatformStaysStoppedWhenAnAdminComesBack(t *testing.T) {
	for _, external := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		v05Secret(t, d, "shared")
		tg := managedTarget(d.sp, d.kc)
		if external {
			tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		}
		pass := func() (string, string) {
			t.Helper()
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil {
				t.Fatal(err)
			}
			return why, note
		}
		d.initial = true // no admin works: the move waits, the platform runs on lsn-operator
		if why, note := pass(); why != "" || !strings.Contains(note, "still on the client lsn-operator") {
			t.Fatalf("external %v, setup: %q %q", external, why, note)
		}
		regenerateClient(t, d, identity.LegacyOperatorClientID) // the stop: the admins first, then the secret of lsn-operator
		if why, _ := pass(); !strings.Contains(why, "a person decides, and the operator moves nothing") {
			t.Fatalf("external %v: the stop does not give the reason of the client of v0.5: %q", external, why)
		}
		d.initial = false // an admin comes back; the Secret was never deleted
		why, _ := pass()
		if why == "" || string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID ||
			d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
			t.Errorf("external %v: an admin that comes back undid the stop of a platform still on v0.5: %q", external, why)
		}
	}
}

// TestAMovedPlatformStopHoldsWithoutTheDelete (reviewer B's RB1 control): a platform that already moved, stopped without the delete,
// stays refused when an admin comes back.
func TestAMovedPlatformStopHoldsWithoutTheDelete(t *testing.T) {
	for _, external := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		tg := managedTarget(d.sp, d.kc)
		if external {
			tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		}
		pass := func() string {
			t.Helper()
			why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil {
				t.Fatal(err)
			}
			return why
		}
		if why := pass(); why != "" {
			t.Fatalf("setup: %q", why)
		}
		d.initial = true
		regenerateClient(t, d, "lsn-operator-dev")
		if why := pass(); !strings.Contains(why, "unauthorized_client") {
			t.Fatalf("after the regenerate: %q", why)
		}
		d.initial = false
		if why := pass(); !strings.Contains(why, "unauthorized_client") {
			t.Errorf("external %v: an admin that comes back undid the stop of a moved platform: %q", external, why)
		}
	}
}

// TestANewKeycloakResourceUndoesAStopWithoutTheDelete (MUST 8, after reviewer B's RB1b): on a moved platform stopped without the
// delete, a Keycloak resource made again (a new UID, a new marker) with an admin that works bootstraps with the clientSecret of the
// Secret: the stop is undone, which is why identity.md says to redo the stop after it.
func TestANewKeycloakResourceUndoesAStopWithoutTheDelete(t *testing.T) {
	if !strings.Contains(stopParagraph(t), "a recreated Keycloak resource is a new marker: redo the stop after either") {
		t.Errorf("the stop does not say to redo it after a new Keycloak resource: %q", stopParagraph(t))
	}
	d := newD3(t)
	withKeycloak26(d)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	d.initial = true
	regenerateClient(t, d, "lsn-operator-dev")
	if why, _ := d.pass(); !strings.Contains(why, "unauthorized_client") {
		t.Fatalf("after the regenerate: %q", why)
	}
	d.kc.SetUID("kc-uid-2") // the Keycloak resource made again
	d.initial = false       // and an admin works
	why, _ := d.pass()
	if own := mustClient(t, d.fake, "lsn-operator-dev"); why != "" || own.Secret != string(mustCreds(t, d).Data[keyClientSecret]) {
		t.Errorf("a new Keycloak resource should bootstrap with the secret of the Secret (the reason of \"redo the stop\"): %q", why)
	}
}

// TestTheForeignMarkTextsAgree (MUST 9 of lsn-main's addendum on 4bbaa403, after reviewers A's RA17-3 and B's RB6): on the former
// Keycloak, which the operator no longer watches, the switch sentence, the paragraph of the mark and the note send to its clean-up,
// which gives lsn-operator-<platform> nothing and deletes it there; never to the hand grant of "The client of v0.5 by hand".
func TestTheForeignMarkTextsAgree(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "**The step of `v0.5` on a former Keycloak**.")
	if i < 0 {
		t.Fatal("no paragraph of the mark")
	}
	j := strings.Index(text[i:], "legacy-client-pending- -o name`")
	if j < 0 {
		t.Fatal("no end of the paragraph of the mark")
	}
	para := text[i : i+j]
	same := strings.Index(para, "- **The same Keycloak**")
	copied := strings.Index(para, "- **A copy**")
	// The head of another Keycloak puts the records first, in both directions (H1 of lsn-main's verdict on 4c1b6cdb).
	other := strings.Index(para, "- **Another Keycloak** (both URLs print a `kid` and none in common, and your records show no "+
		"copy: another Keycloak, under the guard above.")
	nomark := strings.Index(para, "The clean-up of another Keycloak applies with no mark too")
	if same < 0 || copied < same || other < copied || nomark < other {
		t.Fatalf("the paragraph of the mark has no branch for the same Keycloak, then a copy, then another one, then the case "+
			"with no mark: %q", para)
	}
	head, sameKC, copyKC, otherKC := para[:same], para[same:copied], para[copied:other], para[other:nomark]
	// MUST 11 of lsn-main's verdict on 6d5953e3: a copy is the same Keycloak on its new server, and another one on its former.
	for _, want := range []string{"on the new Keycloak, the steps of the same Keycloak above",
		"On the former one, if it runs or its database or disks are kept, at the address that your records give for it and " +
			"under the guard above, the clean-up of another Keycloak below"} {
		if !strings.Contains(copyKC, want) {
			t.Errorf("no %q in the branch of a copy", want)
		}
	}
	for _, want := range []string{"until you remove the mark, the operator retires no admin",
		"The realms of the Suites and their clients do not tell (the operator makes them on a new Keycloak too)",
		"Some or all in common prove nothing, since a copy carries them"} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q before the branches", want)
		}
	}
	// MUST 11: the same Keycloak under another URL or resource keeps the client of the platform.
	for _, want := range []string{"(the new key shows on the former URL, and your records show no copy and no former host name or proxy " +
		"moved to the new server: one server under a new host name or path (a redirect to the new URL counts only " +
		"with records of one server renamed), or a Keycloak resource made again on its own database kept in " +
		"place; or a former server on the same database (the guard))",
		"never delete `lsn-operator-<platform>`", "keep `lsn-operator-<platform>`",
		"delete `lsn-operator` once no other platform still on `v0.5` uses it"} {
		if !strings.Contains(sameKC, want) {
			t.Errorf("no %q in the branch of the same Keycloak", want)
		}
	}
	if strings.Contains(sameKC, "nothing, then delete it there") {
		t.Errorf("the branch of the same Keycloak deletes the live client: %q", sameKC)
	}
	// SHOULD 1 and SHOULD 6: another Keycloak, once the platform names the new one, with the guards of the None steps.
	for _, want := range []string{"once the platform names the new Keycloak; before that",
		"never give `lsn-operator-<platform>` anything there", "Give `lsn-operator-<platform>` nothing, then delete it there",
		"rule out a platform of the same name there: it uses that same client", "never `impersonation`, never a role of `master-realm`",
		"remove from it the `<realm>-realm` roles of the realms of this platform, and tell its owners",
		"never delete the Secret `<name>-keycloak-operator-client` for that clean-up: it now serves the new Keycloak",
		"delete the former `adminSecretRef` Secret, unless the platform now names that same Secret"} {
		if !strings.Contains(otherKC, want) {
			t.Errorf("no %q in the branch of another Keycloak", want)
		}
	}
	if strings.Contains(otherKC, "**The client of `v0.5` by hand**") || strings.Contains(otherKC, "as above") {
		t.Errorf("the branch of another Keycloak sends to the hand grant: %q", otherKC)
	}
	// MUST 12: a platform still on v0.5 at the switch has no mark.
	if !strings.Contains(para[nomark:], "when the platform was still on `v0.5` at the switch (its Secret named `lsn-operator`)") {
		t.Errorf("the case with no mark: %q", para[nomark:])
	}
	p := stopParagraph(t) + "and never on the same Keycloak (the same server, or one on the same database)."
	k := strings.Index(p, "At a switch of Keycloak")
	if k < 0 {
		t.Fatal("no switch sentence in the stop")
	}
	sw := p[k:]
	for _, want := range []string{"legacy-client-pending", "**The step of `v0.5` on a former Keycloak**",
		"or the Secret still names `lsn-operator` (read the client id as above)",
		"also with no mark when the Secret named `lsn-operator`", "tell the same server from another one or a copy",
		// S8 of lsn-main's verdict on 4c1b6cdb: the place and the guard of the delete.
		"there, at the address that your records give for it and under the guard of that section (after a copy, its first " +
			"steps first), delete `lsn-operator-<platform>` only once",
		"only once a platform of the same name is ruled out, and never on the same Keycloak (the same server, or one on the same database)."} {
		if !strings.Contains(sw, want) {
			t.Errorf("no %q in the switch sentence", want)
		}
	}
	if strings.Contains(sw, "**The client of `v0.5` by hand**") {
		t.Errorf("the switch sentence sends to the hand grant: %q", sw)
	}
	for _, mark := range []string{"url:https://old.example.org", "kc-uid"} {
		note := foreignLegacyNote(mark)
		for _, want := range []string{"or for this one under another URL or Keycloak resource",
			"(identity.md, The step of v0.5 on a former Keycloak), which tells the same server from another one or a " +
				"copy: on another Keycloak or the former one of a copy (after a copy, first the admin passwords of the " +
				"new Keycloak), give lsn-operator-<platform> nothing there, and delete it there once that address is " +
				"shown not to reach this Keycloak and not to share its database, and no platform of the same name uses it " +
				"there; on the same Keycloak (the same server, or one on the same database) keep it; in doubt, delete " +
				"nothing through the former URL",
			"whoever may write the Secret may write that mark, so take the former Keycloak and its admin from your own records, " +
				"never from it, and never give the admin of this Keycloak to another URL"} {
			if !strings.Contains(note, want) {
				t.Errorf("no %q in the foreign note: %q", want, note)
			}
		}
	}
}

// TestAForeignMarkIsSaidInEveryRefusal (after reviewer A's RA17-2): a pass where the client does not work, managed or external, says
// that the step was recorded for another Keycloak, never that the operator checks it again here.
func TestAForeignMarkIsSaidInEveryRefusal(t *testing.T) {
	for name, c := range map[string]passCase{
		"managed, refused, no admin": {clientErr: invalidClient(), adminThere: true, adminErr: disabledAccount(),
			legacy: "url:https://old.example.org"},
		"managed, unauthorized_client":  {clientErr: unauthorizedClient(), adminThere: true, legacy: "url:https://old.example.org"},
		"external, unauthorized_client": {external: "kc-admin", clientErr: unauthorizedClient(), adminThere: true, legacy: "kc-uid"},
		"external, refused, no admin": {external: "kc-admin", clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword(),
			legacy: "kc-uid"},
	} {
		why := runPass(t, c)
		if !strings.Contains(why, "was recorded for another Keycloak") || !strings.Contains(why, "once the platform names the new Keycloak, clean that up by hand") ||
			strings.Contains(why, "checks it again") || strings.Contains(why, "old.example.org") {
			t.Errorf("%s: %q", name, why)
		}
	}
}

// TestTheWayOutOfAForeignMarkSaysWhatItDrops (S-a of lsn-main's addendum on 4bbaa403, after reviewers A's RA17-2b and B's RB2): the
// first refused pass on a managed Keycloak with a mark of another Keycloak says that the delete of the Secret drops that mark and
// sends to the former Keycloak first, never "the operator checks it again after the new bootstrap" (which checks this Keycloak).
func TestTheWayOutOfAForeignMarkSaysWhatItDrops(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "url:https://old.example.org"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, note := d.pass(); !strings.Contains(note, "was recorded for another Keycloak (an external one)") {
		t.Fatalf("no foreign note: %q", note)
	}
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev") // a new bootstrap is needed
	d.initial = true                                              // and no admin works
	why, _ := d.pass()
	if !strings.Contains(why, "was recorded for another Keycloak (an external one), or for this one under another URL or Keycloak "+
		"resource (whoever may write the Secret may write that mark: take the former Keycloak from your own records, never from it): note it, since the delete of the Secret lasuite-dev/dev-keycloak-operator-client drops its mark, and once the "+
		"platform names the new Keycloak, clean that up by hand, deleting nothing through an "+
		"address before it is shown not to reach this Keycloak and not to share its database; after a copy, first the admin passwords of the new Keycloak (identity.md, The step of v0.5 on a former Keycloak)") ||
		strings.Contains(why, "checks it again") {
		t.Errorf("first refused pass: %q", why)
	}
}

// TestTheSwitchSentenceKeepsTheStepOfV05 (after reviewer C): the delete of the Secret at a switch drops the mark of the step of v0.5
// of the former Keycloak (the note goes, and the initial admin is retired), so the switch sentence sends to that step first.
func TestTheSwitchSentenceKeepsTheStepOfV05(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	const old = "url:https://old.example.org"
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev"),
		Annotations: map[string]string{annotationBootstrapped: old, annotationLegacyPending: old}},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake-old")}}); err != nil {
		t.Fatal(err)
	}
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "was recorded for another Keycloak (an external one)") ||
		d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Fatalf("a foreign mark gives the note and keeps the initial admin: why %q note %q", why, note)
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	why, note = d.pass()
	if why != "" || strings.Contains(note, "another Keycloak") || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Fatalf("after the delete the step of the former Keycloak is forgotten: why %q note %q", why, note)
	}
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "At a switch of Keycloak")
	if i < 0 {
		t.Fatal("no switch sentence")
	}
	sentence := text[i:]
	if j := strings.Index(sentence, "and never on the same Keycloak (the same server, or one on the same database)."); j >= 0 {
		sentence = sentence[:j]
	}
	// First note the step (the delete drops its mark), then switch and delete, and only then clean up the former Keycloak (SHOULD 1
	// of lsn-main's verdict on e7df48ba: before the switch the operator still holds an admin there and makes its client again).
	first := strings.Index(sentence, "legacy-client-pending")
	// Before the switch, on a Keycloak that the operator runs, step 2 of A copy (H4 i of lsn-main's addendum 1 on 4c1b6cdb, S2 of its
	// verdict on d11615fd), then the switch and the delete.
	switched := strings.Index(sentence, "on a Keycloak that the operator runs, do step 2 of **A copy** before the platform names the copy")
	del := strings.Index(sentence, "then switch the platform, then delete the Secret `<name>-keycloak-operator-client` at once")
	after := strings.Index(sentence, "Once the platform names the new Keycloak, tell the same server from another one or a copy, and "+
		"do the clean-up of the former Keycloak")
	if first < 0 || switched < first || del < switched || after < del {
		t.Errorf("the switch sentence: the step noted, then the switch and the delete, then the clean-up: %q", sentence)
	}
}

// kubectlGoTemplate replays kubectl's -o go-template (k8s.io/cli-runtime pkg/printers/template.go, after reviewer C): text/template
// with exists and base64decode, missingkey=default or error after --allow-missing-template-keys, the object as JSON in a map; on an
// error it writes the template and the raw data of the object to stdout.
func kubectlGoTemplate(tmpl string, allowMissing bool, obj any) (string, error) {
	t, err := template.New("output").Funcs(template.FuncMap{
		"exists": func(any, ...string) bool { return false }, "base64decode": func(string) (string, error) { return "", nil },
	}).Parse(tmpl) // a template of identity.md: a parse error is returned, never a panic
	if err != nil {
		return "", err
	}
	if allowMissing {
		t.Option("missingkey=default")
	} else {
		t.Option("missingkey=error")
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	out := map[string]any{}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	var w bytes.Buffer
	if err := t.Execute(&w, out); err != nil {
		fmt.Fprintf(&w, "Error executing template: %v. Printing more information for debugging the template:\n", err)
		fmt.Fprintf(&w, "\ttemplate was:\n\t\t%v\n", tmpl)
		fmt.Fprintf(&w, "\traw data was:\n\t\t%v\n", string(data))
		return w.String(), fmt.Errorf("error executing template %q: %v", tmpl, err)
	}
	return w.String(), nil
}

// kubectlJSONPath replays kubectl's -o jsonpath with the engine of client-go: on an error it returns the object in the error, which
// kubectl prints on stderr.
func kubectlJSONPath(tmpl string, allowMissing bool, obj any) (string, error) {
	j := jsonpath.New("out")
	if err := j.Parse(tmpl); err != nil {
		return "", err
	}
	j.AllowMissingKeys(allowMissing)
	data, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	var queryObj any = map[string]any{}
	if err := json.Unmarshal(data, &queryObj); err != nil {
		return "", err
	}
	var w bytes.Buffer
	if err := j.Execute(&w, queryObj); err != nil {
		return w.String(), fmt.Errorf("error executing jsonpath %q: object %#v", tmpl, queryObj)
	}
	return w.String(), nil
}

// TestTheSecretReadsPrintNoValueWhateverKubectlPrefers (S-b of lsn-main's addendum on 4bbaa403, after reviewer C): every read of the
// adminSecretRef Secret in identity.md (the names of the annotations, their values but the last-applied copy, the labels) runs on a
// Secret with no annotation and no label. With --allow-missing-template-keys=false (the command line, or a default of a kuberc) a
// missing key makes kubectl print the whole object; a read that pins the flag to true is run with true only.
func TestTheSecretReadsPrintNoValueWhateverKubectlPrefers(t *testing.T) {
	doc := strings.Join(strings.Fields(identityDoc(t)), " ")
	const password = "fake-admin-password"
	b64 := base64.StdEncoding.EncodeToString([]byte(password))
	created := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fake-admin-secret", Namespace: "lasuite-dev"},
		Data:       map[string][]byte{"username": []byte("fake-admin"), "password": []byte(password)}}
	n := 0
	for _, r := range []struct {
		re  *regexp.Regexp
		run func(string, bool, any) (string, error)
	}{
		// KUBERC=off command in front of each read (SHOULD 2 of lsn-main's verdict on 3fbec79a, C's N1 of lsn-security's R11).
		{regexp.MustCompile("`KUBERC=off command (kubectl get secret <adminSecretRef> -n <namespace> [^`]*-o go-template='([^']+)'[^`]*)`"), kubectlGoTemplate},
		{regexp.MustCompile("`KUBERC=off command (kubectl get secret <adminSecretRef> -n <namespace> [^`]*-o jsonpath='([^']+)'[^`]*)`"), kubectlJSONPath},
	} {
		for _, m := range r.re.FindAllStringSubmatch(doc, -1) {
			n++
			if !strings.Contains(m[1], "--allow-missing-template-keys=true") {
				t.Errorf("a read without --allow-missing-template-keys=true: %q", m[1])
			}
			if strings.Contains(m[2], "{.metadata}") || strings.HasPrefix(m[2], "{.data") {
				t.Errorf("a read widened past the labels: %q", m[1])
			}
			out, err := r.run(m[2], true, created)
			if strings.Contains(out, b64) || err != nil && strings.Contains(err.Error(), b64) {
				t.Errorf("%q prints the password", m[1])
			}
		}
	}
	if n < 3 {
		t.Errorf("only %d reads of the adminSecretRef Secret", n)
	}
	// The control: without the flag (false from a kuberc), the names read prints the whole Secret, the reason of the flag.
	if out, _ := kubectlGoTemplate(`{{range $k, $v := .metadata.annotations}}{{println $k}}{{end}}`, false, created); !strings.Contains(out, b64) {
		t.Errorf("control: without the flag the names read should print the raw data: %q", out)
	}
}

// TestAForeignMarkKeepsTheGivenSecret (S-d, after reviewer B's RB3): a mark of another Keycloak with a used given Secret, and an unused
// one: no check, copy, delete or grant here, the given Secret stays, and the note says so at every pass.
func TestAForeignMarkKeepsTheGivenSecret(t *testing.T) {
	for _, used := range []bool{true, false} {
		d := newD3(t)
		withKeycloak26(d)
		ctx := context.Background()
		if why, _ := d.pass(); why != "" {
			t.Fatalf("setup: %q", why)
		}
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		s := mustCreds(t, d)
		s.Annotations[annotationLegacyPending] = "url:https://old.example.org"
		if used {
			s.Annotations[annotationGivenUsed] = "kc-uid"
		}
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		d.give()
		for i := range 2 {
			why, note := d.pass()
			if why != "" || !d.given() || !strings.Contains(note, "another Keycloak") ||
				!strings.Contains(note, "keep") && !strings.Contains(note, "kept") {
				t.Errorf("used %v pass %d: why %q, given there %v, note %q", used, i, why, d.given(), note)
			}
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("used %v: lsn-operator deleted", used)
		}
		user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, mustClient(t, d.fake, "lsn-operator-dev").ID)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(d.fake.ClientRoles(keycloak.MasterRealm, user), func(r string) bool { return strings.Contains(r, "other-realm") }) {
			t.Errorf("used %v: roles copied", used)
		}
		if got := d.annotations()[annotationLegacyPending]; got != "url:https://old.example.org" {
			t.Errorf("used %v: the mark changed", used)
		}
	}
}

// TestAnEmptyMarkerNeverActs (S-d, after reviewer B's RB4): a target that names no Keycloak never takes a mark for its own.
func TestAnEmptyMarkerNeverActs(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	tg := managedTarget(d.sp, d.kc)
	tg.marker = ""
	if legacyPendingHere(mustCreds(t, d), tg) {
		t.Error("an empty marker acts on the mark")
	}
	if note, unchecked := foreignLegacy(mustCreds(t, d), tg); note == "" || unchecked == "" {
		t.Errorf("an empty marker takes a mark for its own: %q %q", note, unchecked)
	}
	if legacyPendingHere(&corev1.Secret{}, tg) {
		t.Error("no mark and an empty marker: the step would run with no mark")
	}
}

// TestAV05PlatformMovesOnceLsnOperatorIsGone (after reviewer B's RB5): identity.md says that a platform still on v0.5 moves at its next
// pass once lsn-operator is gone and an admin works.
func TestAV05PlatformMovesOnceLsnOperatorIsGone(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	d.initial = true
	if why, note := d.pass(); why != "" || !strings.Contains(note, "still on the client lsn-operator") {
		t.Fatalf("setup: %q %q", why, note)
	}
	d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID) // deleted by hand
	if why, _ := d.pass(); why == "" {
		t.Error("no admin: the platform should not run")
	}
	d.initial = false // an admin works
	if why, note := d.pass(); why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Errorf("not moved at the next pass: %q %q", why, note)
	}
}

// TestAFalseWithAnotherReasonMeasuresNothing (after reviewer A's RA17-4): a pass that never reaches the client (the CA Secret of the
// external Keycloak is missing) gives False with another reason while the client works; the stop says that any other reason proves
// nothing.
func TestAFalseWithAnotherReasonMeasuresNothing(t *testing.T) {
	scheme := stopScheme(t)
	sp := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
	sp.Spec.Identity.Keycloak.External.CASecretRef = &corev1.LocalObjectReference{Name: "kc-ca"} // not there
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
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}).Build()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme,
		NewKeycloakAdmin: func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := cr.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: f, f: f, creds: cc}, nil
			}
			return f, nil
		}}
	if _, err := r.reconcileExternalKeycloak(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if cond == nil || cond.Status != metav1.ConditionFalse {
		t.Fatalf("setup: the missing CA Secret gives no False: %v", cond)
	}
	if !strings.Contains(stopParagraph(t), "any other reason proves nothing") {
		t.Errorf("IdentityReady False (%s) while the client works, and the stop does not say that it proves nothing", cond.Reason)
	}
}
