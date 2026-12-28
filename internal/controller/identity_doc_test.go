package controller

// Checks of docs/user-guide/identity.md, for the procedures that a person follows with an admin of the master realm (T4 of lsn-main's
// list on 94727a8b, after lsn-security's reviewer C).

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func identityDoc(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(doc)
}

var (
	codeSpan    = regexp.MustCompile("`([^`]+)`")
	fencedBlock = regexp.MustCompile("(?ms)^\\s*```.*?^\\s*```[^\\n]*$")
)

// commandLines is every line of a fenced block of the text (the shell commands that a person copies), trimmed.
func commandLines(text string) []string {
	var out []string
	for _, block := range fencedBlock.FindAllString(text, -1) {
		joined := strings.ReplaceAll(block, "\\\n", " ") // a line that ends with a backslash goes on
		for _, line := range strings.Split(joined, "\n") {
			if line = strings.Join(strings.Fields(line), " "); line != "" && !strings.HasPrefix(line, "```") {
				out = append(out, line)
			}
		}
	}
	return out
}

// kcadmProse are the spans that name kcadm.sh in a sentence, not as a command (lsn-main's verdict on 343cbc4c: every other one is a
// command).
var kcadmProse = map[string]bool{"kcadm.sh": true, "kcadm.sh update -s": true, "kubectl exec ... -- kcadm.sh": true}

// kcadmAt finds kcadm.sh anywhere in a command (after a path, or after a pipe).
var kcadmAt = regexp.MustCompile(`(^|\W)kcadm\.sh\s`)

// codeSpans is every inline code span of the text, the fenced blocks left out (they would shift the pairs of backticks).
func codeSpans(text string) []string {
	matches := codeSpan.FindAllStringSubmatch(fencedBlock.ReplaceAllString(text, ""), -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.Join(strings.Fields(m[1]), " "))
	}
	return out
}

// TestEveryKcadmCommandOfIdentityMdCarriesConfig: every kcadm.sh command, in a span or in a fenced block, carries --config <path>
// (config credentials included), and every kcadm.sh get keeps --fields (a full read of a confidential client prints its secret);
// no command reads the secret of a client.
func TestEveryKcadmCommandOfIdentityMdCarriesConfig(t *testing.T) {
	text := identityDoc(t)
	n := 0
	for _, command := range append(codeSpans(text), commandLines(text)...) {
		if kcadmProse[command] || !kcadmAt.MatchString(command+" ") {
			continue
		}
		// No configuration of a former Keycloak: the test of the mark logs in to none (lsn-main's nit on 3fbec79a).
		if !strings.Contains(command, "--config <path>") && !strings.Contains(command, `--config "$d/kcadm.config"`) {
			t.Errorf("no --config: %q", command)
		}
		if strings.Contains(command, "kcadm.sh get ") && !strings.Contains(command, "--fields ") {
			t.Errorf("no --fields: %q", command)
		}
		n++
	}
	// No span nor command line touches the secret of a client, but the invalidation of a rotated secret.
	for _, command := range append(codeSpans(text), commandLines(text)...) {
		if strings.Contains(command, "client-secret") &&
			command != "kcadm.sh delete clients/<id>/client-secret/rotated -r master --config <path>" {
			t.Errorf("a read of the secret of a client: %q", command)
		}
	}
	if n < 9 { // the nine commands of identity.md today; prose spans are not counted
		t.Errorf("only %d kcadm.sh commands read", n)
	}
}

// TestNoSecretOnACommandLineOfIdentityMd: no code span nor command line of identity.md puts a password, a client secret or a token on
// a command line.
func TestNoSecretOnACommandLineOfIdentityMd(t *testing.T) {
	bad := regexp.MustCompile(`(?i)--password[ =]\S|--secret[ =]\S|-s ['"]?\w*secret=|--set ['"]?\w*secret=|` +
		`--from-literal[ =]['"]?\S*(password|secret|token)|authorization: bearer \S|KC_CLI_PASSWORD=|KC_CLI_CLIENT_SECRET=|--fields[ =]\S*secret|` +
		`echo\b[^|]*\$\{?pw`)
	text := identityDoc(t)
	spans := codeSpans(text)
	for _, command := range append(spans, commandLines(text)...) {
		if bad.MatchString(command) {
			t.Errorf("a secret on a command line: %q", command)
		}
	}
	if len(spans) < 500 {
		t.Errorf("only %d spans read", len(spans))
	}
	// No fenced YAML of a Secret holds a password.
	for _, block := range fencedBlock.FindAllString(text, -1) {
		if strings.Contains(block, "kind: Secret") && regexp.MustCompile(`(?im)^\s*password\s*:`).MatchString(block) {
			t.Errorf("a Secret with a password in a fenced block: %q", block)
		}
	}
}

// TestTheV05GrantsAreTheCreatorRoles pins the one canonical hand step of the roles of the client of v0.5 (lsn-main's verdicts on
// 343cbc4c and eb2d6866): its roles are create-realm, default-roles-master and the 17 roles of the creator of a realm, impersonation
// appears in identity.md only as "never impersonation", and the short copies point to that step.
func TestTheV05GrantsAreTheCreatorRoles(t *testing.T) {
	raw := identityDoc(t)
	text := strings.Join(strings.Fields(raw), " ")
	start := strings.Index(text, "**The client of `v0.5` by hand**. In this order. If the client `lsn-operator` was regenerated or "+
		"disabled and you did not do it, ask who did first: it may be a stop (**To stop the operator**), which the new bootstrap "+
		"undoes; if it may be a revocation (or a stop), or you cannot tell, keep it as it is, tell the owner and stop there; a "+
		"revocation is lifted only by whoever made it, or on their word; if not, first the new bootstrap: once `IdentityReady` is "+
		"`True`")
	if start < 0 {
		t.Fatal("no canonical step")
	}
	n := strings.Index(text[start:], "and an admin works).")
	if n < 0 {
		t.Fatal("no end of the canonical step")
	}
	step := text[start : start+n]
	for _, want := range []string{"only the 17 roles of **A refused client**: never `impersonation`, never a role of `master-realm`",
		"for each `<realm>-realm` of the realms that the records of the Suites of this platform name, checked by their tag",
		"and whose roles the client `lsn-operator` holds (its role mapping",
		"never the realms of another platform or cluster that `lsn-operator` also holds",
		"gets, after you tell its owner, only the `<realm>-realm` of the realms that the records of its Suites name",
		"Then delete the client `lsn-operator` only once no other platform of this Keycloak, of any cluster, may still log in with it; if one may, or you cannot tell, keep it, and tell the owners",
		"this platform, if it is still on `v0.5`, moves at its next pass once `lsn-operator` is gone"} {
		if !strings.Contains(step, want) {
			t.Errorf("no %q in the canonical step", want)
		}
	}
	role := regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)
	allowed := map[string]bool{"create-realm": true, "default-roles-master": true, "impersonation": true, "master-realm": true,
		"lsn-operator": true}
	for _, m := range codeSpan.FindAllStringSubmatch(step, -1) {
		if role.MatchString(m[1]) && !allowed[m[1]] {
			t.Errorf("a role %q in the canonical step", m[1])
		}
	}
	for i := strings.Index(text, "impersonation"); i >= 0; i = next(text, i, "impersonation") {
		// The one residual that names it as copied, never as a grant (R1's nit of lsn-main's verdict on d11615fd).
		if strings.HasPrefix(text[i:], "impersonation` included when the copied client holds it, a residual as the others of this list") {
			continue
		}
		if before := strings.ToLower(text[max(0, i-7):i]); before != "never `" {
			t.Errorf("impersonation not as \"never impersonation\": %q", text[max(0, i-40):min(len(text), i+20)])
		}
	}
	if strings.Contains(text, "17 of each") || strings.Contains(text, "17 roles of each") {
		t.Error("a short copy of the grant")
	}
	if n := strings.Count(text, "**The client of `v0.5` by hand**"); n < 6 {
		t.Errorf("only %d pointers to the canonical step", n)
	}
}

// next is the index of the next occurrence of sub in text after the one at i, or -1.
func next(text string, i int, sub string) int {
	j := strings.Index(text[i+len(sub):], sub)
	if j < 0 {
		return -1
	}
	return i + len(sub) + j
}

// TestTheNoneParagraphNeverWaitsForABootstrap holds the MUST of lsn-main's verdict on eb2d6866: under realmManagement None the
// operator never bootstraps again, so the paragraph never waits for a new bootstrap nor gives roles to the client of the platform.
func TestTheNoneParagraphNeverWaitsForABootstrap(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	start := strings.Index(text, "**On a platform that no longer manages the realms**")
	end := strings.Index(text, "**A Suite that left the managed identity before `v0.12`**")
	if start < 0 || end < start {
		t.Fatal("no None paragraph")
	}
	para := text[start:end]
	for _, bad := range []string{"new bootstrap", "give its roles to `lsn-operator-<platform>`"} {
		if strings.Contains(para, bad) {
			t.Errorf("%q in the None paragraph", bad)
		}
	}
	for _, want := range []string{"nothing goes to `lsn-operator-<platform>`", "leave it in place",
		"change the password of that admin on this Keycloak, the one that the platform still names (or delete that admin), unless " +
			"another platform or a person logs in with that admin, or you cannot tell: then keep it, and tell its owners",
		"rule out a platform of the same name",
		"with one, or if you cannot tell, stop here", "whatever the annotation `lasuite.startx.fr/legacy-client-pending` says",
		"still names the client `lsn-operator`", "remove from it the `<realm>-realm` roles of the realms of this platform"} {
		if !strings.Contains(para, want) {
			t.Errorf("no %q in the None paragraph", want)
		}
	}
}

// TestTheRolesOfStep4AreExactlyTheCreatorRoles: step 4 of "A refused client" lists exactly the 17 roles of the creator of a realm,
// impersonation never among them.
func TestTheRolesOfStep4AreExactlyTheCreatorRoles(t *testing.T) {
	text := identityDoc(t)
	start := strings.Index(text, "4. assign it, for each realm")
	end := strings.Index(text, "Never `impersonation`")
	if start < 0 || end < start {
		t.Fatal("no step 4")
	}
	role := regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)
	var got []string
	for _, m := range codeSpan.FindAllStringSubmatch(text[start:end], -1) {
		if role.MatchString(m[1]) {
			got = append(got, m[1])
		}
	}
	want := []string{"create-client", "view-realm", "view-users", "view-clients", "view-events", "view-identity-providers",
		"view-authorization", "manage-realm", "manage-users", "manage-clients", "manage-events", "manage-identity-providers",
		"manage-authorization", "query-users", "query-clients", "query-realms", "query-groups"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("roles %v, want %v", got, want)
	}
}

// TestTheSafetySentencesOfIdentityMd pins the sentences that keep a credential off a command line, out of Git, and the revocation
// honest (lsn-main's addendum 1 on 343cbc4c, after the doc mutants of lsn-security's reviewer C).
func TestTheSafetySentencesOfIdentityMd(t *testing.T) {
	raw := identityDoc(t)
	text := strings.Join(strings.Fields(raw), " ")
	for _, sentence := range []string{
		"let it prompt for the password: never on its command line",
		"On an external Keycloak (case 4), never make `<name>-keycloak-bootstrap-admin`",
		"The delete is no immediate revocation",
		"never through Git or a GitOps tool",
		"Never with the password in `--from-literal`",
		"Tokens already issued live until they expire",
		"Make your normal admin first",
		"do the same for any admin that you gave that way",
		// readonly d, a deleted pod, and the refresh token of a leftover kcadm.config (C's N5 of lsn-security's R11 on 3fbec79a).
		"`umask 077; d=$(mktemp -d) || exit 1; readonly d; trap 'rm -rf \"$d\"' EXIT; trap 'rm -rf \"$d\"; exit 130' INT TERM HUP`",
		"(`readonly` keeps a later `d=` from turning the `rm` elsewhere; these traps remove `\"$d\"` on exit, Ctrl-C at the " +
			"prompt, a kill, a hang-up or a closed terminal; a `kill -9` leaves it: remove it by hand, under `/tmp` or `$TMPDIR`; a " +
			"deleted pod takes its `/tmp` with it, unless a volume is mounted there; a `kcadm.config` left over holds a refresh " +
			"token that removing the file does not revoke: sign that session out, in the console of the master realm, Sessions)",
		"Keep `--allow-missing-template-keys=true` on these reads",
		"any other reason proves nothing, and a read right after the annotate may still show the previous pass",
		"until step c below deletes the Secret of the client (which drops the mark), the operator retires no admin",
		"or the Secret still names `lsn-operator` (read the client id as above)",
		"The pass of that move says that `lsn-operator` is not on this Keycloak (a Secret restored from before a move on this " +
			"same Keycloak says it too, with nothing left).",
		"Never delete `lsn-operator` to stop: a platform still on `v0.5` moves once it is gone and an admin works.",
		"keep `--save-config=false` on the command, against a default of a kuberc",
		"Such a writer can also set the annotation `lasuite.startx.fr/legacy-client-pending` to the marker of this Keycloak: the " +
			"next pass where the client works runs the step of the client of `v0.5` with no proof",
		"in the reason of a client that does not work (refused as gone or disabled, `unauthorized_client`, `invalid_request`, or " +
			"no answer; not while a new bootstrap waits for an admin)",
		"If the reason says instead that the step was recorded for another Keycloak, follow **The step of `v0.5` on a former " +
			"Keycloak**.",
		"and on a platform still on `v0.5` whose `lsn-operator` Keycloak refuses as gone or disabled (the operator then looks it " +
			"up with that admin)",
		"an external one to a managed one",
		"Open a child shell where `kcadm.sh` runs, so that the umask and the variable stay in it",
		"`kubectl exec -it <pod> -n <namespace> -- bash`",
		"and at the end `exit` (the trap removes `\"$d\"`)",
		"through a one-shot `kubectl exec ... -- kcadm.sh`, `\"$d\"` would expand on your workstation",
		"never under `set -x` or `set -a`: xtrace prints the password, allexport exports it",
		"The form runs in a subshell, so that the variable dies with it (`unset pw` first: a `pw` already exported keeps its " +
			"export under `set +a`, and would reach the environment of `kubectl`), also on Ctrl-C during `kubectl`",
		"Never `kubectl apply` or `--save-config`",
		"`kubectl annotate suiteplatform <name> lasuite.startx.fr/recheck=\"$(date +%s)\" --overwrite`",
		"the next pass (at any moment: a change of a Suite or of the platform, or the poll)",
		"If you did not change the secret, ask who did first: it may be a stop",
		"then read `IdentityReady`: it is `False`, with `unauthorized_client` or `invalid_request`, or, once the Secret is deleted " +
			"or on a platform still on `v0.5`, with the admins refused or the reason of the client of `v0.5`; if it stays `True`, " +
			"the stop did not take (a move from `v0.5` may have landed in the middle of it: read the client id of the Secret " +
			"again, below, and redo the stop on the client that it names);",
		"Keycloak saves login events only once someone turns them on for the master realm (off by default): turn them on " +
			"first if they are off (Realm settings, Events, User events settings, Save events), or no `CLIENT_LOGIN` proves " +
			"nothing; saved events keep IP addresses and user names, with no expiry by default, and turning the saving off keeps " +
			"those already saved: set an expiration before you turn the saving on, or clear the user events after the check " +
			"(`LOGIN_ERROR` keeps the user name as typed, which may be a password typed in the wrong field).",
		"for the client that the Secret names (`lsn-operator` on a platform still on `v0.5`: read it below), in the console " +
			"(Events, User events) or with `kcadm.sh get events -r master -q client=<clientId> --fields type,clientId,userId,time " +
			"--config <path>`, and keep the events after the annotate",
		"after the stop, `CLIENT_LOGIN_ERROR` and no `CLIENT_LOGIN` for that client; once the Secret is deleted, `LOGIN_ERROR` " +
			"of the admins (client `admin-cli`: `kcadm.sh get events -r master -q client=admin-cli --fields " +
			"type,clientId,userId,time --config <path>`) instead.",
		"wait for that pass (about a minute)",
		// Adapted (S-3 of lsn-main's verdict on 55de9219): under E a disabled client gets no write, and a bootstrap sends a new secret.
		"Without the delete, the refusal holds even if an admin comes back only for a platform on its own client, while that " +
			"client stays in place and its record holds (as in To rotate above: a new endpoint, Keycloak resource or database, or a " +
			"client deleted while an admin works, is a bootstrap, which stores a new random secret in the Secret and sends it; a " +
			"disabled client gets no write)",
		"a platform still on `v0.5` waits for a person as long as `lsn-operator` stays in place and refuses these credentials " +
			"(its secret regenerated, its service-account user or the client disabled); a deleted `lsn-operator`, or a new " +
			"endpoint on another Keycloak, lets it move once an admin works.",
		"A restore of the Keycloak database from before the stop brings the old secret back, and a recreated Keycloak resource " +
			"is a new marker: redo the stop after either.",
		"so delete the `adminSecretRef` Secret too once the stop is done",
		"and under a secret rotation policy invalidate its rotated secret",
		"never `kubectl apply` or `--save-config`, never the password in",
		"Tokens already issued, which the operator reuses between passes, live until they expire.",
		"Once the Secret is deleted, the stop holds only while every admin stays revoked.",
		"while another platform may log in with it, or you cannot tell, get their owners' word before you touch it (it stops them too)",
		"Never restore a Secret from before the move",
		"an AlreadyExists is never a reason for an apply or an edit",
		"Make it, the first time too, with the stdin form of **A refused client**",
	} {
		if !strings.Contains(text, sentence) {
			t.Errorf("no %q", sentence)
		}
	}
	// Every command that makes a Secret with a password reads it from stdin, with no echo, no history and no leftover variable.
	n := 0
	for _, span := range append(codeSpans(raw), commandLines(raw)...) {
		if !strings.Contains(span, "kubectl create secret") || !strings.Contains(span, "password") {
			continue
		}
		n++
		// bash and zsh: read -p is the coprocess in zsh, so the prompt goes to stderr first (lsn-main's verdict on eb2d6866).
		// unset pw first: an exported pw keeps its export under set +a (N2 of lsn-main's addendum 1 on 6d5953e3); KUBERC=off turns
		// every default of a kuberc off.
		if !strings.HasPrefix(span, "( set +xa; unset pw; printf 'Password: ' >&2 && IFS= read -rs pw && printf '\\n' >&2 && printf '%s' \"$pw\" | KUBERC=off command kubectl create secret generic ") ||
			!strings.Contains(span, "--from-file=password=/dev/stdin") || !strings.HasSuffix(span, "; rc=$?; unset pw; exit $rc )") ||
			strings.Contains(span, "kubectl apply") {
			t.Errorf("a Secret made with a password not from stdin, or applied: %q", span)
		}
	}
	if n < 2 { // the bootstrap-admin Secret and the adminSecretRef Secret
		t.Errorf("only %d commands that make a Secret with a password", n)
	}
	// MUST 8 of lsn-main's verdict on 4bbaa403: the stickiness without the delete is conditional, never said as a rule.
	if strings.Contains(text, "without the delete, the refusal holds even if an admin comes back.") {
		t.Error("the stop says that the refusal holds without the delete, unconditionally")
	}
	// xtrace would print the password that the prompt keeps off the screen: both forms say so.
	if c := strings.Count(text, "never under `set -x` or `set -a`"); c < n {
		t.Errorf("%d commands that make a Secret with a password, %d say never under set -x", n, c)
	}
	// To stop the operator, every admin that it can use goes first, then the secret of the client; the delete of the Secret comes
	// only after, if at all: in another order the next pass realigns the client (MUST 2 of lsn-main's addendum on eb2d6866). A
	// rotation keeps the operator running.
	stop := strings.Index(text, "To stop the operator, in this order:")
	if stop < 0 || !strings.Contains(text, "To rotate the secret of the client, the operator running on: on a Keycloak that the operator runs, while another "+
		"platform may log in with a tagged `lsn-operator` there, or you cannot tell, or while step d of **The step of "+
		"`v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and give the operator no admin (step d). "+
		"Then do not rotate; to cut a secret that may have leaked, regenerate it in Keycloak and keep this Secret (**To stop the operator**). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), regenerate the secret in Keycloak,") {
		t.Fatal("no stop order or no rotation")
	}
	order := text[stop:]
	admins := strings.Index(order, "first revoke every admin of the master realm that it can use") // S4 of lsn-main's verdict on 2cf66ab0 + 35f05141
	secret := strings.Index(order, "then regenerate the secret of the client in Keycloak")
	last := strings.Index(order, "delete the Secret only after that, if at all")
	if admins < 0 || secret < admins || last < secret {
		t.Errorf("the stop order: admins at %d, secret at %d, delete of the Secret at %d", admins, secret, last)
	}
	// The whole stop sentence, so that a clause added inside it (", or deleting the Secret" after the regenerate) fails too
	// (lsn-main's addendum 2 on eb2d6866).
	// S4 and MUST A of lsn-main's verdict on 2cf66ab0 + 35f05141.
	const whole = "To stop the operator, in this order: first rule out a platform of the same name on this Keycloak (**A refused " +
		"client**); with one, or when you cannot tell, do not rotate or stop that way: tell the owners of both and stop " +
		"there: none of the steps below. Otherwise, in this order: first revoke every admin of the master realm that it can " +
		"use (on an external Keycloak the admin of its `adminSecretRef`: disable it, or change its password in Keycloak, " +
		"only when no other platform or person logs in with it; while one may, or you cannot tell, never touch that admin: " +
		"tell the owner of that Keycloak, and delete this platform's Secret `<adminSecretRef>` instead (dry run first; if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound); on a Keycloak that it runs: any bootstrap-admin Secret (delete that Secret; disable or delete that " +
		"admin in Keycloak only if you made it for this platform (**A new bootstrap**); otherwise tell its owner), and the " +
		"initial admin as in step d of **The step of `v0.5` on a former Keycloak** (read only its user name; disable it " +
		"only if it carries `is_temporary_admin` and is named `temp-admin`; otherwise never disable it: tell that user's " +
		"owner)); while an admin that you could not disable may log in (the residual of step d), or under the doubt of step " +
		"d, never delete the Secret `<name>-keycloak-operator-client` (a pass would bootstrap with it and run the step): " +
		"the stop then needs that user's owner (a new password for that user); then regenerate the secret of the client in " +
		"Keycloak (under a secret rotation policy, also invalidate the rotated secret: Console, Credentials, Invalidate, or " +
		"`kcadm.sh delete clients/<id>/client-secret/rotated -r master --config <path>`), or disable its service-account " +
		"user (`invalid_request`, which no realign undoes), leaving the client enabled and in place; delete the Secret only " +
		"after that, if at all."
	if !strings.HasPrefix(order, whole) {
		t.Errorf("the stop sentence changed: %q", order[:min(len(order), len(whole)+80)])
	}
}

// TestNoSecretReadPrintsItsValues (MUST 5 of lsn-main's verdict on ff94f655): no command of identity.md reads the annotations of a
// Secret by value (a jsonpath of .metadata.annotations prints the last-applied copy of the password), and none reads a Secret whole
// with -o yaml or -o json.
func TestNoSecretReadPrintsItsValues(t *testing.T) {
	raw := identityDoc(t)
	whole := regexp.MustCompile(`(?i)kubectl\s.*\bget\s+secrets?\b.*(-o|--output)[ =]?['"]?(yaml|json)\b`)
	n := 0
	for _, span := range append(codeSpans(raw), commandLines(raw)...) {
		if strings.Contains(span, "{.metadata.annotations}") {
			t.Errorf("a read of the annotation values: %q", span)
		}
		if whole.MatchString(span) {
			t.Errorf("a whole Secret printed: %q", span)
		}
		if strings.Contains(span, "kubectl get secret") && strings.Contains(span, "go-template") {
			n++
			if !strings.Contains(span, "{{range $k, $v := .metadata.annotations}}{{println $k}}{{end}}") &&
				!strings.Contains(span, `{{with .metadata.annotations}}{{index . "<key>"}}{{end}}`) {
				t.Errorf("the annotation check prints more than the names: %q", span)
			}
		}
	}
	if n < 1 {
		t.Error("no annotation check by names")
	}
}

// TestARefusedClientHoldsTheWholeRuleOfItsKeep (F4 of lsn-main's verdict on 11809675, condition 3 of its ruling on the managed
// pointer): the reason of a refused pass on a Keycloak that the operator runs points to identity.md, A refused client, which holds
// the whole rule of the keep, word for word. Re-pinned (E of lsn-main's ruling M3 on 6270e979, its sentence; S-4 of its verdict on
// 55de9219, its words: regenerate a leaked secret before the enable; gated by the strip of step d and F1's lever, its early finding
// in round 35).
func TestARefusedClientHoldsTheWholeRuleOfItsKeep(t *testing.T) {
	const keep = "If you did not delete or disable that client, ask who did: if it may be a revocation, or you cannot tell, keep it as " +
		"it is, tell the owner and stop there; if it was disabled, the operator never enables it: only its owner does, in Keycloak (if " +
		"the revocation was for a leaked secret: on a Keycloak that the operator runs, only after the strip of step d; on an external " +
		"one whose step of v0.5 is still to do, first delete this platform's Secret `<adminSecretRef>` (dry run first; take out of " +
		"there whatever makes it again; check that it stays gone) and give it back only once the owner of that Keycloak decides; then " +
		"regenerate it in Keycloak before you enable the client, never a read of it, then the way out); if " +
		"it was deleted, an admin that the operator holds makes it again, with a new secret, when Keycloak answers (to keep it out, " +
		"disable it instead): take it out first (on a Keycloak that the operator runs: as in step d of **The step of `v0.5` on a former Keycloak**; on an external " +
		"one: delete this platform's Secret `<adminSecretRef>`, dry run first; if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound); if it cannot be taken out (an initial admin that you may not " +
		"disable, step d), the next answered pass makes it again with that admin: tell the owner of the revocation and that " +
		"user's owner, who decides (a new password for that user stops it)."
	section := between(t, strings.Join(strings.Fields(identityDoc(t)), " "), "- **A refused client.**",
		"First rule out a platform of the same name on this Keycloak")
	if strings.Count(section, keep) != 1 {
		t.Errorf("A refused client does not hold the whole rule of the keep once: %q", keep)
	}
}

// theSafeSecretReads are the only values of a Secret that the user guide reads (lsn-main's verdict on 11809675, A's check of the Secret
// reads): the user name of the initial admin (step d, To stop) and the client id of the Secret of a client (To stop, the move, the
// clients of a Suite); a new read of a value is a visible diff here.
var theSafeSecretReads = map[string]string{
	"username": "the user name of the initial admin, read before it is disabled or kept (step d, To stop)",
	"clientId": "a client id, not a secret, read with cat -vet before a delete or a stop",
}

// TestTheGuideReadsOnlyTheSafeValuesOfASecret: every command of identity.md that gets a Secret reads, of its values, only those of
// theSafeSecretReads, and never prints the whole object (-o yaml, -o json; -o jsonpath is the safe form).
func TestTheGuideReadsOnlyTheSafeValuesOfASecret(t *testing.T) {
	pages := []string{filepath.Join("..", "..", "docs", "user-guide", "identity.md")}
	data := regexp.MustCompile(`\.data\.([A-Za-z0-9_.-]+)`)
	whole := regexp.MustCompile(`(-o\s*|--output[= ])(yaml|json)(\s|$|\x60)`)
	reads := 0
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, span := range regexp.MustCompile("`[^`]*`").FindAllString(strings.Join(strings.Fields(string(raw)), " "), -1) {
			if !strings.Contains(span, "get secret") {
				continue
			}
			reads++
			if whole.MatchString(span) {
				t.Errorf("%s: a read of a Secret prints the whole object: %s", filepath.Base(p), span)
			}
			for _, m := range data.FindAllStringSubmatch(span, -1) {
				if _, ok := theSafeSecretReads[m[1]]; !ok {
					t.Errorf("%s: a read of the value %q of a Secret, which is not one of the safe reads: %s", filepath.Base(p), m[1], span)
				}
			}
		}
	}
	if reads < 5 {
		t.Fatalf("setup: only %d reads of a Secret found", reads)
	}
}
