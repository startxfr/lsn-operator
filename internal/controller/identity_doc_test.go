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
		for _, line := range strings.Split(block, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "```") {
				out = append(out, line)
			}
		}
	}
	return out
}

// kcadmProse are the spans that name kcadm.sh in a sentence, not as a command (lsn-main's verdict on 343cbc4c: every other one is a
// command).
var kcadmProse = map[string]bool{"kcadm.sh": true, "kcadm.sh update -s": true}

// kcadmAt finds kcadm.sh anywhere in a command (after a path, or after a pipe).
var kcadmAt = regexp.MustCompile(`(^|[\s/])kcadm\.sh\s`)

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
		if !strings.Contains(command, "--config <path>") {
			t.Errorf("no --config: %q", command)
		}
		if strings.Contains(command, "kcadm.sh get ") && !strings.Contains(command, "--fields ") {
			t.Errorf("no --fields: %q", command)
		}
		if strings.Contains(command, "client-secret") {
			t.Errorf("a read of the secret of a client: %q", command)
		}
		n++
	}
	if n < 9 { // the nine commands of identity.md today; prose spans are not counted
		t.Errorf("only %d kcadm.sh commands read", n)
	}
}

// TestNoSecretOnACommandLineOfIdentityMd: no code span nor command line of identity.md puts a password, a client secret or a token on
// a command line.
func TestNoSecretOnACommandLineOfIdentityMd(t *testing.T) {
	bad := regexp.MustCompile(`--password[ =]\S|--secret[ =]\S|-s ['"]?secret=|--set ['"]?secret=|` +
		`--from-literal[ =]['"]?\S*(password|secret|token)|Authorization: Bearer \S|KC_CLI_PASSWORD=|--fields\s+\S*secret|` +
		`echo\s+"?\$pw`)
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
}

// TestTheV05GrantsAreTheCreatorRoles pins the two hand grants of the roles of the client of v0.5 (lsn-main's verdict on 343cbc4c):
// create-realm, default-roles-master and the 17 roles of each realm, never impersonation nor a role of master-realm.
func TestTheV05GrantsAreTheCreatorRoles(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	const grant = "only the 17 roles of **A refused client** (never `impersonation`, never a role of `master-realm`)"
	if n := strings.Count(text, grant); n != 2 {
		t.Errorf("%d grant sentences, want 2", n)
	}
	for _, scope := range []string{"for each `<realm>-realm` whose roles the client `lsn-operator` holds (its role mapping",
		"for each of its `<realm>-realm` (the realms that the records of its Suites name"} {
		if !strings.Contains(text, scope) {
			t.Errorf("no %q", scope)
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
	} {
		if !strings.Contains(text, sentence) {
			t.Errorf("no %q", sentence)
		}
	}
	// Every command that makes a Secret with a password reads it from stdin, with no echo, no history and no leftover variable.
	n := 0
	for _, span := range codeSpans(raw) {
		if !strings.Contains(span, "kubectl create secret") || !strings.Contains(span, "password") {
			continue
		}
		n++
		if !strings.HasPrefix(span, "IFS= read -rs -p 'Password: ' pw && printf '%s' \"$pw\" | ") ||
			!strings.Contains(span, "--from-file=password=/dev/stdin") || !strings.HasSuffix(span, "; unset pw") {
			t.Errorf("a Secret made with a password not from stdin: %q", span)
		}
	}
	if n < 2 {
		t.Errorf("only %d commands that make a Secret with a password", n)
	}
	// "What does revoke at once" never lists the delete of the Secret, which is no immediate revocation.
	start := strings.Index(text, "What does revoke at once")
	end := strings.Index(text[max(start, 0):], "regenerating the secret of the client")
	if start < 0 || end < 0 || strings.Contains(strings.ToLower(text[start:start+end]), "delet") {
		t.Errorf("the list of what revokes at once: %q", text[max(start, 0):max(start, 0)+max(end, 0)])
	}
}
