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

// codeSpans is every inline code span of the text, the fenced blocks left out (they would shift the pairs of backticks).
func codeSpans(text string) []string {
	matches := codeSpan.FindAllStringSubmatch(fencedBlock.ReplaceAllString(text, ""), -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, strings.Join(strings.Fields(m[1]), " "))
	}
	return out
}

// TestEveryKcadmCommandOfIdentityMdCarriesConfig: every kcadm.sh command carries --config <path>, and every kcadm.sh get keeps
// --fields (a full read of a confidential client prints its secret).
func TestEveryKcadmCommandOfIdentityMdCarriesConfig(t *testing.T) {
	n := 0
	for _, span := range codeSpans(identityDoc(t)) {
		if !strings.HasPrefix(span, "kcadm.sh ") {
			continue
		}
		command := strings.Contains(span, " get ") || strings.Contains(span, " -r ") || strings.Contains(span, "add-roles")
		if command && !strings.Contains(span, "--config <path>") {
			t.Errorf("no --config: %q", span)
		}
		if strings.HasPrefix(span, "kcadm.sh get ") && !strings.Contains(span, "--fields ") {
			t.Errorf("no --fields: %q", span)
		}
		n++
	}
	if n < 9 {
		t.Errorf("only %d kcadm.sh spans read", n)
	}
}

// TestNoSecretOnACommandLineOfIdentityMd: no code span of identity.md puts a password or a client secret on a command line.
func TestNoSecretOnACommandLineOfIdentityMd(t *testing.T) {
	bad := regexp.MustCompile(`--password[ =]\S|--secret[ =]\S|-s ['"]?secret=|--set ['"]?secret=|--from-literal=password|` +
		`Authorization: Bearer \S`)
	spans := codeSpans(identityDoc(t))
	for _, span := range spans {
		if bad.MatchString(span) {
			t.Errorf("a secret on a command line: %q", span)
		}
	}
	if len(spans) < 500 {
		t.Errorf("only %d spans read", len(spans))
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
