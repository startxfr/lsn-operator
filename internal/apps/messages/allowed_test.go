/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package messages

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func values(t *testing.T, raw string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestTheListOfMessagesRefusesEveryFamilyOfReach checks the list of the operator (user decision of 2026-12-20) against the
// families of the reviews of lsn-security: an image, a variable or a reference to a Secret, a volume, a Secret named in the values,
// the mail settings, a parent replaced, a list replaced, a key with a dot; and the kinds and bounds of the listed leaves.
func TestTheListOfMessagesRefusesEveryFamilyOfReach(t *testing.T) {
	for _, raw := range []string{
		`{"backend":{"image":{"repository":"evil.example.org/x","tag":"pwn"}}}`,
		`{"pymta":{"image":{"repository":"evil.example.org/x"}}}`,
		`{"envVars":{"DB_HOST":"db.example.org"}}`,
		`{"backend":{"envVars":{"STOLEN":{"secretKeyRef":{"name":"acme-docs-database","key":"password"}}}}}`,
		`{"workers":{"envVars":{"MTA_OUT_RELAY_HOST":"relay.example.org"}}}`,
		`{"backend":{"envFrom":[{"prefix":"MTA_OUT_","secretRef":{"name":"x"}}]}}`,
		`{"pymta":{"envFrom":[{"secretRef":{"name":"acme-keycloak"}}]}}`,
		`{"pymta":{"extraVolumes":[{"name":"v","secret":{"secretName":"acme-docs-database"}}]}}`,
		`{"jobs":{"superuser":{"existingSecret":"acme-docs-database"}}}`,
		`{"smtp":{"mode":"direct"}}`,
		`{"smtp":{"relay":{"host":"relay.example.org"}}}`,
		`{"smtp":{"tlsSecurityLevel":"none"}}`,
		`{"config":{"technicalDomain":"mail.example.com"}}`,
		`{"backend":null}`,
		`{"workers":{"pools":{"default":null}}}`,
		`{"workers":{"beat":{"enabled":false}}}`,
		`{"backend":{"hpa":{"enabled":true,"minReplicas":5}}}`,
		`{"pymta":{"service":{"loadBalancerSourceRanges":["0.0.0.0/0"]}}}`,
		`{"backend":{"securityContext":{"runAsUser":0}}}`,
		`{"backend":{"nodeSelector":{"pool":"other"}}}`,
		`{"backend.replicas":1}`,
		`{"backend":{"replicas":"2"}}`,
		`{"backend":{"replicas":2.5}}`,
		`{"backend":{"replicas":true}}`,
		`{"backend":{"replicas":21}}`,
		`{"mpa":{"replicas":0}}`,
		`{"workers":{"pools":{"default":{"concurrency":0}}}}`,
		`{"backend":{"resources":{"limits":{"cpu":"65"}}}}`,
		`{"backend":{"resources":{"limits":{"memory":"300Gi"}}}}`,
		`{"backend":{"resources":{"limits":{"memory":"-1Gi"}}}}`,
		`{"backend":{"resources":{"limits":{"cpu":"lots"}}}}`,
		`{"backend":{"pdb":{"enabled":"false"}}}`,
		`{"pymta":{"tls":{"enabled":true,"existingSecret":"cert"}}}`, // spec.values: the Suite's only
		`{"image":{}}`,
		// An empty map that is left once the caller has dropped those over a map of the chart (render.DropEmptyMaps), even
		// above a listed path: the F3 rule (lsn-security, rc.2).
		`{"backend":{}}`,
		`{"workers":{"pools":{}}}`,
		`{"backend":{"resources":{"limits":{}}}}`,
	} {
		if got := RefusedValues(values(t, raw), false); len(got) == 0 {
			t.Errorf("%s: not refused", raw)
		}
	}
}

func TestTheListOfMessagesLetsTheSizeThrough(t *testing.T) {
	// What the lab Suites set, but the technical domain, which is now a field of the Suite.
	lab := `{"backend":{"replicas":1},"frontend":{"replicas":1},"workers":{"pools":{"default":{"concurrency":2},` +
		`"imports":{"concurrency":1},"reindex":{"concurrency":1}}}}`
	for _, raw := range []string{
		lab,
		`{"backend":{"resources":{"limits":{"cpu":"2","memory":"2Gi"},"requests":{"cpu":"500m","memory":"512Mi"}}}}`,
		`{"workers":{"beat":{"resources":{"requests":{"cpu":1}}}},"mpa":{"valkey":{"resources":{"limits":{"memory":"256Mi"}}}}}`,
		`{"frontend":{"pdb":{"enabled":false}},"pymta":{"replicas":2,"maxConcurrentData":50}}`,
		`{"config":{"maxIncomingEmailSize":10485760},"jobs":{"ttlSecondsAfterFinished":600,"backoffLimit":3}}`,
		`{}`,
	} {
		if got := RefusedValues(values(t, raw), false); len(got) != 0 {
			t.Errorf("%s: refused %v", raw, got)
		}
	}
	suite := values(t, `{"pymta":{"tls":{"enabled":true,"existingSecret":"messages-cert"}}}`)
	if got := RefusedValues(suite, true); len(got) != 0 {
		t.Errorf("the certificate of pymta in the values of the Suite: refused %v", got)
	}
	for _, suite := range []bool{true, false} {
		if got := RefusedValues(values(t, `{"pymta":{"tls":{}}}`), suite); len(got) == 0 {
			t.Errorf("an empty parent of the certificate left by the caller (suite %v): not refused", suite)
		}
	}
	if got := RefusedValues(values(t, `{"pymta":{"tls":{"existingSecret":"Bad_Name"}}}`), true); len(got) != 1 {
		t.Errorf("a name that is not a Secret name: %v", got)
	}
}

func TestTheRefusalNamesPathsNeverValues(t *testing.T) {
	got := RefusedValues(values(t, `{"backend":{"replicas":"secret-looking-value","image":{"repository":"evil.example.org/x"}}}`),
		false)
	want := []string{"backend.image.repository", "backend.replicas (a whole number from 0 to 20)"}
	if !slices.Equal(got, want) {
		t.Errorf("refused %v, want %v", got, want)
	}
	for _, p := range got {
		if strings.Contains(p, "secret-looking-value") || strings.Contains(p, "evil") {
			t.Errorf("a value in the refusal: %s", p)
		}
	}
}

// TestEveryListedLeafIsASizeNeverAReach checks the list itself: no listed path holds a key that a user may never set elsewhere
// (an image, an env, a volume, a Secret, a host...), except the certificate of pymta in the values of the Suite.
func TestEveryListedLeafIsASizeNeverAReach(t *testing.T) {
	for p := range allowedValues {
		for _, key := range strings.Split(p, ".") {
			lower := strings.ToLower(key)
			if lower == "tls" || lower == "hpa" || lower == "enabled" && !strings.HasSuffix(p, ".pdb.enabled") {
				t.Errorf("%s holds %q", p, key)
			}
			for _, part := range []string{"image", "env", "volume", "secret", "host", "domain", "annotation", "command",
				"existing", "security", "service", "selector", "affinity", "toleration", "priority"} {
				if strings.Contains(lower, part) {
					t.Errorf("%s holds %q", p, part)
				}
			}
		}
	}
}

func TestWholeNumbersPrintAsTheyAre(t *testing.T) {
	v := values(t, `{"config":{"maxIncomingEmailSize":10485760},"backend":{"replicas":2,"ratio":0.5},"list":[1,{"n":3}]}`)
	WholeNumbers(v)
	if got := fmt.Sprintf("%v", v["config"].(map[string]any)["maxIncomingEmailSize"]); got != "10485760" {
		t.Errorf("printed %s", got)
	}
	if _, ok := v["backend"].(map[string]any)["ratio"].(float64); !ok {
		t.Errorf("a fraction is kept as it is")
	}
	if _, ok := v["list"].([]any)[1].(map[string]any)["n"].(int64); !ok {
		t.Errorf("a number in a list: %T", v["list"].([]any)[1].(map[string]any)["n"])
	}
}
