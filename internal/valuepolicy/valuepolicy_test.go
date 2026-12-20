/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package valuepolicy

import (
	"strings"
	"testing"
)

func TestForbidden(t *testing.T) {
	for _, tc := range []struct {
		path string
		key  string
	}{
		{"backend.replicas", ""},
		{"backend.resources.limits.memory", ""},
		{"app.podDisruptionBudget.enabled", ""},
		{"oidc.silentLogin", ""},
		{"yProvider.replicas", ""},
		// the exact leaves of the exception list
		{"clamav.extraConf.AlertEncrypted", ""},
		{"clamav.extraConf.AlertEncryptedArchive", ""},
		{"clamav.extraConf.AlertEncryptedDoc", ""},
		// everything else of that map is refused, and so is a subtree of an exception
		{"clamav.extraConf.ScanArchive", "extraConf"},
		{"clamav.extraConf.AlertEncrypted.x", "extraConf"},
		{"clamav.extraConf", "extraConf"},
		// one case per part of the list
		{"backend.image.tag", "image"}, {"backend.envVars.A", "envVars"}, {"x.extraInitContainers", "extraInitContainers"},
		{"x.sidecars", "sidecars"}, {"x.command", "command"}, {"x.extraArgs", "extraArgs"}, {"x.volumes", "volumes"},
		{"x.volumeMounts", "volumeMounts"}, {"x.hostPID", "hostPID"}, {"x.hostAliases", "hostAliases"},
		{"x.existingSecret", "existingSecret"}, {"x.podAnnotations", "podAnnotations"}, {"x.podLabels", "podLabels"},
		{"x.livenessProbe", "livenessProbe"}, {"x.extraObjects", "extraObjects"}, {"x.rbac.create", "rbac"},
		{"x.tls.enabled", "tls"}, {"smtp.tlsSecurityLevel", "tlsSecurityLevel"}, {"x.route.host", "route"},
		{"x.networkPolicies", "networkPolicies"}, {"x.serviceAccount.name", "serviceAccount"}, {"x.service.type", "service"},
		{"x.tolerations", "tolerations"}, {"x.nodeSelector", "nodeSelector"}, {"x.nodeName", "nodeName"},
		{"x.affinity", "affinity"}, {"x.topologySpreadConstraints", "topologySpreadConstraints"},
		{"x.priorityClassName", "priorityClassName"}, {"x.runtimeClassName", "runtimeClassName"}, {"x.dnsConfig", "dnsConfig"},
		{"x.lifecycle", "lifecycle"}, {"x.privileged", "privileged"}, {"x.capabilities", "capabilities"},
		{"x.runAsUser", "runAsUser"}, {"x.domain", "domain"}, {"x.ingress.enabled", "ingress"}, {"x.egress", "egress"},
		{"x.persistence.existingClaim", "existingClaim"}, {"x.securityContext", "securityContext"},
		{"oidc.clientSecret", "clientSecret"}, {"oidc.clientId", "clientId"},
		// the key is checked wherever it stands in the path, in any case
		{"a.b.c.ENVIRONMENT", "ENVIRONMENT"}, {"IMAGE.x", "IMAGE"},
	} {
		if got := Forbidden(strings.Split(tc.path, ".")); got != tc.key {
			t.Errorf("Forbidden(%s) = %q, want %q", tc.path, got, tc.key)
		}
	}
}

func TestCheckAllowed(t *testing.T) {
	for _, tc := range []struct {
		path string
		want string
	}{
		{"backend.replicas", ""},
		{"clamav.extraConf.AlertEncrypted", ""},
		{"backend", "one key"},
		{"global.replicas", "global"},
		{"backend.image", "image"},
		{"clamav.extraConf.ScanArchive", "extraConf"},
	} {
		err := CheckAllowed(tc.path)
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("CheckAllowed(%s) = %v, want %q", tc.path, err, tc.want)
		}
	}
}

// TestTheExceptionListIsExact checks that the exceptions are the three leaves of the user decision G7 and nothing else.
func TestTheExceptionListIsExact(t *testing.T) {
	if len(exceptions) != 3 {
		t.Fatalf("%d exceptions, want 3", len(exceptions))
	}
	for _, e := range exceptions {
		if len(e) != 3 || e[0] != "clamav" || e[1] != "extraConf" || !strings.HasPrefix(e[2], "AlertEncrypted") {
			t.Errorf("unexpected exception %v", e)
		}
	}
}

// The three closed paths are refused with everything under them (a release cannot allow them, and a user cannot set a leaf of them), and
// nothing next to them is: a key that only starts like one, the same key under another parent, the exceptions of clamav.extraConf.
func TestTheClosedPathsAreRefusedByPrefix(t *testing.T) {
	for _, tc := range []struct {
		path, key string
	}{
		{"backend.cronjobs", "cronjobs"},
		{"backend.celeryWorkers", "celeryWorkers"},
		{"backend.celeryWorkers.0.replicas", "celeryWorkers"},
		{"backend.cronjobs.0", "cronjobs"},
		{"backend.cronjobs.0.name", "cronjobs"},
		{"backend.cronjobs.0.schedule", "cronjobs"},
		{"backend.cronjobs.0.something.deeper", "cronjobs"},
		{"malwareDetection.fileScanner.parameters", "parameters"},
		{"malwareDetection.fileScanner.parameters.base_url", "parameters"},
		{"malwareDetection.fileScanner.parameters.a.b.c", "parameters"},
		{"clamav.conf", "conf"},
		{"clamav.conf.ScanArchive", "conf"},
		{"clamav.conf.MaxFileSize", "conf"},
		{"clamav.conf.a.b", "conf"},
	} {
		if got := ClosedPath(strings.Split(tc.path, ".")); got != tc.key {
			t.Errorf("ClosedPath(%q) = %q, want %q", tc.path, got, tc.key)
		}
		if got := Forbidden(strings.Split(tc.path, ".")); got == "" {
			t.Errorf("Forbidden(%q) = %q, want a refusal", tc.path, got)
		}
	}
	// another parent, a key that only starts like one, an exception: the rule is anchored at the top of the values
	for _, p := range []string{"frontend.cronjobs", "backend.cronjobsFoo", "clamav.confFoo", "clamav.extraConf.AlertEncrypted", "a.clamav.conf",
		"malwareDetection.fileScanner.enabled", "malwareDetection.fileScanner.parametersFoo", "backend.cronjob"} {
		if got := ClosedPath(strings.Split(p, ".")); got != "" {
			t.Errorf("ClosedPath(%q) = %q: not under a closed path", p, got)
		}
	}
	for _, p := range []string{"backend.cronjobs", "malwareDetection.fileScanner.parameters", "clamav.conf", "backend.cronjobs.0.command", "clamav.conf.ScanArchive"} {
		if err := CheckAllowed(p); err == nil {
			t.Errorf("CheckAllowed(%q) = nil: a release may not allow a closed path, nor one under it", p)
		}
	}
	// the exceptions stay exactly what they were
	if CheckAllowed("clamav.extraConf.AlertEncrypted") != nil {
		t.Error("clamav.extraConf.AlertEncrypted is an exception and must stay allowed")
	}
}

func TestUnderClosedPathsFindsWhatTheOperatorWouldWrite(t *testing.T) {
	values := map[string]any{
		"backend":          map[string]any{"replicas": 2, "cronjobs": []any{map[string]any{"name": "a"}}},
		"clamav":           map[string]any{"conf": map[string]any{"X": "y"}, "extraConf": map[string]any{"AlertEncrypted": "yes"}},
		"malwareDetection": map[string]any{"fileScanner": map[string]any{"enabled": true, "parameters": map[string]any{"a": 1}}},
		"frontend":         map[string]any{"cronjobs": []any{}},
	}
	got := strings.Join(UnderClosedPaths(values), " ")
	if want := "backend.cronjobs clamav.conf malwareDetection.fileScanner.parameters"; got != want {
		t.Errorf("UnderClosedPaths = %q, want %q", got, want)
	}
	if got := UnderClosedPaths(map[string]any{"backend": map[string]any{"replicas": 2}}); len(got) != 0 {
		t.Errorf("UnderClosedPaths of values outside the closed paths = %v", got)
	}
}

// The leaves of the exception list take a boolean or yes or no, and nothing else: the value ends in clamd.conf.
func TestTheExceptionLeavesTakeOnlyABooleanOrYesNo(t *testing.T) {
	for _, v := range []any{true, false, "yes", "no"} {
		if !ExceptionValueOK(v) {
			t.Errorf("ExceptionValueOK(%#v) = false", v)
		}
	}
	for _, v := range []any{"", "Yes", "YES", "true", "1", "no\nTCPSocket 9999\nScanArchive no", "no ", " no", "yes|;e id #", 1, 0, 1.5, nil,
		map[string]any{}, []any{"yes"}} {
		if ExceptionValueOK(v) {
			t.Errorf("ExceptionValueOK(%#v) = true", v)
		}
	}
}
