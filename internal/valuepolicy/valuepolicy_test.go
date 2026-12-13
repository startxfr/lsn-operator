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
