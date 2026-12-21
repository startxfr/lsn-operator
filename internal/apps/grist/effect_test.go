/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	testImage  = "registry.example.com/team/grist@sha256:0000000000000000000000000000000000000000000000000000000000000001"
	testHelper = "registry.example.com/team/wait@sha256:0000000000000000000000000000000000000000000000000000000000000002"
	bootSecret = "grist-generated"
)

func params() EffectParams {
	return EffectParams{Images: []string{testImage}, HelperImages: []string{testHelper}, BootKeySecret: bootSecret,
		EnvFromNames: []string{"grist-config"}, HomeURL: "https://grist.example.org"}
}

func lit(name, value string) map[string]any { return map[string]any{"name": name, "value": value} }

func fromSecretKey(name, secret, key string) map[string]any {
	return map[string]any{"name": name, "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": secret, "key": key}}}
}

// goodContainer is a Grist container as the operator wants it.
func goodContainer() map[string]any {
	pins := pinTable(params())
	env := make([]any, 0, len(pins)+2)
	env = append(env, fromSecretKey(EnvBootKey, bootSecret, "boot-key"), fromSecretKey("GRIST_SESSION_SECRET", bootSecret, KeySession))
	for _, pin := range pins {
		env = append(env, lit(pin.name, pin.want))
	}
	return map[string]any{"name": "grist", "image": testImage, "env": env}
}

func workload(kind string, podSpec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "apps/v1", "kind": kind, "metadata": map[string]any{"name": "w"}}}
	switch kind {
	case "CronJob":
		u.Object["spec"] = map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": map[string]any{"spec": podSpec}}}}
	case "Pod":
		u.Object["spec"] = podSpec
	default:
		u.Object["spec"] = map[string]any{"template": map[string]any{"spec": podSpec}}
	}
	return u
}

func pod(containers ...map[string]any) map[string]any {
	list := make([]any, 0, len(containers))
	for _, c := range containers {
		list = append(list, c)
	}
	return map[string]any{"containers": list}
}

func with(c map[string]any, key string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	out[key] = value
	return out
}

func envPlus(c map[string]any, extra ...any) map[string]any {
	return with(c, "env", append(append([]any{}, c["env"].([]any)...), extra...))
}

func envWithout(c map[string]any, name string) map[string]any {
	var env []any
	for _, e := range c["env"].([]any) {
		if e.(map[string]any)["name"] != name {
			env = append(env, e)
		}
	}
	return with(c, "env", env)
}

func envReplace(c map[string]any, entry map[string]any) map[string]any {
	return envPlus(envWithout(c, entry["name"].(string)), entry)
}

func TestEffectAcceptsTheContainerThatTheOperatorWants(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet", "Job", "CronJob", "DaemonSet", "Pod"} {
		got := EffectViolations([]*unstructured.Unstructured{workload(kind, pod(goodContainer()))}, params())
		if len(got) != 0 {
			t.Errorf("%s: %v", kind, got)
		}
	}
	// objects that run no pod are not looked at
	cm := &unstructured.Unstructured{Object: map[string]any{"kind": "ConfigMap", "metadata": map[string]any{"name": "x"}}}
	if got := EffectViolations([]*unstructured.Unstructured{cm}, params()); len(got) != 0 {
		t.Errorf("a ConfigMap: %v", got)
	}
}

// TestGristEffectAssertionCoversEveryEnvPath is the named test of WP-0014 (T4): every way of putting an environment variable or a command into a
// pod is read on the container specs as they are, for the sandbox, the boot key, the admin e-mail, the widget list and the login.
func TestGristEffectAssertionCoversEveryEnvPath(t *testing.T) {
	good := goodContainer()
	cases := []struct {
		name string
		spec map[string]any
		want string // a part of the one violation expected
	}{
		{"a different sandbox as a literal", pod(envReplace(good, lit(EnvSandbox, "unsandboxed"))), EnvSandbox},
		{"the sandbox missing", pod(envWithout(good, EnvSandbox)), EnvSandbox},
		{"the sandbox set twice", pod(envPlus(good, lit(EnvSandbox, SandboxFlavor))), EnvSandbox},
		{"the sandbox from a Secret", pod(envReplace(good, fromSecretKey(EnvSandbox, "x", "k"))), EnvSandbox},
		{"force login off", pod(envReplace(good, lit(EnvForceLogin, "false"))), EnvForceLogin},
		{"force login missing", pod(envWithout(good, EnvForceLogin)), EnvForceLogin},
		{"telemetry on", pod(envReplace(good, lit(EnvTelemetry, "full"))), EnvTelemetry},
		{"in service missing", pod(envWithout(good, EnvInService)), EnvInService},
		{"the boot key as a literal", pod(envReplace(good, lit(EnvBootKey, "x"))), EnvBootKey},
		{"the boot key from another Secret", pod(envReplace(good, fromSecretKey(EnvBootKey, "someone-elses", "k"))), EnvBootKey},
		{"the default e-mail", pod(envReplace(good, lit(EnvDefaultEmail, "a@b.c"))), EnvDefaultEmail},
		{"the admin e-mail", pod(envReplace(good, lit(EnvAdminEmail, "a@b.c"))), EnvAdminEmail},
		{"the support e-mail", pod(envReplace(good, lit(EnvSupportEmail, "a@b.c"))), EnvSupportEmail},
		{"the support e-mail the same as the admin", pod(envReplace(good, lit(EnvSupportEmail, SentinelAdmin))), EnvSupportEmail},
		{"the e-mail verified check ignored", pod(envReplace(good, lit(EnvIgnoreEmail, "true"))), EnvIgnoreEmail},
		{"the anonymous playground", pod(envPlus(good, lit(EnvAnonPlayground, "true"))), EnvAnonPlayground},
		{"the REQUEST function", pod(envPlus(good, lit(EnvRequestFunc, "true"))), EnvRequestFunc},
		{"an external widget list", pod(envPlus(good, lit(EnvWidgetList, "https://widgets.invalid/list.json"))), EnvWidgetList},
		{"a secret as a literal", pod(envPlus(good, lit("GRIST_OIDC_IDP_CLIENT_SECRET", "x"))), "GRIST_OIDC_IDP_CLIENT_SECRET"},
		{"a password as a literal", pod(envPlus(good, lit("TYPEORM_PASSWORD", "x"))), "TYPEORM_PASSWORD"},
		{"envFrom a ConfigMap that is not the operator's",
			pod(with(good, "envFrom", []any{map[string]any{"configMapRef": map[string]any{"name": "tenant-config"}}})), "envFrom"},
		{"envFrom a Secret that is not the operator's",
			pod(with(good, "envFrom", []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}})), "envFrom"},
		{"a command", pod(with(good, "command", []any{"sh", "-c", "env"})), "command"},
		{"args", pod(with(good, "args", []any{"--x"})), "args"},
		{"the image of the Grist container replaced by a value", pod(with(good, "image", "registry.example.com/other/app@sha256:"+strings.Repeat("4", 64))), "image"},
		{"the image of the Grist container by a tag", pod(with(good, "image", "registry.example.com/team/grist:latest")), "image"},
		{"a second container with the image of a tenant",
			pod(good, with(with(good, "name", "second"), "image", "registry.example.com/tenant/x@sha256:"+strings.Repeat("5", 64))), "second"},
		{"a sidecar", pod(good, map[string]any{"name": "side", "image": "registry.example.com/evil/shell@sha256:" + strings.Repeat("3", 64)}), "side"},
		{"an init container with another image",
			map[string]any{"containers": []any{good}, "initContainers": []any{map[string]any{"name": "init", "image": "registry.example.com/evil/init:latest"}}}, "init"},
		{"an ephemeral container",
			map[string]any{"containers": []any{good}, "ephemeralContainers": []any{map[string]any{"name": "dbg", "image": testHelper}}}, "ephemeral"},
		{"a helper that sets the boot key as a literal",
			pod(good, map[string]any{"name": "help", "image": testHelper, "env": []any{lit(EnvBootKey, "x")}}), EnvBootKey},
		{"a helper with envFrom",
			pod(good, map[string]any{"name": "help", "image": testHelper, "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}}}), "envFrom"},
	}
	for _, kind := range []string{"Deployment", "StatefulSet", "CronJob"} {
		for _, tc := range cases {
			got := EffectViolations([]*unstructured.Unstructured{workload(kind, tc.spec)}, params())
			if len(got) == 0 {
				t.Errorf("%s, %s: no violation", kind, tc.name)
				continue
			}
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Errorf("%s, %s: the violation does not name %q: %v", kind, tc.name, tc.want, got)
			}
		}
	}
}

// TestGristEffectAssertionPinsEveryDatabaseSetting: each variable of the pin table, removed or changed one by one on the applied objects, is a refusal that
// names it, and so is one set twice or read from a Secret. The same holds for the three kinds of workload and for an init container that carries Grist.
func TestGristEffectAssertionPinsEveryDatabaseSetting(t *testing.T) {
	good := goodContainer()
	pins := pinTable(params())
	if len(pins) != 20 {
		t.Fatalf("the pin table has %d variables and the boot key is the 21st: the ADR table and this test must change together", len(pins))
	}
	for _, kind := range []string{"Deployment", "StatefulSet", "CronJob"} {
		for _, pin := range pins {
			variants := map[string]map[string]any{
				"removed":      pod(envWithout(good, pin.name)),
				"changed":      pod(envReplace(good, lit(pin.name, pin.want+"-other"))),
				"twice":        pod(envPlus(good, lit(pin.name, pin.want))),
				"from_secret":  pod(envReplace(good, fromSecretKey(pin.name, "x", "k"))),
				"init_removed": {"containers": []any{good}, "initContainers": []any{envWithout(with(good, "name", "init"), pin.name)}},
			}
			for how, spec := range variants {
				got := EffectViolations([]*unstructured.Unstructured{workload(kind, spec)}, params())
				if !strings.Contains(strings.Join(got, "\n"), pin.name) {
					t.Errorf("%s, %s %s: the violation does not name it: %v", kind, pin.name, how, got)
				}
			}
		}
		// the boot key too
		if got := EffectViolations([]*unstructured.Unstructured{workload(kind, pod(envWithout(good, EnvBootKey)))}, params()); len(got) == 0 {
			t.Errorf("%s: the boot key missing is not refused", kind)
		}
	}
}

// TestGristEmptyEnvIsAPin: an applied empty value is read back from the cluster as a name with no value and no valueFrom (corev1.EnvVar.Value has
// omitempty). That is the empty value, so it is a pin; a missing name is a refusal; and a name with no value is not the value of a pin that is not empty.
func TestGristEmptyEnvIsAPin(t *testing.T) {
	bare := func(c map[string]any, name string) map[string]any { return envReplace(c, map[string]any{"name": name}) }
	good := goodContainer()
	for _, name := range []string{EnvGetGristSecret, EnvExtEditionURL} {
		if got := EffectViolations([]*unstructured.Unstructured{workload("StatefulSet", pod(bare(good, name)))}, params()); len(got) != 0 {
			t.Errorf("%s with no value is the empty value and was refused: %v", name, got)
		}
		if got := EffectViolations([]*unstructured.Unstructured{workload("StatefulSet", pod(envWithout(good, name)))}, params()); len(got) == 0 {
			t.Errorf("%s missing was accepted", name)
		}
		if got := EffectViolations([]*unstructured.Unstructured{workload("StatefulSet", pod(envReplace(good, lit(name, "x"))))}, params()); len(got) == 0 {
			t.Errorf("%s with a value was accepted", name)
		}
	}
	for _, name := range []string{EnvForceLogin, EnvSandbox, EnvAdminEmail, EnvHomeURL} {
		got := EffectViolations([]*unstructured.Unstructured{workload("StatefulSet", pod(bare(good, name)))}, params())
		if !strings.Contains(strings.Join(got, "\n"), name) {
			t.Errorf("%s with no value was accepted: %v", name, got)
		}
	}
}

// TestGristAdminEmailSentinel: with no address the pods carry the reserved administrator address, with one they carry it, and nothing else is allowed; the
// support and default e-mails are two other reserved addresses. No message holds an address.
func TestGristAdminEmailSentinel(t *testing.T) {
	if SentinelAdmin == SentinelSupport || SentinelSupport == SentinelDefault || SentinelAdmin == SentinelDefault {
		t.Fatal("the three reserved addresses must differ: the support user must never be the administrator")
	}
	for _, s := range []string{SentinelAdmin, SentinelSupport, SentinelDefault} {
		if !strings.HasSuffix(s, ".invalid") {
			t.Errorf("%q is not on the reserved .invalid domain", s)
		}
	}
	withAdmin := params()
	withAdmin.AdminEmail = "first.admin@example.org"
	c := envReplace(goodContainer(), lit(EnvAdminEmail, withAdmin.AdminEmail))
	if got := EffectViolations([]*unstructured.Unstructured{workload("Deployment", pod(c))}, withAdmin); len(got) != 0 {
		t.Errorf("the configured address was refused: %v", got)
	}
	// the sentinel when an address is configured, and the address when none is: both are refused, with no address in the message
	for name, tc := range map[string]struct {
		p EffectParams
		c map[string]any
	}{
		"sentinel with an address": {withAdmin, goodContainer()},
		"another address":          {withAdmin, envReplace(goodContainer(), lit(EnvAdminEmail, "someone.else@example.org"))},
		"address with none":        {params(), envReplace(goodContainer(), lit(EnvAdminEmail, "first.admin@example.org"))},
	} {
		got := EffectViolations([]*unstructured.Unstructured{workload("Deployment", pod(tc.c))}, tc.p)
		if len(got) == 0 {
			t.Errorf("%s: accepted", name)
		}
		for _, v := range got {
			if strings.Contains(v, "example.org") {
				t.Errorf("%s: an address is in a message: %s", name, v)
			}
		}
	}
}

func TestEffectAllowsWhatTheOperatorPlanned(t *testing.T) {
	p := params()
	p.WidgetListURL = "https://widgets.internal.example/list.json"
	p.GristCommand = []string{"node"}
	p.GristArgs = []string{"server.js"}
	c := envReplace(good2(), lit(EnvWidgetList, p.WidgetListURL))
	c = with(with(c, "command", []any{"node"}), "args", []any{"server.js"})
	c = with(c, "envFrom", []any{map[string]any{"configMapRef": map[string]any{"name": "grist-config"}}})
	helper := map[string]any{"name": "wait", "image": testHelper, "command": []any{"sh", "-c", "true"}}
	if got := EffectViolations([]*unstructured.Unstructured{workload("StatefulSet", map[string]any{
		"containers": []any{c}, "initContainers": []any{helper}})}, p); len(got) != 0 {
		t.Errorf("what the operator planned was refused: %v", got)
	}
}

func good2() map[string]any { return goodContainer() }

// TestEffectNeverPrintsAValue: the messages go to a condition that tenants read; they name a variable, never what it holds.
func TestEffectNeverPrintsAValue(t *testing.T) {
	secret := "hunter2-" + strings.Repeat("x", 8)
	c := envPlus(goodContainer(), lit("GRIST_OIDC_IDP_CLIENT_SECRET", secret), lit(EnvDefaultEmail, secret+"@b.c"),
		lit(EnvWidgetList, "https://"+secret+".invalid"))
	c = envReplace(c, lit(EnvSandbox, secret))
	c = with(c, "command", []any{secret})
	for _, v := range EffectViolations([]*unstructured.Unstructured{workload("Deployment", pod(c))}, params()) {
		if strings.Contains(v, secret) {
			t.Errorf("a value is in a message: %s", v)
		}
	}
}
