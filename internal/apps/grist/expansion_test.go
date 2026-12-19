/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristNoLiteralHoldsAVariableExpansion (review N1 of lsn-security): Kubernetes resolves $(NAME) in the value of an env entry, from the variables defined before it. Through the host of the S3
// endpoint, or the issuer, $(GRIST_BOOT_KEY) would put the boot key in a variable that is no secret. The test puts the expansion in EVERY literal variable of both roles, one case each, and checks
// the rule alone (the set of expected pods is left out) and with it; the three variables of the doc role that carry POD_NAME stay allowed with their own forms and with nothing else.
func TestGristNoLiteralHoldsAVariableExpansion(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		base := objects(renderGrist(t, p, nil))
		alone := Effect(p)
		alone.Expect = nil
		if got := EffectViolations(base, alone); len(got) != 0 {
			t.Fatalf("openshift %v: the rule alone refuses the pods of the operator: %v", openshift, got)
		}
		tried := 0
		for _, kind := range []string{"Deployment", "StatefulSet"} {
			spec, _ := podOf(t, base, kind)
			for _, e := range firstContainer(spec)["env"].([]any) {
				m := e.(map[string]any)
				name := m["name"].(string)
				if _, literal := m["value"]; !literal {
					continue
				}
				for _, eff := range []EffectParams{alone, Effect(p)} {
					objs := copyObjects(base)
					spec, write := podOf(t, objs, kind)
					c := firstContainer(spec)
					c["env"].([]any)[envIndex(c, name)].(map[string]any)["value"] = m["value"].(string) + "$(GRIST_BOOT_KEY)"
					write(spec)
					got := strings.Join(EffectViolations(objs, eff), "\n")
					if !strings.Contains(got, name+" holds a variable expansion") && eff.Expect == nil {
						t.Errorf("openshift %v, %s %s: the rule alone does not refuse it: %s", openshift, kind, name, got)
					}
					if got == "" {
						t.Errorf("openshift %v, %s %s: no violation", openshift, kind, name)
					}
					if strings.Contains(got, "GRIST_BOOT_KEY)") {
						t.Errorf("openshift %v, %s %s: a value is in a message: %s", openshift, kind, name, got)
					}
				}
				tried++
			}
		}
		if tried < 30 {
			t.Errorf("openshift %v: only %d literal variables were tried", openshift, tried)
		}
		// the command and the args of a container are expanded too
		for _, list := range []string{"command", "args"} {
			objs := copyObjects(base)
			spec, write := podOf(t, objs, "Deployment")
			firstContainer(spec)[list] = []any{"$(GRIST_BOOT_KEY)"}
			write(spec)
			if got := strings.Join(EffectViolations(objs, alone), "\n"); !strings.Contains(got, list+" holds a variable expansion") {
				t.Errorf("openshift %v: a %s with an expansion is not refused: %s", openshift, list, got)
			}
		}
		// the doc role may expand POD_NAME and POD_NAMESPACE in its three variables, and nothing else in them
		objs := copyObjects(base)
		spec, write := podOf(t, objs, "StatefulSet")
		c := firstContainer(spec)
		c["env"].([]any)[envIndex(c, "GRIST_DOC_WORKER_ID")].(map[string]any)["value"] = "$(POD_NAME)-$(POD_NAMESPACE)"
		write(spec)
		if got := strings.Join(EffectViolations(objs, alone), "\n"); strings.Contains(got, "expansion") {
			t.Errorf("openshift %v: POD_NAME and POD_NAMESPACE are refused in the doc role: %s", openshift, got)
		}
		spec, write = podOf(t, objs, "Deployment")
		c = firstContainer(spec)
		c["env"].([]any)[envIndex(c, "APP_HOME_URL")].(map[string]any)["value"] = "https://$(POD_NAME)"
		write(spec)
		if got := strings.Join(EffectViolations(objs, alone), "\n"); !strings.Contains(got, "APP_HOME_URL holds a variable expansion") {
			t.Errorf("openshift %v: POD_NAME is allowed outside the three variables of the doc role: %s", openshift, got)
		}
	}
}

// TestGristValuesRefuseAnExpansionAndAnEndpointThatIsNoHost (review N1): every value that the operator renders in a literal is refused with an expansion in it, and the host of the S3 endpoint is a
// host name or an address, nothing else.
func TestGristValuesRefuseAnExpansionAndAnEndpointThatIsNoHost(t *testing.T) {
	const bomb = "$(GRIST_BOOT_KEY)"
	cases := map[string]func(p *Params){
		"the issuer":                     func(p *Params) { p.OIDC.Issuer = "https://sso.example.com/realms/" + bomb },
		"the host of the endpoint":       func(p *Params) { p.Storage.Endpoint = "https://" + bomb + ".example.com" },
		"the path of the endpoint":       func(p *Params) { p.Storage.Endpoint = "https://s3.example.com/" + bomb },
		"the port of the endpoint":       func(p *Params) { p.Storage.Endpoint = "https://s3.example.com:" + bomb },
		"the user info of a URL":         func(p *Params) { p.Storage.Endpoint = "https://" + bomb + "@s3.example.com" },
		"the team site":                  func(p *Params) { p.SingleOrg = "acme" + bomb },
		"the name":                       func(p *Params) { p.Name = "grist" + bomb },
		"the namespace":                  func(p *Params) { p.Namespace = "acme" + bomb },
		"the hash of the connections":    func(p *Params) { p.ConnectionsHash = bomb },
		"the host":                       func(p *Params) { p.Hostname = "grist" + bomb + ".example.com" },
		"the untrusted host":             func(p *Params) { p.UntrustedHostname = "g" + bomb + "-content.example.net" },
		"the workers domain":             func(p *Params) { p.WorkersDomain = bomb + ".example.com" },
		"an endpoint with a space":       func(p *Params) { p.Storage.Endpoint = "https://s3 .example.com" },
		"an endpoint with an underscore": func(p *Params) { p.Storage.Endpoint = "https://s3_x.example.com" },
		"an endpoint with a percent":     func(p *Params) { p.Storage.Endpoint = "https://s3%24.example.com" },
	}
	for name, mutate := range cases {
		p := testParams(false)
		mutate(&p)
		_, err := Values(p)
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "GRIST_BOOT_KEY") {
			t.Errorf("%s: the value is in the error: %v", name, err)
		}
	}
	for _, ok := range []string{"https://s3.eu-west-3.amazonaws.com", "http://minio.storage.svc:9000", "http://minio:9000", "http://192.0.2.5:9000", "https://S3.Example.COM"} {
		p := testParams(false)
		p.Storage.Endpoint = ok
		if _, err := Values(p); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
