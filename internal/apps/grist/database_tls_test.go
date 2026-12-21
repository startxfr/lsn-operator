/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"errors"
	"strings"
	"testing"
)

func TestDatabaseTLSOfAnExternalDatabaseIsVerifyFullWithACAOrAnExplicitDisable(t *testing.T) {
	for _, tc := range []struct {
		mode string
		ca   bool
		want string
		ok   bool
	}{
		{"verify-full", true, SSLVerifyFull, true},
		{"disable", false, SSLDisable, true},
		{"", false, "", false},
		{"", true, "", false},
		{"verify-full", false, "", false},
		{"disable", true, "", false},
		{"require", false, "", false},
		{"require", true, "", false},
		{"verify-ca", true, "", false},
		{"prefer", false, "", false},
		{"no-verify", false, "", false},
		{"allow", false, "", false},
		{"verify-fully", true, "", false},
		{"Verify-Full", true, "", false},
		{"DISABLE", false, "", false},
		{" disable", false, "", false},
	} {
		got, err := DatabaseTLS(tc.mode, tc.ca, DatabaseExternal)
		if tc.ok != (err == nil) || got != tc.want {
			t.Errorf("external sslmode %q ca %v: got %q, %v; want %q, ok %v", tc.mode, tc.ca, got, err, tc.want, tc.ok)
		}
	}
}

func TestDatabaseTLSOfTheSuiteIsAlwaysVerifyFullAndTheSecretCannotDowngradeIt(t *testing.T) {
	for _, mode := range []string{"verify-full", "", "disable", "require", "no-verify", "allow", "anything"} {
		got, err := DatabaseTLS(mode, true, DatabaseOfTheSuite)
		if err != nil || got != SSLVerifyFull {
			t.Errorf("Suite database, sslmode %q: got %q, %v; the connection must be verify-full whatever the Secret says", mode, got, err)
		}
		if got, err := DatabaseTLS(mode, false, DatabaseOfTheSuite); !errors.Is(err, ErrDatabaseCAPending) || got != "" {
			t.Errorf("Suite database with no CA, sslmode %q: got %q, %v; the app must wait, never connect without a check", mode, got, err)
		}
	}
}

// TestDatabaseTLSOfAGristOfASuiteWhoseSecretIsNotTheSuitesWaitsWhateverTheSecretSays (round 3, B1): a Grist that a Suite made never gets the rules of an external database, whose sslmode disable would be
// honoured; whatever the Secret holds, the app waits.
func TestDatabaseTLSOfAGristOfASuiteWhoseSecretIsNotTheSuitesWaitsWhateverTheSecretSays(t *testing.T) {
	for _, mode := range []string{"verify-full", "", "disable", "require", "anything"} {
		for _, ca := range []bool{true, false} {
			if got, err := DatabaseTLS(mode, ca, DatabaseSecretNotTheSuites); !errors.Is(err, ErrDatabaseSecretNotTheSuites) || got != "" {
				t.Errorf("sslmode %q ca %v: got %q, %v; the app must wait, never honour the Secret", mode, ca, got, err)
			}
		}
	}
	if got, err := DatabaseTLS("verify-full", true, DatabaseOrigin(99)); err == nil || got != "" {
		t.Errorf("an unknown origin is decided: %q, %v", got, err)
	}
}

// TestDatabaseTLSRefusalNeverEchoesTheSecret (round 3, B2): the message names the class of the value and never the value, which can be read by people who cannot read the Secret.
func TestDatabaseTLSRefusalNeverEchoesTheSecret(t *testing.T) {
	secretish := "hunter2-" + strings.Repeat("x", 40000)
	for _, ca := range []bool{true, false} {
		_, err := DatabaseTLS(secretish, ca, DatabaseExternal)
		if err == nil {
			t.Fatal("a nonsense sslmode is accepted")
		}
		if strings.Contains(err.Error(), "hunter2") || len(err.Error()) > 1000 {
			t.Errorf("the refusal echoes the value or is long: %d bytes", len(err.Error()))
		}
	}
}

func TestValuesRefuseAnUndecidedOrInconsistentDatabaseTLS(t *testing.T) {
	for name, mutate := range map[string]func(p *Params){
		"no mode":                  func(p *Params) { p.DatabaseSSLMode, p.DatabaseCA = "", false },
		"require":                  func(p *Params) { p.DatabaseSSLMode = "require" },
		"no-verify":                func(p *Params) { p.DatabaseSSLMode = "no-verify" },
		"prefer":                   func(p *Params) { p.DatabaseSSLMode = "prefer" },
		"verify-full without a CA": func(p *Params) { p.DatabaseCA = false },
		"disable with a CA":        func(p *Params) { p.DatabaseSSLMode = SSLDisable },
	} {
		p := testParams(false)
		mutate(&p)
		if _, err := Values(p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestDatabaseTLSDisableIsExplicitInTheRender: an explicit disable renders PGSSLMODE=disable, no CA and no volume, in both workloads, and the pods are what the operator expects; the pods of a
// verify-full render are NOT what an operator that decided disable expects, nor the other way round: a Secret that is edited, or a chart that changes, cannot turn one into the other unseen.
func TestDatabaseTLSDisableIsExplicitInTheRender(t *testing.T) {
	off := testParams(false)
	off.DatabaseSSLMode, off.DatabaseCA = SSLDisable, false
	on := testParams(false)
	offObjs, onObjs := objects(renderGrist(t, off, nil)), objects(renderGrist(t, on, nil))
	if got := EffectViolations(offObjs, Effect(off)); len(got) != 0 {
		t.Errorf("a disable render is refused by an operator that decided disable: %v", got)
	}
	if got := EffectViolations(onObjs, Effect(on)); len(got) != 0 {
		t.Errorf("a verify-full render is refused by an operator that decided verify-full: %v", got)
	}
	if got := EffectViolations(onObjs, Effect(off)); len(got) == 0 {
		t.Error("the pods of a verify-full render pass for an operator that decided disable")
	}
	if got := EffectViolations(offObjs, Effect(on)); len(got) == 0 {
		t.Error("the pods of a disable render pass for an operator that decided verify-full: a downgrade is accepted")
	}
	names := renderedEnvNames(offObjs)
	if names[EnvSSLRootCert] {
		t.Error("a disable render sets PGSSLROOTCERT")
	}
	if !names[EnvSSLMode] {
		t.Error("a disable render does not set PGSSLMODE")
	}
}
