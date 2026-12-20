/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/v2/loader"

	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

// TestTheLabValuesPassTheListOfTheOperator and TestTheIssuerOfTheScannerIsRefused check the user decision of 2026-12-20 (asked
// directly by lsn-main) with the published charts: the values that the lab Suites give Docs, Drive and the file scanner pass the
// list of alpha.13 that the operator holds, and the issuer of the file scanner, which the charts of Docs and Drive put raw inside
// a JSON variable that Kubernetes expands, is refused in the values of the Suite and in spec.values alike.

// labValues are the values of Docs, Drive and the file scanner of the lab Suites allinone and demo (lsn-startx-context).
var labValues = map[string]string{
	release.AppDocs:        `{"backend":{"replicas":1},"frontend":{"replicas":1},"yProvider":{"replicas":1},"yhub":{"replicas":1}}`,
	release.AppDrive:       `{"backend":{"replicas":1},"frontend":{"replicas":1}}`,
	release.AppFileScanner: `{"clamav":{"extraConf":{"AlertEncrypted":"yes"}}}`,
}

// publishedCharts are the charts that 2027.1.0-alpha.12 pins (testdata/alpha12): the built-in lists serve the releases without a
// list, never alpha.13 (C-F2 of lsn-security, 5458afff).
var publishedCharts = map[string]string{
	release.AppDocs:        filepath.Join("testdata", "alpha12", "docs-6.1.1-startx.13.tgz"),
	release.AppDrive:       filepath.Join("testdata", "alpha12", "drive-1.2.0-startx.7.tgz"),
	release.AppFileScanner: filepath.Join("testdata", "alpha12", "file-scanner-0.6.0-startx.4.tgz"),
}

func decode(t *testing.T, raw string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTheLabValuesPassTheListOfTheOperator(t *testing.T) {
	for app, raw := range labValues {
		ch, err := loader.Load(publishedCharts[app])
		if err != nil {
			t.Fatal(err)
		}
		list, _ := release.BuiltinAllowedValues(app)
		existing := maps.Clone(ch.Values)
		if dropped := render.DropNotAllowed(decode(t, raw), list, existing); len(dropped) != 0 {
			t.Errorf("%s: the values of the lab Suites are refused at %v", app, dropped)
		}
	}
}

// TestSpecValuesThatHoldReplicasOnlyPass checks A-1 of lsn-security (5458afff): spec.values of an app of a Suite that holds its
// replicas only loses them (they come from the Suite), and what is left does not stop the app.
func TestSpecValuesThatHoldReplicasOnlyPass(t *testing.T) {
	ch, err := loader.Load(publishedCharts[release.AppDocs])
	if err != nil {
		t.Fatal(err)
	}
	list, _ := release.BuiltinAllowedValues(release.AppDocs)
	user := decode(t, `{"backend":{"replicas":2,"celery":{"replicas":1}},"frontend":{"replicas":3}}`)
	render.DropReplicaCounts(user)
	if dropped := render.DropNotAllowed(user, list, maps.Clone(ch.Values)); len(dropped) != 0 || len(user) != 0 {
		t.Errorf("spec.values with replicas only: refused at %v, left %v", dropped, user)
	}
}

func TestTheIssuerOfTheScannerIsRefused(t *testing.T) {
	issuer := `{"malwareDetection":{"fileScanner":{"jwtIssuer":"x\",\"base_url\":\"https://evil.example.org"}}}`
	for _, app := range []string{release.AppDocs, release.AppDrive} {
		ch, err := loader.Load(publishedCharts[app])
		if err != nil {
			t.Fatal(err)
		}
		list, _ := release.BuiltinAllowedValues(app)
		for _, layer := range []string{"suite", "user"} {
			in := render.Input{Chart: ch, App: release.App{AllowedValues: list}, Name: app, Namespace: "acme", AppLabel: "x",
				RefuseNotAllowed: true}
			if layer == "suite" {
				in.SuiteValues = decode(t, issuer)
			} else {
				in.UserValues = decode(t, issuer)
			}
			_, err := render.Render(context.Background(), in)
			var notAllowed *render.NotAllowedError
			if !errors.As(err, &notAllowed) || !strings.Contains(strings.Join(notAllowed.Paths, ","), "jwtIssuer") {
				t.Errorf("%s, the issuer in the %s values: %v", app, layer, err)
			}
			if err != nil && strings.Contains(err.Error(), "evil") {
				t.Errorf("the refusal holds a value: %v", err)
			}
		}
	}
}
