/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"helm.sh/helm/v4/pkg/chart/v2/loader"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

// TestAnEmptyMapSetsNothingOnEveryListPath checks F3 of the v0.11.0-rc.1 gate as lsn-main ruled it, within the user decision "an
// empty map that sets nothing": an empty map passes every list where the values of the chart or of the release hold a map at that
// path, at any depth, in the values of the Suite and in spec.values. A map with a key, an empty map over a list, a scalar, null or
// nothing, an empty list and null are refused, on the built-in list (a Suite app on a release without one), on the list of a
// release (dropped) and on the list of Messages.
func TestAnEmptyMapSetsNothingOnEveryListPath(t *testing.T) {
	ch, err := loader.Load(publishedCharts[release.AppDrive])
	if err != nil {
		t.Fatal(err)
	}
	list, _ := release.BuiltinAllowedValues(release.AppDrive)
	// What the Messages chart holds at the paths of the cases, of the same kinds as the Drive chart.
	messagesChart := map[string]any{"backend": map[string]any{
		"envVars": map[string]any{"A": "1"}, "podAnnotations": map[string]any{}, "django": map[string]any{"envVars": map[string]any{}},
		"args": []any{"--x"}, "priorityClassName": "", "securityContext": nil,
	}}
	cases := []struct {
		name, values string
		refused      bool
	}{
		{"an empty map over a map", `{"backend":{"envVars":{}}}`, false},
		{"empty maps at two depths", `{"backend":{"podAnnotations":{},"django":{"envVars":{}}}}`, false},
		{"an empty parent", `{"backend":{}}`, false},
		{"a map with a key", `{"backend":{"envVars":{"X":"1"}}}`, true},
		{"an empty map over a list", `{"backend":{"args":{}}}`, true},
		{"an empty map over a scalar", `{"backend":{"priorityClassName":{}}}`, true},
		{"an empty map over null", `{"backend":{"securityContext":{}}}`, true},
		{"an empty map over nothing", `{"backend":{"notInTheChart":{}}}`, true},
		{"an empty list", `{"backend":{"envVars":[]}}`, true},
		{"null", `{"backend":{"envVars":null}}`, true},
	}
	isController := true
	owned := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: "u1",
		Controller: &isController}}
	for _, tc := range cases {
		for _, layer := range []string{"suite", "user"} {
			in := render.Input{Chart: ch, App: release.App{AllowedValues: list}, Name: "drive", Namespace: "acme", AppLabel: "x",
				SuiteValuesField: suiteValuesField(release.AppDrive)}
			if layer == "suite" {
				in.SuiteValues = decode(t, tc.values)
			} else {
				in.UserValues = decode(t, tc.values)
			}

			builtin := in
			builtin.RefuseNotAllowed = true
			_, err := render.Render(context.Background(), builtin)
			var notAllowed *render.NotAllowedError
			if got := errors.As(err, &notAllowed); got != tc.refused || (err != nil && !got) {
				t.Errorf("built-in list, %s in the %s values: refused %v (%v), want %v", tc.name, layer, got, err, tc.refused)
			}

			res, err := render.Render(context.Background(), in)
			if err != nil {
				t.Errorf("list of a release, %s in the %s values: %v", tc.name, layer, err)
			} else if got := len(res.NotAllowed) > 0; got != tc.refused {
				t.Errorf("list of a release, %s in the %s values: dropped %v, want refused %v", tc.name, layer, res.NotAllowed, tc.refused)
			}

			messages := &lasuitev1alpha1.Messages{}
			messages.SetOwnerReferences(owned)
			raw := &apiextensionsv1.JSON{Raw: []byte(tc.values)}
			if layer == "suite" {
				messages.Spec.SuiteValues = raw
			} else {
				messages.Spec.Values = raw
			}
			_, _, _, stop := userValues(messages, release.AppMessages, render.ExistingValues(messagesChart, nil))
			if got := stop != nil; got != tc.refused {
				t.Errorf("list of Messages, %s in the %s values: refused %v (%+v), want %v", tc.name, layer, got, stop, tc.refused)
			}
		}
	}
}

// TestExistingValuesPutTheReleaseOverTheChart checks the values that a user value replaces on the list of Messages: those of the
// release over those of the chart, the inputs untouched.
func TestExistingValuesPutTheReleaseOverTheChart(t *testing.T) {
	chart := map[string]any{"backend": map[string]any{"envVars": map[string]any{"A": "1"}, "args": []any{"--x"}}}
	releaseValues := map[string]any{"backend": map[string]any{"envVars": map[string]any{"B": "2"}, "args": nil}}
	got := render.ExistingValues(chart, releaseValues)
	want := map[string]any{"backend": map[string]any{"envVars": map[string]any{"A": "1", "B": "2"}, "args": nil}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, ok := chart["backend"].(map[string]any)["envVars"].(map[string]any)["B"]; ok {
		t.Errorf("the values of the chart were changed: %v", chart)
	}
	if got := render.ExistingValues(nil, nil); got == nil || len(got) != 0 {
		t.Errorf("no values: %v", got)
	}
}

// TestTheMessagesListReadsTheReleaseOverTheChart checks the values that the list of Messages compares an empty map with
// (replacedValues, the call of the reconciler): those of the release entry over those of the chart. A map of the release
// over a list of the chart makes an empty map there no value; a list of the release over a map of the chart makes it a
// value, refused.
func TestTheMessagesListReadsTheReleaseOverTheChart(t *testing.T) {
	chart := map[string]any{"backend": map[string]any{"args": []any{"--x"}, "envVars": map[string]any{"A": "1"}}}
	app := release.App{Values: map[string]any{"backend": map[string]any{"args": map[string]any{"k": "v"},
		"envVars": []any{"x"}}}}
	isController := true
	messages := func(values string) *lasuitev1alpha1.Messages {
		m := &lasuitev1alpha1.Messages{}
		m.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: "acme", UID: "u1", Controller: &isController}})
		m.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(values)}
		return m
	}
	if _, _, _, stop := userValues(messages(`{"backend":{"args":{}}}`), release.AppMessages, replacedValues(chart, app)); stop != nil {
		t.Errorf("an empty map where the release holds a map over a list of the chart: refused %+v", stop)
	}
	if _, _, _, stop := userValues(messages(`{"backend":{"envVars":{}}}`), release.AppMessages, replacedValues(chart, app)); stop == nil {
		t.Error("an empty map where the release holds a list over a map of the chart: accepted")
	}
}
