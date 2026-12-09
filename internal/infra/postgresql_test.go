/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func TestNames(t *testing.T) {
	if got := SecretName("acme", "docs", "collaborationDatabase"); got != "acme-docs-collaboration-database" {
		t.Errorf("SecretName = %q", got)
	}
	if got := DatabaseObjectName("acme", "docs_yhub"); got != "acme-docs-yhub" {
		t.Errorf("DatabaseObjectName = %q", got)
	}
	if got := ClusterName("acme"); got != "acme-postgresql" {
		t.Errorf("ClusterName = %q", got)
	}
	long := strings.Repeat("a", 63)
	got := ClusterName(long)
	if len(got) > 50 || !strings.HasSuffix(got, "-postgresql") || got == ClusterName(long[:62]+"b") {
		t.Errorf("ClusterName(63 chars) = %q (%d chars), want at most 50 and distinct", got, len(got))
	}
}

func TestDatabases(t *testing.T) {
	on := &lasuitev1alpha1.SuiteApp{Enabled: true}
	apps := lasuitev1alpha1.SuiteApps{Docs: on, Drive: on}
	got := Databases(apps, map[string]string{"database.docs": "d", "database.drive": "drv"})
	want := []AppDatabase{
		{App: "docs", Connection: "database", Role: "docs", Database: "d"},
		{App: "docs", Connection: "collaborationDatabase", Role: "docs", Database: "d_yhub"},
		{App: "drive", Connection: "database", Role: "drive", Database: "drv"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if r := Roles(got); !reflect.DeepEqual(r, []string{"docs", "drive"}) {
		t.Errorf("Roles = %v", r)
	}
}

func TestParseEndpoint(t *testing.T) {
	for in, want := range map[string]External{
		"pg.example.com":      {Host: "pg.example.com", Port: 5432},
		"pg.example.com:5433": {Host: "pg.example.com", Port: 5433},
		"[2001:db8::1]:6432":  {Host: "2001:db8::1", Port: 6432},
	} {
		got, err := ParseEndpoint(in, 5432)
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"pg:0", "pg:x", "pg:1:2"} {
		if _, err := ParseEndpoint(in, 5432); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

// TestManagerImages keeps the images of the manager Deployment, which OLM lists in the
// CSV relatedImages, equal to the fallbacks in the code.
func TestManagerImages(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "manager", "manager.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, doc := range strings.Split(string(data), "\n---\n") {
		var obj struct {
			Kind string `json:"kind"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Env []struct{ Name, Value string } `json:"env"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			t.Fatal(err)
		}
		for _, c := range obj.Spec.Template.Spec.Containers {
			for _, e := range c.Env {
				env[e.Name] = e.Value
			}
		}
	}
	for name, want := range map[string]string{EnvPostgreSQLImage: PostgreSQLImage, EnvValkeyImage: ValkeyImage} {
		if env[name] != want {
			t.Errorf("manager.yaml %s = %q, want %q", name, env[name], want)
		}
	}
}
