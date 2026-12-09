/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// providerAPI is what a provider operator serves, and what it is called in messages.
type providerAPI struct {
	name         string
	groupVersion string
	resources    []string
	kind         lasuitev1alpha1.ComponentKind
}

// providerAPIs lists the providers whose API the operator checks (ADR-0005). The builtin
// Valkey needs none. OpenSearch users and roles are checked with OpenSearch in v0.6.
var providerAPIs = map[string]providerAPI{
	infra.ProviderCNPG: {
		name: "CloudNativePG", groupVersion: "postgresql.cnpg.io/v1",
		resources: []string{"clusters", "databases"}, kind: lasuitev1alpha1.ComponentPostgreSQL,
	},
	infra.ProviderOpenSearchOperator: {
		name: "the OpenSearch operator", groupVersion: "opensearch.org/v1",
		resources: []string{"opensearchclusters"}, kind: lasuitev1alpha1.ComponentOpenSearch,
	},
}

// CRDNames returns the CustomResourceDefinitions of the checked providers: a change of one
// of them means that a provider was installed or removed.
func CRDNames() []string {
	var names []string
	for _, p := range providerAPIs {
		gv, err := schema.ParseGroupVersion(p.groupVersion)
		if err != nil {
			panic(err) // the table above is constant
		}
		for _, r := range p.resources {
			names = append(names, r+"."+gv.Group)
		}
	}
	slices.Sort(names)
	return names
}

// ProviderChecker tells whether the provider of a managed component is usable.
type ProviderChecker interface {
	// Missing returns why provider cannot manage kind, or "" when it can.
	Missing(ctx context.Context, kind lasuitev1alpha1.ComponentKind, provider string) (string, error)
	// Invalidate forgets what was discovered, after a CustomResourceDefinition changed.
	Invalidate()
}

// DiscoveryProviders checks providers through API discovery. Use a cached discovery
// client: Invalidate is called when a provider CustomResourceDefinition changes.
type DiscoveryProviders struct {
	Discovery discovery.DiscoveryInterface
}

// Missing implements ProviderChecker.
func (d DiscoveryProviders) Missing(_ context.Context, kind lasuitev1alpha1.ComponentKind, provider string) (string, error) {
	if msg, done := staticMissing(kind, provider); done {
		return msg, nil
	}
	p := providerAPIs[provider]
	list, err := d.Discovery.ServerResourcesForGroupVersion(p.groupVersion)
	switch {
	// The server answers NotFound for a group version it does not serve; the memory
	// cache answers its own ErrCacheNotFound.
	case apierrors.IsNotFound(err), errors.Is(err, memory.ErrCacheNotFound):
		return fmt.Sprintf("%s: %s is not installed (API %s is not served)", kind, p.name, p.groupVersion), nil
	case err != nil:
		return "", fmt.Errorf("discover %s: %w", p.groupVersion, err)
	}
	served := map[string]bool{}
	for _, r := range list.APIResources {
		served[r.Name] = true
	}
	var absent []string
	for _, r := range p.resources {
		if !served[r] {
			absent = append(absent, r)
		}
	}
	if len(absent) > 0 {
		return fmt.Sprintf("%s: %s does not serve %s in %s; a newer version is needed",
			kind, p.name, strings.Join(absent, ", "), p.groupVersion), nil
	}
	return "", nil
}

// Invalidate implements ProviderChecker.
func (d DiscoveryProviders) Invalidate() {
	if c, ok := d.Discovery.(discovery.CachedDiscoveryInterface); ok {
		c.Invalidate()
	}
}

// staticMissing answers without discovery: providers that need no API, providers that
// are not implemented, and providers that do not manage the kind.
func staticMissing(kind lasuitev1alpha1.ComponentKind, provider string) (string, bool) {
	switch {
	case kind == lasuitev1alpha1.ComponentValkey && provider == infra.ProviderBuiltin:
		return "", true
	case kind == lasuitev1alpha1.ComponentObjectStorage && (provider == infra.ProviderOBC || provider == infra.ProviderAuto):
		return "objectStorage: managed object storage (ObjectBucketClaim) is not implemented yet; " +
			"set managed: false with external S3 settings", true
	}
	if p, ok := providerAPIs[provider]; !ok || p.kind != kind {
		return fmt.Sprintf("%s: provider %q cannot manage this kind; use %q", kind, provider, infra.DefaultProvider(kind)), true
	}
	return "", false
}

// StaticProviders serves a fixed set of providers, for tests.
type StaticProviders map[string]bool

// Missing implements ProviderChecker.
func (s StaticProviders) Missing(_ context.Context, kind lasuitev1alpha1.ComponentKind, provider string) (string, error) {
	if msg, done := staticMissing(kind, provider); done {
		return msg, nil
	}
	if !s[provider] {
		return fmt.Sprintf("%s: %s is not installed", kind, providerAPIs[provider].name), nil
	}
	return "", nil
}

// Invalidate implements ProviderChecker.
func (StaticProviders) Invalidate() {}

// CheckProviders checks the managed components among kinds and returns the problem of
// each component whose provider is not usable.
func CheckProviders(ctx context.Context, c ProviderChecker,
	components map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component,
	kinds []lasuitev1alpha1.ComponentKind) (map[lasuitev1alpha1.ComponentKind]string, error) {
	missing := map[lasuitev1alpha1.ComponentKind]string{}
	for _, k := range kinds {
		comp, ok := components[k]
		if !ok || !comp.Managed {
			continue
		}
		msg, err := c.Missing(ctx, k, comp.Provider)
		if err != nil {
			return nil, err
		}
		if msg != "" {
			missing[k] = msg
		}
	}
	return missing, nil
}
