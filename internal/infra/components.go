/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package infra computes the infrastructure components of a Suite (ADR-0005, ADR-0015).
package infra

import (
	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// Kinds lists every component kind, in a stable order.
var Kinds = []lasuitev1alpha1.ComponentKind{
	lasuitev1alpha1.ComponentPostgreSQL,
	lasuitev1alpha1.ComponentValkey,
	lasuitev1alpha1.ComponentObjectStorage,
	lasuitev1alpha1.ComponentOpenSearch,
}

// Providers of managed components.
const (
	ProviderCNPG               = "cnpg"
	ProviderBuiltin            = "builtin"
	ProviderOpenSearchOperator = "opensearch-operator"
	ProviderOBC                = "obc"
	ProviderAuto               = "auto"
)

// DefaultProvider is the provider of a managed component that names none.
func DefaultProvider(kind lasuitev1alpha1.ComponentKind) string {
	switch kind {
	case lasuitev1alpha1.ComponentPostgreSQL:
		return ProviderCNPG
	case lasuitev1alpha1.ComponentValkey:
		return ProviderBuiltin
	case lasuitev1alpha1.ComponentOpenSearch:
		return ProviderOpenSearchOperator
	default:
		return ProviderAuto
	}
}

// Effective returns one component per kind: the platform default overridden field by
// field by the Suite. A kind that neither lists is managed by its default provider.
// suite may be nil, for the defaults of a platform alone.
func Effective(platform, suite []lasuitev1alpha1.Component) map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component {
	out := make(map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component, len(Kinds))
	for _, k := range Kinds {
		out[k] = lasuitev1alpha1.Component{Kind: k, Managed: true}
	}
	for _, c := range platform {
		out[c.Kind] = *c.DeepCopy()
	}
	for _, c := range suite {
		out[c.Kind] = override(out[c.Kind], c)
	}
	for k, c := range out {
		if c.Managed && c.Provider == "" {
			c.Provider = DefaultProvider(k)
		}
		if !c.Managed {
			c.Provider = ""
		}
		out[k] = c
	}
	return out
}

// override applies the fields that a Suite sets over a platform default. managed is
// always set on a listed component (it defaults to true), so the Suite value wins; an
// external component takes its external settings from the Suite only.
func override(base, s lasuitev1alpha1.Component) lasuitev1alpha1.Component {
	c := *base.DeepCopy()
	c.Managed = s.Managed
	if s.Provider != "" {
		c.Provider = s.Provider
	}
	if s.Dedicated {
		c.Dedicated = true
	}
	if s.Instances != nil {
		c.Instances = new(*s.Instances)
	}
	if s.Storage != nil {
		if c.Storage == nil {
			c.Storage = &lasuitev1alpha1.DatabaseStorage{}
		}
		if s.Storage.Size != nil {
			c.Storage.Size = new(s.Storage.Size.DeepCopy())
		}
		if s.Storage.StorageClassName != "" {
			c.Storage.StorageClassName = s.Storage.StorageClassName
		}
	}
	if s.Resources != nil {
		c.Resources = s.Resources.DeepCopy()
	}
	if s.Backup != nil {
		c.Backup = s.Backup.DeepCopy()
	}
	c.External = s.External.DeepCopy()
	if !c.Managed {
		c.Instances, c.Storage, c.Resources, c.Backup = nil, nil, nil, nil
	}
	return c
}

// Needed returns the kinds that the enabled apps of a Suite use, in the order of Kinds.
func Needed(apps lasuitev1alpha1.SuiteApps) []lasuitev1alpha1.ComponentKind {
	data := enabled(apps.Docs) || enabled(apps.Drive) || (apps.Messages != nil && apps.Messages.Enabled) || GristEnabled(apps)
	if !data {
		// The file scanner alone keeps its queue in Valkey.
		if enabled(apps.FileScanner) {
			return []lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentValkey}
		}
		return nil
	}
	kinds := []lasuitev1alpha1.ComponentKind{
		lasuitev1alpha1.ComponentPostgreSQL,
		lasuitev1alpha1.ComponentValkey,
		lasuitev1alpha1.ComponentObjectStorage,
	}
	if apps.Messages != nil && apps.Messages.Enabled {
		kinds = append(kinds, lasuitev1alpha1.ComponentOpenSearch)
	}
	return kinds
}

func enabled(a *lasuitev1alpha1.SuiteApp) bool { return a != nil && a.Enabled }

// ExternalNamespace is where the credentials Secret of an external component is: the
// Suite namespace when the Suite sets the component as external, otherwise the platform
// namespace, for a platform default.
func ExternalNamespace(suite []lasuitev1alpha1.Component, kind lasuitev1alpha1.ComponentKind,
	suiteNamespace, platformNamespace string) string {
	for _, c := range suite {
		if c.Kind == kind && !c.Managed {
			return suiteNamespace
		}
	}
	return platformNamespace
}

// MergePlacement is the placement of the infrastructure of a Suite: the platform
// placement, where each field the Suite sets replaces the same field (ADR-0010). It is
// nil when neither sets anything.
func MergePlacement(platform, suite *lasuitev1alpha1.Placement) *lasuitev1alpha1.Placement {
	var out lasuitev1alpha1.Placement
	for _, level := range []*lasuitev1alpha1.Placement{platform, suite} {
		if level == nil {
			continue
		}
		if len(level.NodeSelector) > 0 {
			out.NodeSelector = level.NodeSelector
		}
		if len(level.Tolerations) > 0 {
			out.Tolerations = level.Tolerations
		}
		if level.Affinity != nil {
			out.Affinity = level.Affinity
		}
		if len(level.TopologySpreadConstraints) > 0 {
			out.TopologySpreadConstraints = level.TopologySpreadConstraints
		}
		if level.PriorityClassName != "" {
			out.PriorityClassName = level.PriorityClassName
		}
	}
	if out.NodeSelector == nil && out.Tolerations == nil && out.Affinity == nil &&
		out.TopologySpreadConstraints == nil && out.PriorityClassName == "" {
		return nil
	}
	return out.DeepCopy()
}

// AppConnectionNames are the names of the connection Secrets that the infrastructure of a Suite writes for an app that has a database, a
// cache and a bucket of its own: the Suite gives them to the app resource as its spec.connections. The oidc Secret is the identity's.
type AppConnectionNames struct{ Database, Cache, ObjectStorage string }

// GristConnectionNames are the connection Secrets of the Grist of a Suite: <suite>-grist-database, <suite>-grist-cache (the Valkey of
// Grist alone, never the cache of the other apps) and <suite>-grist-object-storage.
func GristConnectionNames(suite string) AppConnectionNames {
	return AppConnectionNames{
		Database:      SecretName(suite, release.AppGrist, ConnectionDatabase),
		Cache:         SecretName(suite, release.AppGrist, ConnectionCache),
		ObjectStorage: SecretName(suite, release.AppGrist, ConnectionObjectStorage),
	}
}
