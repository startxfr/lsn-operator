/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"sigs.k8s.io/controller-runtime/pkg/client"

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
		resources: []string{"opensearchclusters", "opensearchusers", "opensearchroles", "opensearchuserrolebindings"},
		kind:      lasuitev1alpha1.ComponentOpenSearch,
	},
	infra.ProviderBarmanCloud: {
		name: "the Barman Cloud plugin of CloudNativePG", groupVersion: "barmancloud.cnpg.io/v1",
		resources: []string{"objectstores"}, kind: KindBackup,
	},
	ProviderCertManager: {
		name: "cert-manager", groupVersion: "cert-manager.io/v1",
		resources: []string{"certificates", "issuers", "clusterissuers"}, kind: KindTLS,
	},
}

// KindBackup is the backup of a managed PostgreSQL, as a kind of provider check: the Barman
// Cloud plugin of CloudNativePG, when a postgresql component has backup settings.
const KindBackup lasuitev1alpha1.ComponentKind = "backup"

// KindTLS is the certificates of a platform, as a kind of provider check: cert-manager,
// when network.tls.issuerRef names an issuer.
const KindTLS lasuitev1alpha1.ComponentKind = "tls"

// ProviderCertManager issues the certificates of network.tls.issuerRef.
const ProviderCertManager = "cert-manager"

// CRDNames returns the CustomResourceDefinitions of the checked providers: a change of one
// of them means that a provider was installed or removed.
func CRDNames() []string {
	var names []string
	apis := slices.Collect(maps.Values(providerAPIs))
	for _, p := range append(apis, keycloakAPI) {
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

// CRDGVK is the kind of the provider CustomResourceDefinitions.
var CRDGVK = schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"}

// DiscoveryProviders checks providers through API discovery. Use a cached discovery
// client: Invalidate is called when a provider CustomResourceDefinition changes.
type DiscoveryProviders struct {
	Discovery discovery.DiscoveryInterface
	// CRDs, when set, reads the provider CustomResourceDefinitions first, as metadata: the
	// cache of the controllers' CRD watch. A CRD that is absent or being deleted makes the
	// provider missing at once, while discovery may still list its API: the API server
	// serves a terminating CRD until its objects are deleted.
	CRDs client.Reader
	// OLM, when set, reads the OLM objects (ClusterServiceVersions, Subscriptions,
	// OperatorGroups, the OLMConfig) to check that a Keycloak operator watches a platform
	// namespace. Use a reader without cache: the operator does not watch them.
	OLM client.Reader
}

// Missing implements ProviderChecker.
func (d DiscoveryProviders) Missing(ctx context.Context, kind lasuitev1alpha1.ComponentKind, provider string) (string, error) {
	if msg, done := staticMissing(kind, provider); done {
		return msg, nil
	}
	return d.apiMissing(ctx, string(kind), providerAPIs[provider])
}

// apiMissing tells why the API of p is not usable, or "": its CRDs first, when CRDs is
// set, then discovery. subject starts the messages, such as "postgresql".
func (d DiscoveryProviders) apiMissing(ctx context.Context, subject string, p providerAPI) (string, error) {
	var created time.Time
	if d.CRDs != nil {
		msg, newest, err := d.crdMissing(ctx, subject, p)
		if msg != "" || err != nil {
			return msg, err
		}
		created = newest
	}
	list, err := d.Discovery.ServerResourcesForGroupVersion(p.groupVersion)
	var absent []string
	switch {
	// The server answers NotFound for a group version it does not serve; the memory
	// cache answers its own ErrCacheNotFound.
	case apierrors.IsNotFound(err), errors.Is(err, memory.ErrCacheNotFound):
		absent = p.resources
	case err != nil:
		return "", fmt.Errorf("discover %s: %w", p.groupVersion, err)
	default:
		served := map[string]bool{}
		for _, r := range list.APIResources {
			served[r.Name] = true
		}
		for _, r := range p.resources {
			if !served[r] {
				absent = append(absent, r)
			}
		}
	}
	switch {
	case len(absent) == 0:
		return "", nil
	case d.CRDs != nil:
		// The CRDs exist, but discovery does not list their API yet, or the cache was
		// filled before it did: the API server publishes a new CRD a moment after
		// creating it, and no later CRD event may come to clear the cache.
		d.Invalidate()
		if age := time.Since(created); age > PendingLimit {
			return "", &PendingError{RetryAfter: time.Minute, Message: fmt.Sprintf(
				"%s: %s is installed, but the API server has not served %s in the %d minutes since its CRDs "+
					"were created; check that they are established", subject, p.name, p.groupVersion, int(age.Minutes()))}
		}
		return "", &PendingError{RetryAfter: 5 * time.Second, Message: fmt.Sprintf(
			"%s: %s is being installed (API %s is not served yet)", subject, p.name, p.groupVersion)}
	case len(absent) == len(p.resources):
		return notInstalled(subject, p), nil
	default:
		return newerVersion(subject, p, absent), nil
	}
}

// PendingLimit is how long a provider may stay pending, its CRDs created and its API not
// served, before the message says so and the checks slow down.
const PendingLimit = 2 * time.Minute

// PendingError is returned by Missing for a provider that is being installed: its CRDs
// exist but its API is not served yet. The provider is missing for now; check again after
// RetryAfter, since no event may come when the API is served.
type PendingError struct {
	Message    string
	RetryAfter time.Duration
}

func (e *PendingError) Error() string { return e.Message }

func newerVersion(subject string, p providerAPI, absent []string) string {
	return fmt.Sprintf("%s: %s does not serve %s in %s; a newer version is needed",
		subject, p.name, strings.Join(absent, ", "), p.groupVersion)
}

// crdMissing tells why the CustomResourceDefinitions of p make it unusable, or "" with the
// creation time of the newest one.
func (d DiscoveryProviders) crdMissing(ctx context.Context, subject string,
	p providerAPI) (string, time.Time, error) {
	var newest time.Time
	gv, err := schema.ParseGroupVersion(p.groupVersion)
	if err != nil {
		return "", newest, err
	}
	var absent []string
	for _, r := range p.resources {
		crd := &metav1.PartialObjectMetadata{}
		crd.SetGroupVersionKind(CRDGVK)
		name := r + "." + gv.Group
		switch err := d.CRDs.Get(ctx, client.ObjectKey{Name: name}, crd); {
		case apierrors.IsNotFound(err):
			absent = append(absent, r)
		case err != nil:
			return "", newest, fmt.Errorf("read CustomResourceDefinition %s: %w", name, err)
		case crd.DeletionTimestamp != nil:
			return fmt.Sprintf("%s: %s is being removed (CustomResourceDefinition %s is being deleted)",
				subject, p.name, name), newest, nil
		case crd.CreationTimestamp.After(newest):
			newest = crd.CreationTimestamp.Time
		}
	}
	switch {
	case len(absent) == 0:
		return "", newest, nil
	case len(absent) == len(p.resources):
		return notInstalled(subject, p), newest, nil
	default:
		return newerVersion(subject, p, absent), newest, nil
	}
}

func notInstalled(subject string, p providerAPI) string {
	return fmt.Sprintf("%s: %s is not installed (API %s is not served)", subject, p.name, p.groupVersion)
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
// each component whose provider is not usable. retry is when to check again a provider
// that is being installed (0 when none is): no event may tell when it is served.
func CheckProviders(ctx context.Context, c ProviderChecker,
	components map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component,
	kinds []lasuitev1alpha1.ComponentKind) (missing map[lasuitev1alpha1.ComponentKind]string, retry time.Duration, err error) {
	missing = map[lasuitev1alpha1.ComponentKind]string{}
	for _, k := range kinds {
		comp, ok := components[k]
		if !ok || !comp.Managed {
			continue
		}
		msg, err := c.Missing(ctx, k, comp.Provider)
		if k == lasuitev1alpha1.ComponentPostgreSQL && comp.Backup != nil && msg == "" && err == nil {
			// Backups need the plugin as well, whatever the provider of the cluster says.
			msg, err = c.Missing(ctx, KindBackup, infra.ProviderBarmanCloud)
		}
		var pe *PendingError
		switch {
		case errors.As(err, &pe):
			msg = pe.Message
			if retry == 0 || pe.RetryAfter < retry {
				retry = pe.RetryAfter
			}
		case err != nil:
			return nil, 0, err
		}
		if msg != "" {
			missing[k] = msg
		}
	}
	return missing, retry, nil
}
