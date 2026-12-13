/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package release reads suite releases (ADR-0006, ADR-0013): small YAML manifests,
// published as OCI artifacts, that pin the chart, images, default values, component paths
// and Job phases of each app for one version of La Suite numérique.
package release

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/startxfr/lsn-operator/internal/version"
)

// Format of the manifest. A change that is not backward compatible gets a new APIVersion
// and new media types.
const (
	APIVersion = "release.lasuite.startx.fr/v1alpha1"
	Kind       = "SuiteRelease"

	// ArtifactType is the OCI artifact type of a published suite release.
	ArtifactType = "application/vnd.startx.lasuite.suiterelease.v1alpha1"
	// LayerMediaType is the media type of the single layer that holds the manifest.
	LayerMediaType = "application/vnd.startx.lasuite.suiterelease.v1alpha1+yaml"

	// MaxSize bounds the manifest, so a wrong artifact cannot exhaust memory.
	MaxSize = 1 << 20
)

// Apps that a suite release can list.
const (
	AppDocs        = "docs"
	AppDrive       = "drive"
	AppMessages    = "messages"
	AppFileScanner = "filescanner"
)

var knownApps = []string{AppDocs, AppDrive, AppMessages, AppFileScanner}

// Phase of a Job in the apply (ADR-0006).
type Phase string

const (
	PhasePre  Phase = "pre"
	PhasePost Phase = "post"
)

// SuiteRelease is one version of La Suite numérique.
type SuiteRelease struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	// Version, in calendar versioning such as 2027.1.0. It is also the OCI tag.
	Version string `json:"version"`
	// MinOperatorVersion is the oldest operator that can apply this release (checked
	// from v0.8).
	MinOperatorVersion string `json:"minOperatorVersion"`
	// UpgradeFrom lists the releases that can upgrade to this one (checked from v0.8).
	UpgradeFrom []string       `json:"upgradeFrom,omitempty"`
	Apps        map[string]App `json:"apps"`
}

// App pins the chart of one app and how to apply it.
type App struct {
	Chart Chart `json:"chart"`
	// Images that the chart runs with these values, by digest, for mirroring.
	Images []string `json:"images,omitempty"`
	// Values merged over the chart defaults, under the user and operator values.
	Values map[string]any `json:"values,omitempty"`
	// AllowedValues are the dotted value paths that a user may set, on the Suite or on the app resource: a path allows
	// itself and every path under it. Name each key that is meant, never a whole subtree that holds a security control
	// (ADR-0029). Absent (nil), the release limits nothing, as the releases before this field; present and empty, it
	// allows no user value. A user value elsewhere is dropped and reported (reason ValueNotAllowed).
	AllowedValues []string `json:"allowedValues,omitempty"`
	// Components of the chart, keyed by the name that app resources use in
	// spec.components.
	Components map[string]Component `json:"components,omitempty"`
	// Jobs that run before (pre) or after (post) the other objects.
	Jobs []Job `json:"jobs,omitempty"`
	// Capabilities of the app at this version that the operator relies on, such as
	// CapabilityOpenSearchIndexPrefix. A capability that the operator does not know is
	// accepted and ignored, so that a release can serve older operators.
	Capabilities []string `json:"capabilities,omitempty"`
}

// CapabilityOpenSearchIndexPrefix: Messages reads OPENSEARCH_INDEX_PREFIX and puts it
// before the name of each of its indices, so that several Suites share one OpenSearch.
const CapabilityOpenSearchIndexPrefix = "opensearch-index-prefix"

// Restricts tells whether the release limits the values that a user may set.
func (a *App) Restricts() bool { return a.AllowedValues != nil }

// Has tells whether the app declares a capability.
func (a *App) Has(capability string) bool { return slices.Contains(a.Capabilities, capability) }

// Chart is an OCI chart pinned by the digest of its manifest.
type Chart struct {
	// Repository, such as oci://quay.io/startx_lsn/charts/docs.
	Repository string `json:"repository"`
	Version    string `json:"version"`
	// Digest of the OCI manifest of the chart. The chart is pulled by this digest.
	Digest string `json:"digest"`
}

// Component gives the values path of a chart component. Placement goes to
// <path>.nodeSelector, <path>.tolerations and <path>.affinity (ADR-0010).
type Component struct {
	Path string `json:"path"`
}

// Job places a chart Job in a phase. It matches the Jobs rendered from Template, a path
// relative to the chart root, such as templates/backend_job_migrate.yaml.
type Job struct {
	Template string `json:"template"`
	Phase    Phase  `json:"phase"`
}

var (
	calver    = regexp.MustCompile(`^[0-9]{4}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	semver    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	digest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	image     = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)
	valuePath = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$`)
	label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// OperatorTooOldError says that a release needs a later operator than this one.
type OperatorTooOldError struct {
	// Min is the minOperatorVersion of the release, Have the version of this operator.
	Min, Have string
}

func (e *OperatorTooOldError) Error() string {
	return fmt.Sprintf("the suite release needs operator %s or later, this one is %s", e.Min, e.Have)
}

// checkOperator reads minOperatorVersion alone, before the strict decode, so that a release
// with a field that this operator does not know says which operator it needs, not "unknown
// field". Only an operator that has this check says so: the earlier ones refuse such a
// release as unknown. A build without a version (dev, tests), a missing or an unparseable
// minOperatorVersion enforces nothing here: Validate reports the last one.
func checkOperator(data []byte) error {
	have, ok := version.Current()
	if !ok {
		return nil
	}
	var head struct {
		MinOperatorVersion string `json:"minOperatorVersion"`
	}
	if err := yaml.Unmarshal(data, &head); err != nil {
		return nil
	}
	min, err := version.Parse(head.MinOperatorVersion)
	if err != nil || have.Compare(min) >= 0 {
		return nil
	}
	return &OperatorTooOldError{Min: min.String(), Have: have.String()}
}

// Parse reads and validates a manifest. Unknown fields are refused, so a typo cannot
// silently drop a setting. A release that needs a later operator gives an
// OperatorTooOldError, whatever else it holds.
func Parse(data []byte) (*SuiteRelease, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("suite release is larger than %d bytes", MaxSize)
	}
	if err := checkOperator(data); err != nil {
		return nil, err
	}
	var r SuiteRelease
	if err := yaml.UnmarshalStrict(data, &r); err != nil {
		return nil, fmt.Errorf("invalid suite release: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks the manifest and returns every problem found.
func (r *SuiteRelease) Validate() error {
	var errs []error
	if r.APIVersion != APIVersion || r.Kind != Kind {
		errs = append(errs, fmt.Errorf("apiVersion/kind must be %s/%s", APIVersion, Kind))
	}
	if !calver.MatchString(r.Version) {
		errs = append(errs, fmt.Errorf("version %q is not a calendar version such as 2027.1.0", r.Version))
	}
	if !semver.MatchString(r.MinOperatorVersion) {
		errs = append(errs, fmt.Errorf("minOperatorVersion %q is not a semantic version", r.MinOperatorVersion))
	}
	for _, v := range r.UpgradeFrom {
		if !calver.MatchString(v) {
			errs = append(errs, fmt.Errorf("upgradeFrom: %q is not a calendar version", v))
		}
	}
	if len(r.Apps) == 0 {
		errs = append(errs, errors.New("apps: at least one app is required"))
	}
	for name, app := range r.Apps {
		if !slices.Contains(knownApps, name) {
			errs = append(errs, fmt.Errorf("apps.%s: unknown app, expected one of %s", name, strings.Join(knownApps, ", ")))
			continue
		}
		errs = append(errs, app.validate("apps."+name)...)
	}
	return errors.Join(errs...)
}

func (a *App) validate(at string) []error {
	var errs []error
	if !strings.HasPrefix(a.Chart.Repository, "oci://") || len(a.Chart.Repository) == len("oci://") {
		errs = append(errs, fmt.Errorf("%s.chart.repository %q must be an oci:// reference", at, a.Chart.Repository))
	}
	if !semver.MatchString(a.Chart.Version) {
		errs = append(errs, fmt.Errorf("%s.chart.version %q is not a semantic version", at, a.Chart.Version))
	}
	if !digest.MatchString(a.Chart.Digest) {
		errs = append(errs, fmt.Errorf("%s.chart.digest %q is not a sha256 digest", at, a.Chart.Digest))
	}
	for _, img := range a.Images {
		if !image.MatchString(img) {
			errs = append(errs, fmt.Errorf("%s.images: %q must be registry/repository[:tag]@sha256:<digest>", at, img))
		}
	}
	for name, c := range a.Components {
		if !valuePath.MatchString(c.Path) {
			errs = append(errs, fmt.Errorf("%s.components.%s.path %q is not a dotted values path", at, name, c.Path))
		}
	}
	for i, p := range a.AllowedValues {
		if !valuePath.MatchString(p) {
			errs = append(errs, fmt.Errorf("%s.allowedValues[%d] %q is not a dotted values path", at, i, p))
		} else if seg := forbiddenValueSegment(p); seg != "" {
			errs = append(errs, fmt.Errorf("%s.allowedValues[%d] %q has the segment %q, which a user may never set "+
				"(ADR-0029)", at, i, p, seg))
		}
	}
	for i, c := range a.Capabilities {
		if !label.MatchString(c) {
			errs = append(errs, fmt.Errorf("%s.capabilities[%d] %q is not a lowercase name such as %s", at, i, c,
				CapabilityOpenSearchIndexPrefix))
		}
	}
	seen := map[string]bool{}
	for i, j := range a.Jobs {
		if !strings.HasPrefix(j.Template, "templates/") {
			errs = append(errs, fmt.Errorf("%s.jobs[%d].template %q must start with templates/", at, i, j.Template))
		}
		if seen[j.Template] {
			errs = append(errs, fmt.Errorf("%s.jobs[%d].template %q is listed twice", at, i, j.Template))
		}
		seen[j.Template] = true
		if j.Phase != PhasePre && j.Phase != PhasePost {
			errs = append(errs, fmt.Errorf("%s.jobs[%d].phase %q must be pre or post", at, i, j.Phase))
		}
	}
	return errs
}

// JobPhase returns the phase that the release gives to Jobs rendered from template.
func (a *App) JobPhase(template string) (Phase, bool) {
	for _, j := range a.Jobs {
		if j.Template == template {
			return j.Phase, true
		}
	}
	return "", false
}

// Segments of a value path that a release may never allow a user to set, anywhere in the path (ADR-0029, lsn-security):
// what runs (images, commands, environment, volumes, containers, security contexts, host namespaces), who it runs as
// (service accounts, RBAC), where it listens and who reaches it (ingress, routes, hosts, domains, TLS, network
// policies, annotations), the Secrets it reads, and where it runs (placement belongs to spec.components). A name ending
// in * is a prefix. The match ignores case.
var (
	forbiddenSegments = []string{"image", "repository", "tag", "digest", "registry", "command", "args", "env", "envfrom",
		"volumes", "volumemounts", "initcontainers", "sidecars", "extracontainers", "securitycontext",
		"podsecuritycontext", "hostnetwork", "hostpid", "hostipc", "rbac", "ingress", "route", "networkpolicy", "tls",
		"tolerations", "nodeselector", "affinity"}
	forbiddenSegmentPrefixes = []string{"extraenv", "extravolume", "serviceaccount", "existingsecret", "hostname", "domain"}
	// forbiddenSegmentParts are forbidden anywhere in a segment: podAnnotations, serviceAnnotations.
	forbiddenSegmentParts = []string{"annotations"}
)

// forbiddenValueSegment returns the first segment of a dotted value path that a release may not allow, or "".
func forbiddenValueSegment(path string) string {
	segments := strings.Split(path, ".")
	for i, seg := range segments {
		l := strings.ToLower(seg)
		if slices.Contains(forbiddenSegments, l) {
			return seg
		}
		for _, p := range forbiddenSegmentPrefixes {
			if strings.HasPrefix(l, p) {
				return seg
			}
		}
		for _, p := range forbiddenSegmentParts {
			if strings.Contains(l, p) {
				return seg
			}
		}
		// The client of an identity provider: its id and secret.
		if l == "oidc" && i+1 < len(segments) && strings.HasPrefix(strings.ToLower(segments[i+1]), "client") {
			return segments[i+1]
		}
	}
	return ""
}
