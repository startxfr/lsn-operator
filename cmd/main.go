/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"github.com/sigstore/sigstore-go/pkg/root"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/controller"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/release/trustedroot"
	"github.com/startxfr/lsn-operator/internal/version"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(lasuitev1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2, allowPlainHTTP, enableGrist bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&allowPlainHTTP, "allow-plain-http-registries", envBool("LSN_ALLOW_PLAIN_HTTP_REGISTRIES"),
		"Allow a release source with plainHTTP, a registry without TLS. For a local test registry only: "+
			"anyone on the path to such a registry can change the charts that the operator applies. "+
			"The variable LSN_ALLOW_PLAIN_HTTP_REGISTRIES sets the default, for an operator that OLM runs.")
	var allowedRepositories string
	flag.StringVar(&allowedRepositories, "allowed-release-repositories", envOr("LSN_ALLOWED_RELEASE_REPOSITORIES", ""),
		"Release repositories, comma separated, that an app without a Suite may name besides the default one. The release "+
			"of such an app has no platform to say where it comes from; a Suite uses the repository of its platform.")
	var signatureMode, signerIdentity, signerIssuer, trustedRootPath string
	flag.StringVar(&signatureMode, "release-signature", envOr("LSN_RELEASE_SIGNATURE", string(release.SignatureEnforce)),
		"What to do with a suite release whose signature cannot be verified: enforce (it is refused), warn (it is "+
			"used and says it is not verified) or off. The signer is the release workflow on main.")
	flag.StringVar(&signerIdentity, "release-signer-identity",
		envOr("LSN_RELEASE_SIGNER_IDENTITY", release.DefaultSignerIdentity),
		"The exact identity of the certificate that signs the suite releases. No pattern is accepted.")
	flag.StringVar(&signerIssuer, "release-signer-issuer",
		envOr("LSN_RELEASE_SIGNER_ISSUER", release.DefaultSignerIssuer),
		"The exact issuer of the certificate that signs the suite releases.")
	flag.StringVar(&trustedRootPath, "sigstore-trusted-root", envOr("LSN_SIGSTORE_TRUSTED_ROOT", ""),
		"A trusted_root.json of a Sigstore instance that replaces the public-good one embedded in the operator: "+
			"for a private instance, or when the embedded root is too old to verify new signatures.")
	flag.BoolVar(&enableGrist, "enable-grist", false,
		"Run the Grist app. Off until its NetworkPolicies and the release gate of WP-0014 are met: "+
			"a Suite that enables Grist is told so and creates no Grist, and a Grist resource is refused "+
			"(it may still get a realm, for the identity of a Suite that signs users in through Grist alone).")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	// Production logger: JSON, info level. --zap-devel gives the development one, for local runs.
	opts := zap.Options{
		Development: false,
	}
	var cacheDir string
	flag.StringVar(&cacheDir, "cache-dir", filepath.Join(os.TempDir(), "lsn-operator"),
		"Directory that caches the charts pulled from the suite releases, by digest.")
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if allowPlainHTTP {
		setupLog.Info("WARNING: suite releases may be read from a registry without TLS " +
			"(--allow-plain-http-registries): anyone on the path to such a registry can change the charts " +
			"that the operator applies. For a local test registry only")
	}
	fetcher, err := newFetcher(signatureMode, signerIdentity, signerIssuer, trustedRootPath)
	if err != nil {
		setupLog.Error(err, "release signature setup")
		os.Exit(1)
	}
	fetch := fetcher.Fetch
	if !allowPlainHTTP {
		fetch = release.RefusePlainHTTP(fetcher.Fetch)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Create watchers for metrics and webhooks certificates
	var metricsCertWatcher, webhookCertWatcher *certwatcher.CertWatcher

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		var err error
		webhookCertWatcher, err = certwatcher.New(
			filepath.Join(webhookCertPath, webhookCertName),
			filepath.Join(webhookCertPath, webhookCertKey),
		)
		if err != nil {
			setupLog.Error(err, "Failed to initialize webhook certificate watcher")
			os.Exit(1)
		}

		webhookTLSOpts = append(webhookTLSOpts, func(config *tls.Config) {
			config.GetCertificate = webhookCertWatcher.GetCertificate
		})
	}

	webhookServer := webhook.NewServer(webhook.Options{
		TLSOpts: webhookTLSOpts,
	})

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		var err error
		metricsCertWatcher, err = certwatcher.New(
			filepath.Join(metricsCertPath, metricsCertName),
			filepath.Join(metricsCertPath, metricsCertKey),
		)
		if err != nil {
			setupLog.Error(err, "to initialize metrics certificate watcher", "error", err)
			os.Exit(1)
		}

		metricsServerOptions.TLSOpts = append(metricsServerOptions.TLSOpts, func(config *tls.Config) {
			config.GetCertificate = metricsCertWatcher.GetCertificate
		})
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "2360727b.startx.fr",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	discoveryClient, err := discovery.NewDiscoveryClientForConfig(mgr.GetConfig())
	if err != nil {
		setupLog.Error(err, "unable to create the discovery client")
		os.Exit(1)
	}
	// Served APIs, for the capabilities of the renders and the provider checks: cached,
	// refreshed hourly and when a provider CustomResourceDefinition changes.
	cachedDiscovery := memory.NewMemCacheClient(discoveryClient)
	go func() {
		for range time.Tick(time.Hour) {
			cachedDiscovery.Invalidate()
		}
	}()
	// The provider CRDs are read from the cache of the controllers' CRD watch.
	// The OLM objects are read without cache: the operator does not watch them.
	providers := platform.DiscoveryProviders{Discovery: cachedDiscovery, CRDs: mgr.GetClient(), OLM: mgr.GetAPIReader()}
	allowed := splitList(allowedRepositories)
	enrolment := access.New(mgr.GetClient(), operatorNamespace(),
		envOr("POD_SERVICE_ACCOUNT", "lsn-operator-controller-manager"))
	if err := (&controller.SuitePlatformReconciler{
		Access:    enrolment,
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		Detector:  platform.DiscoveryDetector{Discovery: discoveryClient},
		Providers: providers,
		Recorder:  mgr.GetEventRecorder("lsn-operator"),
		Identity:  providers,
		APIReader: mgr.GetAPIReader(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "SuitePlatform")
		os.Exit(1)
	}
	if err := (&controller.DocsReconciler{
		Access:                     enrolment,
		AllowedReleaseRepositories: allowed,
		Client:                     mgr.GetClient(),
		APIReader:                  mgr.GetAPIReader(),
		Scheme:                     mgr.GetScheme(),
		Discovery:                  cachedDiscovery,
		Detector:                   platform.DiscoveryDetector{Discovery: discoveryClient},
		Fetch:                      fetch,
		Charts:                     &chart.Puller{CacheDir: cacheDir},
		Recorder:                   mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Docs")
		os.Exit(1)
	}
	if err := (&controller.DriveReconciler{
		Access:                     enrolment,
		AllowedReleaseRepositories: allowed,
		Client:                     mgr.GetClient(),
		APIReader:                  mgr.GetAPIReader(),
		Scheme:                     mgr.GetScheme(),
		Discovery:                  cachedDiscovery,
		Detector:                   platform.DiscoveryDetector{Discovery: discoveryClient},
		Fetch:                      fetch,
		Charts:                     &chart.Puller{CacheDir: cacheDir},
		Recorder:                   mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Drive")
		os.Exit(1)
	}
	if err := (&controller.GristReconciler{
		Enabled:                    enableGrist,
		Access:                     enrolment,
		AllowedReleaseRepositories: allowed,
		Client:                     mgr.GetClient(),
		APIReader:                  mgr.GetAPIReader(),
		Scheme:                     mgr.GetScheme(),
		Discovery:                  cachedDiscovery,
		Detector:                   platform.DiscoveryDetector{Discovery: discoveryClient},
		Fetch:                      fetch,
		Charts:                     &chart.Puller{CacheDir: cacheDir},
		Recorder:                   mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Grist")
		os.Exit(1)
	}
	if err := (&controller.MessagesReconciler{
		Access:                     enrolment,
		AllowedReleaseRepositories: allowed,
		Client:                     mgr.GetClient(),
		APIReader:                  mgr.GetAPIReader(),
		Scheme:                     mgr.GetScheme(),
		Discovery:                  cachedDiscovery,
		Detector:                   platform.DiscoveryDetector{Discovery: discoveryClient},
		Fetch:                      fetch,
		Charts:                     &chart.Puller{CacheDir: cacheDir},
		Recorder:                   mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Messages")
		os.Exit(1)
	}
	if err := (&controller.FileScannerReconciler{
		Access:                     enrolment,
		AllowedReleaseRepositories: allowed,
		Client:                     mgr.GetClient(),
		APIReader:                  mgr.GetAPIReader(),
		Scheme:                     mgr.GetScheme(),
		Discovery:                  cachedDiscovery,
		Detector:                   platform.DiscoveryDetector{Discovery: discoveryClient},
		Fetch:                      fetch,
		Charts:                     &chart.Puller{CacheDir: cacheDir},
		Recorder:                   mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "FileScanner")
		os.Exit(1)
	}
	if err := (&controller.SuiteReconciler{
		EnableGrist: enableGrist,
		Access:      enrolment,
		Client:      mgr.GetClient(),
		APIReader:   mgr.GetAPIReader(),
		Scheme:      mgr.GetScheme(),
		Providers:   providers,
		Fetch:       fetch,
		Recorder:    mgr.GetEventRecorder("lsn-operator"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "Suite")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if metricsCertWatcher != nil {
		setupLog.Info("Adding metrics certificate watcher to manager")
		if err := mgr.Add(metricsCertWatcher); err != nil {
			setupLog.Error(err, "unable to add metrics certificate watcher to manager")
			os.Exit(1)
		}
	}

	if webhookCertWatcher != nil {
		setupLog.Info("Adding webhook certificate watcher to manager")
		if err := mgr.Add(webhookCertWatcher); err != nil {
			setupLog.Error(err, "unable to add webhook certificate watcher to manager")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager", "version", version.Version)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// envOr is the value of an environment variable, or def. The flags of the release signature can be set
// from the environment because under OLM the arguments of the operator cannot be changed, and the
// Subscription can set variables.
func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envBool is the value of an environment variable read as a boolean: false when it is unset, empty or not a boolean.
func envBool(name string) bool {
	v, err := strconv.ParseBool(os.Getenv(name))
	return err == nil && v
}

// newFetcher makes the fetcher of suite releases that checks their signature (ADR-0027).
func newFetcher(mode, identity, issuer, trustedRootPath string) (*release.Fetcher, error) {
	m, err := release.ParseSignatureMode(mode)
	if err != nil {
		return nil, err
	}
	if m == release.SignatureOff {
		setupLog.Info("the signature of the suite releases is NOT checked (--release-signature=off)")
		return &release.Fetcher{Mode: m}, nil
	}
	rootJSON, source := trustedroot.JSON(), "embedded"
	if trustedRootPath != "" {
		if rootJSON, err = os.ReadFile(trustedRootPath); err != nil {
			return nil, fmt.Errorf("read the trusted root: %w", err)
		}
		source = trustedRootPath
	} else if date, err := trustedroot.Date(); err == nil && time.Since(date) > trustedroot.MaxAge {
		setupLog.Info("the embedded trusted root is old: upgrade the operator, or give a newer one with "+
			"--sigstore-trusted-root, before Sigstore rotates its keys", "date", date.Format("2006-01-02"))
	}
	trusted, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return nil, fmt.Errorf("the trusted root: %w", err)
	}
	v, err := release.NewSignatureVerifier(trusted, identity, issuer)
	if err != nil {
		return nil, err
	}
	setupLog.Info("the signature of the suite releases is checked", "mode", string(m), "signer", identity,
		"issuer", issuer, "trustedRoot", source)
	return &release.Fetcher{Mode: m, Verifier: v}, nil
}

// operatorNamespace is the namespace of the operator, for the message that tells the cluster admin which ServiceAccount
// to bind: the variable POD_NAMESPACE, or the namespace that Kubernetes mounts in the pod.
func operatorNamespace() string {
	if ns := os.Getenv("POD_NAMESPACE"); ns != "" {
		return ns
	}
	if raw, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace"); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return "lsn-operator-system"
}

// splitList reads a comma separated list, without the empty items.
func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
