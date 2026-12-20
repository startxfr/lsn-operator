/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	conn "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// scannerConsumers are the apps that send their uploads to the file scanner (ADR-0018).
var scannerConsumers = []string{release.AppDocs, release.AppDrive}

// enabledConsumers are the apps of a Suite that would send their uploads to its scanner.
func enabledConsumers(s *lasuitev1alpha1.Suite) []string {
	var out []string
	for _, app := range scannerConsumers {
		if consumerSettings(s, app) != nil {
			out = append(out, app)
		}
	}
	return out
}

func consumerSettings(s *lasuitev1alpha1.Suite, app string) *lasuitev1alpha1.SuiteApp {
	switch app {
	case release.AppDocs:
		return enabledApp(s.Spec.Apps.Docs)
	case release.AppDrive:
		return enabledApp(s.Spec.Apps.Drive)
	}
	return nil
}

// writeFileScannerSecrets writes what the file scanner of a Suite and its consumers need
// (ADR-0018), and returns the consumers whose apps Secret points to the scanner:
//   - the keys Secret, with the seeds generated once and never rotated silently;
//   - the apps Secret of the scanner: its signing key, the public keys of the consumers,
//     and the hosts that it may fetch from and call back;
//   - the apps Secret of each consumer, once the FileScanner is Available. A consumer
//     that switched keeps its Secret while the scanner is enabled, so that a scanner
//     that rolls does not send the apps back to the Dummy backend.
//
// When the scanner is disabled, the apps Secrets go and the apps return to the Dummy
// backend; the keys Secret stays for when it comes back.
func (r *SuiteReconciler) writeFileScannerSecrets(ctx context.Context, s *lasuitev1alpha1.Suite) (map[string]bool, error) {
	scanning := map[string]bool{}
	scannerApps := infra.SecretName(s.Name, release.AppFileScanner, connectionApps)
	if enabledApp(s.Spec.Apps.FileScanner) == nil {
		for _, name := range []string{scannerApps, infra.SecretName(s.Name, release.AppDocs, connectionApps),
			infra.SecretName(s.Name, release.AppDrive, connectionApps)} {
			if err := r.deleteSecret(ctx, s, name); err != nil {
				return nil, err
			}
		}
		return scanning, nil
	}

	consumers := enabledConsumers(s)
	keys, err := r.fileScannerKeys(ctx, s, consumers)
	if err != nil {
		return nil, err
	}
	seeds := map[string]string{}
	for _, app := range consumers {
		seeds[app] = string(keys[filescanner.AppKey(app)])
	}
	issuerKeys, err := filescanner.IssuerKeys(seeds)
	if err != nil {
		return nil, err
	}
	s3Hosts, err := r.objectStorageHosts(ctx, s, consumers)
	if err != nil {
		return nil, err
	}
	ssrf := make([]string, 0, len(consumers)+len(s3Hosts))
	for _, app := range consumers {
		u, _ := url.Parse(conn.BackendURL(app, s.Namespace))
		ssrf = append(ssrf, u.Hostname())
	}
	ssrf = append(ssrf, s3Hosts...)
	if err := r.applyOwned(ctx, s, r.connectionSecret(s, scannerApps, map[string][]byte{
		filescanner.KeySigningKey:       keys[filescanner.KeysSigningKey],
		filescanner.KeySigningKID:       keys[filescanner.KeysSigningKID],
		filescanner.KeyIssuerKeys:       []byte(issuerKeys),
		filescanner.KeyAllowedURLHosts:  []byte(strings.Join(s3Hosts, ",")),
		filescanner.KeySSRFAllowedHosts: []byte(strings.Join(ssrf, ",")),
	})); err != nil {
		return nil, fmt.Errorf("apply Secret %s: %w", scannerApps, err)
	}

	available, err := r.fileScannerAvailable(ctx, s)
	if err != nil {
		return nil, err
	}
	for _, app := range scannerConsumers {
		name := infra.SecretName(s.Name, app, connectionApps)
		if !slices.Contains(consumers, app) {
			if err := r.deleteSecret(ctx, s, name); err != nil {
				return nil, err
			}
			continue
		}
		if !available {
			err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name}, &corev1.Secret{})
			if apierrors.IsNotFound(err) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		// The app resource is named after the app, which is also the chart full name:
		// its backend Service is <app>-backend.
		if err := r.applyOwned(ctx, s, r.connectionSecret(s, name, map[string][]byte{
			conn.KeyFileScannerURL:        []byte(filescanner.ServiceURL(release.AppFileScanner, s.Namespace)),
			conn.KeyFileScannerIssuer:     []byte(app),
			conn.KeyFileScannerPrivateKey: keys[filescanner.AppKey(app)],
			conn.KeyFileScannerWebhookURL: []byte(conn.BackendURL(app, s.Namespace)),
		})); err != nil {
			return nil, fmt.Errorf("apply Secret %s: %w", name, err)
		}
		scanning[app] = true
	}
	return scanning, nil
}

// fileScannerKeys reads the keys Secret of a Suite, generates the keys it lacks for the
// scanner and the consumers, and returns its data. An existing key is never replaced.
func (r *SuiteReconciler) fileScannerKeys(ctx context.Context, s *lasuitev1alpha1.Suite,
	consumers []string) (map[string][]byte, error) {
	name := filescanner.KeysSecretName(s.Name)
	// Only the keys of a Secret that the Suite controls: keys that someone else wrote would let them sign verdicts. A Secret that
	// a Suite of this name released with Retain gets new keys.
	current, released, err := r.ownSecret(ctx, s, name)
	if err != nil {
		return nil, err
	}
	data := map[string][]byte{}
	if current != nil && !released {
		for k, v := range current.Data {
			data[k] = v
		}
	}
	missing := released
	generate := func(key string, gen func() (string, error)) error {
		if len(data[key]) > 0 {
			return nil
		}
		v, err := gen()
		if err != nil {
			return err
		}
		data[key], missing = []byte(v), true
		return nil
	}
	if err := generate(filescanner.KeysSigningKey, filescanner.NewSeed); err != nil {
		return nil, err
	}
	if err := generate(filescanner.KeysSigningKID, filescanner.NewKID); err != nil {
		return nil, err
	}
	for _, app := range consumers {
		if err := generate(filescanner.AppKey(app), filescanner.NewSeed); err != nil {
			return nil, err
		}
	}
	if missing {
		if err := r.applyOwned(ctx, s, r.connectionSecret(s, name, data)); err != nil {
			return nil, fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}
	return data, nil
}

// objectStorageHosts are the S3 hosts of the consumers, from their connection Secrets:
// the hosts of the presigned URLs that the scanner fetches. A Secret not written yet is
// skipped; the next reconcile adds its host.
func (r *SuiteReconciler) objectStorageHosts(ctx context.Context, s *lasuitev1alpha1.Suite,
	consumers []string) ([]string, error) {
	var hosts []string
	for _, app := range consumers {
		secret := &corev1.Secret{}
		name := infra.SecretName(s.Name, app, infra.ConnectionObjectStorage)
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name}, secret)
		if apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if !metav1.IsControlledBy(secret, s) {
			// A host that someone else wrote is not one that the scanner may fetch from.
			continue
		}
		u, err := url.Parse(string(secret.Data[conn.KeyEndpoint]))
		if err != nil || u.Hostname() == "" {
			continue
		}
		if !slices.Contains(hosts, u.Hostname()) {
			hosts = append(hosts, u.Hostname())
		}
	}
	return hosts, nil
}

// fileScannerAvailable tells whether the FileScanner of a Suite is Available for its
// current spec.
func (r *SuiteReconciler) fileScannerAvailable(ctx context.Context, s *lasuitev1alpha1.Suite) (bool, error) {
	f := &lasuitev1alpha1.FileScanner{}
	err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: release.AppFileScanner}, f)
	if apierrors.IsNotFound(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return metav1.IsControlledBy(f, s) && f.Status.ObservedGeneration == f.Generation &&
		meta.IsStatusConditionTrue(f.Status.Conditions, lasuitev1alpha1.ConditionAvailable), nil
}

// connectionSecret is a Secret of the Suite with the given data.
func (r *SuiteReconciler) connectionSecret(s *lasuitev1alpha1.Suite, name string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		TypeMeta:   secretTypeMeta,
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: name, Labels: infra.Labels(s.Name)},
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}

// deleteSecret deletes a Secret, if there is one.
func (r *SuiteReconciler) deleteSecret(ctx context.Context, s *lasuitev1alpha1.Suite, name string) error {
	return r.deleteOwnSecret(ctx, s, name)
}
