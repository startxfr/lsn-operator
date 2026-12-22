/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

const (
	// backupTimeout is how long a backup before an upgrade may take: past it, the upgrade
	// stops (ADR-0021).
	backupTimeout = 30 * time.Minute
	// backupMaxAge is how long a completed backup protects an upgrade that has not started:
	// after it, the Suite takes another one. A user who goes back to the old release and asks
	// for the new one weeks later must not move the apps on an old backup.
	backupMaxAge = 24 * time.Hour
	// backupPoll is how often a running backup is looked at.
	backupPoll = 15 * time.Second
	// labelUpgradeTo marks the backup taken before an upgrade with the release it protects.
	labelUpgradeTo = "lasuite.startx.fr/upgrade-to"
)

var nameUnsafe = regexp.MustCompile(`[^a-z0-9-]+`)

// preUpgradeBackupName is the CloudNativePG Backup that protects the upgrade to a release.
func preUpgradeBackupName(suite, target string) string {
	return infra.ShortName(suite, "pre-"+strings.Trim(nameUnsafe.ReplaceAllString(strings.ToLower(target), "-"), "-"), 63)
}

// backupBeforeUpgrade is the last step of the gate for an upgrade that the release allows
// (ADR-0021): when the PostgreSQL of the Suite is managed with backup settings, the apps move
// only after a backup of it has completed. While it runs, or when it failed, the Suite keeps
// the release it runs: ReleaseResolved says which, with UpgradeBackupPending or
// UpgradeBackupFailed. A failed backup, or one that does not end in 30 minutes, stops the
// upgrade until the user deletes it, which makes the Suite take another one. A backup that
// timed out and completes later lets the upgrade go on: it is a good backup. A completed backup
// protects an upgrade that has not started for 24 hours. Two releases whose names differ only
// by . and - (rc.1, rc-1) share a backup name; the case is not handled. Without backup
// settings, the upgrade goes on with a warning. It returns when to look again.
func (r *SuiteReconciler) backupBeforeUpgrade(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, from []string) time.Duration {
	target := suiteVersion(s)
	running := strings.Join(from, ", ")
	// start lets the apps move, and writes it down: from then on the Suite decides from the
	// record, not from the release of its apps, that the gate was passed (lsn-security C4).
	start := func(backup string) {
		if u := s.Status.Upgrade; u != nil && u.To == target {
			return
		}
		s.Status.Upgrade = &lasuitev1alpha1.SuiteUpgradeStatus{To: target, Backup: backup}
	}
	proceed := func(note string) time.Duration {
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved,
			fmt.Sprintf("suite release %s, upgrading from %s%s", target, running, note))
		return 0
	}
	hold := func(reason, message string, poll time.Duration) time.Duration {
		r.setRelease(s, false, reason, message)
		return poll
	}

	comp, needed := infra.Effective(sp.Spec.Components, s.Spec.Components)[lasuitev1alpha1.ComponentPostgreSQL],
		len(infra.Databases(r.infraApps(s, sp), nil)) > 0
	if !needed || !comp.Managed || comp.Backup == nil {
		if !needed {
			start("")
			return proceed("")
		}
		why := "the PostgreSQL of the Suite has no backup settings"
		if !comp.Managed {
			why = "the PostgreSQL is not managed by the operator"
		}
		start("")
		r.setRelease(s, true, lasuitev1alpha1.ReasonUpgradeWithoutBackup, fmt.Sprintf(
			"suite release %s, upgrading from %s without a backup of the databases: %s", target, running, why))
		return 0
	}
	if u := s.Status.Upgrade; u != nil && u.To == target {
		// The backup completed before the apps moved, and the Suite wrote it down: a deleted
		// Backup, or an app edited to the new release, changes nothing to an upgrade under way.
		return proceed("")
	}

	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(infra.CNPGCluster)
	err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: infra.ClusterName(s.Name)}, cluster)
	switch {
	case apierrors.IsNotFound(err):
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "waiting for the PostgreSQL cluster before the backup", backupPoll)
	case err != nil:
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "cannot read the PostgreSQL cluster: "+err.Error(), backupPoll)
	}
	if !archivesWAL(cluster) {
		why := "waiting for the PostgreSQL cluster to use the backup plugin before the backup"
		if r.Providers != nil {
			if missing, _ := r.Providers.Missing(ctx, platform.KindBackup, infra.ProviderBarmanCloud); missing != "" {
				why += ": " + missing
			}
		}
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, why, backupPoll)
	}
	if ok, why := infra.ClusterReady(cluster, nil); !ok {
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "waiting for the PostgreSQL cluster before the backup: "+why, backupPoll)
	}

	name := preUpgradeBackupName(s.Name, target)
	backup := &unstructured.Unstructured{}
	backup.SetGroupVersionKind(infra.CNPGBackup)
	err = r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name}, backup)
	if apierrors.IsNotFound(err) {
		labels := infra.Labels(s.Name)
		labels[labelUpgradeTo] = nameUnsafe.ReplaceAllString(strings.ToLower(target), "-")
		backup = infra.PreUpgradeBackup(s.Namespace, name, infra.ClusterName(s.Name), labels)
		if err := r.applyOwned(ctx, s, backup); err != nil {
			return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "cannot start the backup: "+err.Error(), backupPoll)
		}
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, fmt.Sprintf(
			"backing up the databases before upgrading to %s (Backup %s)", target, name), backupPoll)
	}
	if err != nil {
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "cannot read the backup: "+err.Error(), backupPoll)
	}

	if !metav1.IsControlledBy(backup, s) {
		// Not ours: it may be a backup of another upgrade or of a user, and is no proof.
		return hold(lasuitev1alpha1.ReasonUpgradeBackupFailed, fmt.Sprintf(
			"a Backup named %s exists that this Suite did not make: delete or rename it, and the Suite takes its own: "+
				"kubectl -n %s delete backups.postgresql.cnpg.io %s", name, s.Namespace, name), time.Minute)
	}
	phase, _, _ := unstructured.NestedString(backup.Object, "status", "phase")
	switch {
	case phase == "completed" && r.clock().Sub(backup.GetCreationTimestamp().Time) > backupMaxAge:
		if err := r.Delete(ctx, backup); err != nil && !apierrors.IsNotFound(err) {
			return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, "cannot replace the old backup: "+err.Error(), backupPoll)
		}
		return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, fmt.Sprintf(
			"the backup %s is older than %d hours: taking another one", name, int(backupMaxAge.Hours())), backupPoll)
	case phase == "completed":
		start(name)
		return proceed(", after the backup " + name)
	case phase == "failed":
		why, _, _ := unstructured.NestedString(backup.Object, "status", "error")
		return hold(lasuitev1alpha1.ReasonUpgradeBackupFailed, r.backupFailure(s, name, "failed: "+why), time.Minute)
	case r.clock().Sub(backup.GetCreationTimestamp().Time) > backupTimeout:
		return hold(lasuitev1alpha1.ReasonUpgradeBackupFailed, r.backupFailure(s, name,
			fmt.Sprintf("did not end in %d minutes", int(backupTimeout.Minutes()))), time.Minute)
	}
	return hold(lasuitev1alpha1.ReasonUpgradeBackupPending, fmt.Sprintf(
		"backing up the databases before upgrading to %s (Backup %s, phase %q)", target, name, phase), backupPoll)
}

// backupFailure says what to do about a backup that stopped the upgrade.
func (r *SuiteReconciler) backupFailure(s *lasuitev1alpha1.Suite, name, what string) string {
	return fmt.Sprintf("the backup %s before the upgrade to %s %s; the Suite keeps %s. The cause is usually only in the "+
		"log of the Barman Cloud plugin: kubectl -n %s logs -l %s=%s -c %s --tail=50. Fix it, then delete the backup "+
		"to take another one: kubectl -n %s delete backups.postgresql.cnpg.io %s",
		name, suiteVersion(s), what, s.Status.Version, s.Namespace, cnpgClusterLabel, infra.ClusterName(s.Name),
		barmanSidecar, s.Namespace, name)
}

const (
	// cnpgClusterLabel is the label that CloudNativePG puts on the pods of a cluster.
	cnpgClusterLabel = "cnpg.io/cluster"
	// barmanSidecar is the container of the Barman Cloud plugin in each pod of the cluster: the error of a
	// backup that the Backup object reports ("exit status 1") has its cause in its log.
	barmanSidecar = "plugin-barman-cloud"
)

// archivesWAL tells whether a cluster uses the Barman Cloud plugin.
func archivesWAL(cluster *unstructured.Unstructured) bool {
	plugins, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "plugins")
	for _, p := range plugins {
		if m, ok := p.(map[string]any); ok && m["name"] == infra.BarmanPlugin {
			return true
		}
	}
	return false
}

// clock is the time of the reconciler, replaced in tests.
func (r *SuiteReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}
