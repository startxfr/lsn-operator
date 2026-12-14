/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	applypkg "github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// backupPlace is where the object store of a database writes its backups, and why.
type backupPlace struct {
	// suffix is added to the destination path of the settings: empty for a bucket of its own, or the old path of a database that
	// backed up under a prefix before v0.11 and keeps doing so until its backups are moved.
	suffix string
	// legacy is true when the backups are under a prefix of a bucket (ADR-0024, amendment of 2026-12-13). A refusal keeps it: what the
	// conditions say is what is applied, not what was asked.
	legacy bool
	// keep is true when the object store that runs is left exactly as it is: the settings cannot be read, or the key or the endpoint of
	// a database that runs is not what the platform wants now, and a database that runs is never moved or broken by that.
	keep bool
	// restore, with keep, is the settings to make the object store again from when it is lost: the record of the operator, never the
	// settings of the team. Without it the cluster would archive its WAL to an object store that is not there, and its disk would fill.
	restore *lasuitev1alpha1.DatabaseBackup
	// restoreBlocked says why a lost object store cannot be made again from its record, when it cannot.
	restoreBlocked string
	// running is true when the database runs (a record and a cluster of ours): the settings that are written now do not touch it, and a
	// pass that refuses them leaves what it said about its key.
	running bool
	// ignored is set with keep when the settings cannot be read: it says why, for the condition BackupSettingsKept, since an edit
	// that is not applied must not pass for one that is.
	ignored string
	// warning, with keep, is why a database that runs is left as it is: its key does not open the bucket now or was not asked yet, or
	// the platform no longer allows its endpoint. An advisory check must not stop a database that backs up.
	warning backupWarning
	// retry is when to look again, when something waits for it: the rest of the floor of the questions to the service, or the time
	// before a key that did not open its bucket is asked again.
	retry time.Duration
	// refusal says why the settings cannot be used.
	refusal string
	// unreachable is true when the refusal is that the key does not open the bucket (reason BackupBucketUnreachable).
	unreachable bool
	// waiting is set when nothing is decided yet because the service was asked a moment ago with another version of the Secret, or
	// no time was left to ask: it is not a refusal, and it says when it is asked again (retry).
	waiting string
	// pending is true when the key is not there yet, and nothing is decided about the bucket.
	pending bool
	// record is what the operator writes in the status once it has applied the object store.
	record lasuitev1alpha1.BackupRecord
}

// backupWarning is why a database that runs is left as it is.
type backupWarning int

const (
	// warnNone: nothing to say.
	warnNone backupWarning = iota
	// warnKey: the key of credentialsSecretRef does not open the bucket now, or was not asked yet.
	warnKey
	// warnEndpoint: the platform lists the S3 services that its Suites may use, and this endpoint is not one of them any more.
	warnEndpoint
)

// placeInput is what placeBackup decides from.
type placeInput struct {
	Owner client.Object
	// StoreNamespace and StoreName are the object store that Owner makes, ClusterName the CloudNativePG cluster of the database, in the
	// same namespace.
	StoreNamespace, StoreName, ClusterName string
	// Record is what the status of the owner says about the object store that the operator made, nil if it made none yet.
	Record *lasuitev1alpha1.BackupRecord
	Backup lasuitev1alpha1.DatabaseBackup
	// LegacySuffix is what v0.10 added to the destination of the settings.
	LegacySuffix string
	// SecretVersion is the version of the Secret of the key, empty while the Secret or its keys are not there.
	SecretVersion string
	// Allowed, when it is not nil, says which services the platform lets a database write to: the others get no request at all.
	Allowed func(infra.BackupLocation) bool
	// Reach asks the service whether the key opens a bucket.
	Reach reachFunc
}

// placeBackup decides where the backups of a database go (D5, ADR-0024): a bucket of its own, with nothing added to the destination,
// and a key that opens it. Nothing is said about who else uses a bucket: what keeps a team out of the bucket of another is the key,
// which the cluster admin limits to one bucket, not a rule of the operator.
//
// A database that already backs up under a prefix keeps it, and says so, while its settings still give that destination: the status
// of the owner records it (the operator wrote it when it made the object store), and a database that predates v0.11 has the object
// store itself, which carries the old path.
//
// A database that runs is one that has a record, or an object store of its own, and a cluster. It is never moved or broken by this:
// settings that cannot be read, a key that does not open the bucket now, an endpoint that the platform no longer lists, all leave the
// object store as it is, with a warning that says why; and a lost object store is made again from the record, never from the settings
// of the team. What is already applied is read without the rule on the name of a bucket, which came later. The key is checked when the
// database is new, and when its destination, its endpoint or the version of its Secret changes, and at no other time.
func placeBackup(ctx context.Context, rd client.Reader, in placeInput) (backupPlace, error) {
	mine, err := ownStore(ctx, rd, in.Owner, in.StoreNamespace, in.StoreName)
	if err != nil {
		return backupPlace{}, err
	}
	applied := appliedLocation(in.Record, mine)
	want, parseErr := settingsLocation(in.Backup, applied, appliedDestination(in.Record, mine))
	legacyApplied := applied != nil && in.LegacySuffix != "" && applied.Path != "" && strings.HasSuffix(applied.Path, in.LegacySuffix) &&
		(in.Record == nil || in.Record.Prefixed)
	if parseErr != nil {
		if applied != nil {
			// The settings cannot be read: what runs is left as it is, and made again from the record if it was lost, under the same
			// conditions as for any other settings (the database must run: a record, a cluster of ours).
			running, err := runningRecord(ctx, rd, in, mine, legacyApplied)
			if err != nil {
				return backupPlace{}, err
			}
			p := backupPlace{keep: true, ignored: fmt.Sprintf("backup: %v", parseErr), legacy: legacyApplied}
			p.restore, p.restoreBlocked = restoreSettings(in, mine, running)
			p.running = running != nil
			if running != nil && in.Allowed != nil && !in.Allowed(*applied) {
				p.warning = warnEndpoint
			}
			return p, nil
		}
		return backupPlace{refusal: fmt.Sprintf("backup: %v", parseErr)}, nil
	}
	// Under a prefix since before v0.11, and the settings still give that destination.
	if in.LegacySuffix != "" && applied != nil && applied.SameBucket(want) && applied.Path == strings.Trim(want.Path+"/"+in.LegacySuffix, "/") &&
		(in.Record == nil || in.Record.Prefixed) {
		return backupPlace{suffix: in.LegacySuffix, legacy: true, record: lasuitev1alpha1.BackupRecord{
			DestinationPath: infra.BackupDestination(in.Backup, in.LegacySuffix), EndpointURL: in.Backup.EndpointURL, Prefixed: true,
			CredentialsSecretName: in.Backup.CredentialsSecretRef.Name, RetentionPolicy: in.Backup.RetentionPolicy,
			ClusterUID: recordedUID(in.Record)}}, nil
	}
	return placeOwnBucket(ctx, rd, in, ownBucket{mine: mine, want: want, legacyApplied: legacyApplied})
}

// ownBucket is what placeBackup knows when the settings give a bucket of its own.
type ownBucket struct {
	// mine is the object store that the operator made, nil if none.
	mine *unstructured.Unstructured
	// want is the location that the settings give.
	want infra.BackupLocation
	// legacyApplied is true when what is applied is under a prefix.
	legacyApplied bool
}

// placeOwnBucket decides for a destination that names a bucket and nothing else: whether the database runs with it, whether the
// platform allows its endpoint, and whether its key opens it.
func placeOwnBucket(ctx context.Context, rd client.Reader, in placeInput, o ownBucket) (backupPlace, error) {
	want, legacyApplied := o.want, o.legacyApplied
	record := lasuitev1alpha1.BackupRecord{DestinationPath: infra.BackupDestination(in.Backup, ""), EndpointURL: in.Backup.EndpointURL,
		SecretVersion: in.SecretVersion, CredentialsSecretName: in.Backup.CredentialsSecretRef.Name, RetentionPolicy: in.Backup.RetentionPolicy}

	// The database runs, with the destination and the endpoint that are applied, when it has a record or an object store of its own and
	// a cluster: the record alone is no proof (the cluster may be gone), and an object store alone is (a status that was lost).
	effective, uid, err := runningCluster(ctx, rd, in, o.mine, legacyApplied)
	if err != nil {
		return backupPlace{}, err
	}
	// An identity that was recorded is never replaced by none: a pass that finds no cluster does not make the next one believe any.
	if record.ClusterUID = uid; uid == "" && in.Record != nil {
		record.ClusterUID = in.Record.ClusterUID
	}
	unchanged := effective != nil && sameSettings(effective, want, in.Backup.EndpointURL)
	// A database that runs gets its object store back from its record, whatever is decided about the settings that are written now,
	// and a refusal of the new settings leaves what was said about its key.
	restore, blocked := restoreSettings(in, o.mine, effective)
	running := func(p backupPlace) backupPlace {
		p.restore, p.restoreBlocked, p.running = restore, blocked, effective != nil
		return p
	}

	if want.Path != "" {
		return running(backupPlace{legacy: legacyApplied, refusal: fmt.Sprintf("backup: destinationPath %q has a path: the backups of a "+
			"database go to a bucket of their own, name only the bucket (s3://%s)", infra.Shorten(in.Backup.DestinationPath, 128), want.Bucket)}), nil
	}

	if in.Allowed != nil && !in.Allowed(want) {
		if unchanged {
			return running(backupPlace{keep: true, warning: warnEndpoint, retry: unverifiedRecheck}), nil
		}
		return running(backupPlace{legacy: legacyApplied, unreachable: true, refusal: unreachableRefusal}), nil
	}
	// The bucket was opened by this key at this destination and this endpoint: nothing is asked again.
	if unchanged && in.SecretVersion != "" && effective.SecretVersion == in.SecretVersion {
		return backupPlace{record: record}, nil
	}
	if in.SecretVersion == "" {
		return running(backupPlace{pending: true, legacy: legacyApplied}), nil
	}
	got, wait, err := in.Reach(ctx, want)
	switch {
	case err != nil:
		return backupPlace{}, err
	case got == reachOK:
		return backupPlace{record: record}, nil
	}
	retry := time.Duration(0)
	if got == reachLater {
		retry = wait + time.Second
	}
	// A database that runs is never stopped by a key that does not open the bucket now (the Secret was rotated, or written to): the
	// object store is left as it is, the record keeps the version that was opened so that the question is asked again, and the
	// condition says it.
	if unchanged {
		if retry == 0 {
			retry = unverifiedRecheck
		}
		return running(backupPlace{keep: true, warning: warnKey, retry: retry}), nil
	}
	if got == reachLater {
		return running(backupPlace{legacy: legacyApplied, retry: retry, waiting: "backup: the bucket was asked about a moment ago with " +
			"another version of the credentials Secret, or the operator has no time to ask now: it is asked again in a moment"}), nil
	}
	return running(backupPlace{legacy: legacyApplied, unreachable: true, refusal: unreachableRefusal}), nil
}

// unverifiedRecheck is when a key that does not open the bucket of a database that runs is asked again at the latest.
const unverifiedRecheck = 5 * time.Minute

// unreachableRefusal is the one text of every refusal that comes from the key, the endpoint or the service, whatever the cause: it tells
// a team nothing about what the operator can reach.
const unreachableRefusal = "backup: the bucket cannot be reached with the key of credentialsSecretRef: make the bucket and a key that " +
	"lists it first, on a service that the platform allows (allowedS3Endpoints)"

// settingsLocation reads the settings of a team. What a team writes now is held to the rules of the name of a bucket, except a
// bucket that is the one that is applied already.
func settingsLocation(b lasuitev1alpha1.DatabaseBackup, applied *infra.BackupLocation, appliedRaw string) (infra.BackupLocation, error) {
	want, err := infra.BackupSettingsLocation(b)
	if err == nil || applied == nil {
		return want, err
	}
	// The bucket that is applied is read as it was written, and nothing else is: the name of a bucket that is written another way (an
	// upper-case letter) is two names for the service and the plugin, and the rule that refuses it holds.
	if rawBucket(b.DestinationPath) != rawBucket(appliedRaw) {
		return want, err
	}
	if loose, looseErr := infra.ParseAppliedLocation(b.DestinationPath, b.EndpointURL); looseErr == nil && applied.SameBucket(loose) {
		return loose, nil
	}
	return want, err
}

// rawBucket is the bucket of a destination as it is written.
func rawBucket(destination string) string {
	rest, _ := strings.CutPrefix(strings.TrimSpace(destination), "s3://")
	bucket, _, _ := strings.Cut(rest, "/")
	return strings.TrimSpace(bucket)
}

// appliedDestination is the destination that is applied, as it is written: the record, or the object store.
func appliedDestination(record *lasuitev1alpha1.BackupRecord, mine *unstructured.Unstructured) string {
	if record != nil {
		return record.DestinationPath
	}
	if mine != nil {
		dest, _, _ := unstructured.NestedString(mine.Object, "spec", "configuration", "destinationPath")
		return dest
	}
	return ""
}

// runningRecord is what the operator knows of the object store that is applied, for a database that runs: its record, or, when the
// status was lost, what its object store says. It is nil for a database that is new, or whose cluster is not there, or that backs up
// under a prefix.
func runningRecord(ctx context.Context, rd client.Reader, in placeInput, mine *unstructured.Unstructured,
	legacyApplied bool) (*lasuitev1alpha1.BackupRecord, error) {
	record, _, err := runningCluster(ctx, rd, in, mine, legacyApplied)
	return record, err
}

// runningCluster is runningRecord with the identity of the cluster of ours that is there, which is empty when there is none (or when
// it is not ours): a pass that finds the database new or changed records it. A record that holds an identity is the proof that the
// cluster is the one that the operator made: Kubernetes does not authorize the references to an owner, so a team that can write
// clusters can make one that says that the Suite controls it, and cannot make one that has the identity that was recorded.
func runningCluster(ctx context.Context, rd client.Reader, in placeInput, mine *unstructured.Unstructured,
	legacyApplied bool) (*lasuitev1alpha1.BackupRecord, string, error) {
	record := in.Record
	if record == nil && mine != nil && !legacyApplied {
		dest, _, _ := unstructured.NestedString(mine.Object, "spec", "configuration", "destinationPath")
		endpoint, _, _ := unstructured.NestedString(mine.Object, "spec", "configuration", "endpointURL")
		record = &lasuitev1alpha1.BackupRecord{DestinationPath: dest, EndpointURL: endpoint}
	}
	if record == nil || record.Prefixed || in.ClusterName == "" {
		return nil, "", nil
	}
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(infra.CNPGCluster)
	switch err := rd.Get(ctx, client.ObjectKey{Namespace: in.StoreNamespace, Name: in.ClusterName}, cluster); {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return nil, "", nil
	case err != nil:
		return nil, "", fmt.Errorf("read the cluster of the database: %w", err)
	case in.Owner != nil && !metav1.IsControlledBy(cluster, in.Owner):
		// A cluster of that name that a team made (it can write them) is not the database that the operator made: it proves nothing.
		return nil, "", nil
	}
	uid := string(cluster.GetUID())
	if record.ClusterUID != "" && record.ClusterUID != uid {
		// Made again, by a team or by anyone: not the database that the operator made. It is a new database, asked as such.
		return nil, uid, nil
	}
	return record, uid, nil
}

// The first pass of v0.11 cannot tell a cluster that the operator made under v0.10 (no identity is recorded yet) from one that a team made
// first and gave a forged controller reference: a reference to the owner is all that there is to go by. It is trusted once, here, and the
// identity that it has is recorded, so that no later pass trusts the reference again. That is the accepted residual of the upgrade.
//
// recordedUID is the identity that a record holds, empty for none.
func recordedUID(record *lasuitev1alpha1.BackupRecord) string {
	if record == nil {
		return ""
	}
	return record.ClusterUID
}

// stampClusterUID gives the record of the backups that has no identity of its cluster the one that the operator recorded for the database,
// at once, whatever is decided about the backups. It does nothing when the record has one, or when no identity is recorded yet.
func stampClusterUID(record *lasuitev1alpha1.BackupRecord, database *lasuitev1alpha1.DatabaseClusterRecord) {
	if record != nil && record.ClusterUID == "" && database != nil {
		record.ClusterUID = database.UID
	}
}

// databaseClusterStep says what the operator may do with the cluster of its database, and records the identity of the one that it
// trusts once. The verdict comes before anything is decided about the backups, so that no pass leaves a record without the identity.
func databaseClusterStep(ctx context.Context, rd client.Reader, c client.Client, owner client.Object, want *unstructured.Unstructured,
	record **lasuitev1alpha1.DatabaseClusterRecord) (clusterState, error) {
	state, uid, err := clusterVerdict(ctx, rd, owner, want, *record)
	if err != nil {
		return 0, err
	}
	if state == clusterTrustedOnce {
		*record = &lasuitev1alpha1.DatabaseClusterRecord{}
		if err := recordDatabaseCluster(ctx, c, owner, *record, uid); err != nil {
			return 0, err
		}
	}
	return state, nil
}

// foreignClusterText is what an owner says of a cluster of its database's name that it did not make. The operator never deletes it. Two ways
// out are for whoever can write clusters in the namespace and, for the adoption, the status of the owner, which is the cluster admin's: the
// cluster is made the owner's (an operator-made cluster whose owner was deleted and made again is this case, and holds data), or it is
// removed once nothing in it is wanted, with the data kept if there is any.
func foreignClusterText(name, namespace, owner, rename string) string {
	return "a CloudNativePG cluster of the name " + name + " is in the namespace and " + owner + " did not make it: the operator does not take over a " +
		"cluster that it did not make, and never deletes one. If it is the cluster of this database that was made by the operator before its " +
		"owner was deleted and made again, the cluster admin adopts it by recording its identity (kubectl -n " + namespace + " patch <the " +
		"resource of the owner> --subresource=status --type=merge -p '{\"status\":{\"databaseCluster\":{\"uid\":\"<metadata.uid of the cluster>\"}}}'); " +
		"otherwise, once its data is saved if it holds any, whoever can delete clusters in the namespace removes it (kubectl -n " + namespace +
		" delete clusters.postgresql.cnpg.io " + name + "), or " + rename
}

// createCluster makes the cluster of a database, controlled by its owner, and gives its identity: a cluster that appeared since the verdict
// (a team made it in between) makes the create fail, and is foreign, where an apply would have patched it and taken it over. The fields of
// a create belong to the manager of an update, which an apply could never remove a field from, so the caller applies the cluster at once
// (it does at every pass) and this forgets the manager of the update, to leave the fields to the apply.
func createCluster(ctx context.Context, c client.Client, scheme *runtime.Scheme, owner client.Object,
	desired *unstructured.Unstructured, apply func(context.Context) error) (uid string, created bool, err error) {
	obj := desired.DeepCopy()
	if err := controllerutil.SetControllerReference(owner, obj, scheme); err != nil {
		return "", false, err
	}
	switch err := c.Create(ctx, obj, client.FieldOwner(applypkg.FieldOwner)); {
	case apierrors.IsAlreadyExists(err):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	if err := apply(ctx); err != nil {
		return "", false, err
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		return "", false, err
	}
	kept := make([]metav1.ManagedFieldsEntry, 0, len(obj.GetManagedFields()))
	for _, e := range obj.GetManagedFields() {
		if e.Manager == applypkg.FieldOwner && e.Operation == metav1.ManagedFieldsOperationUpdate {
			continue
		}
		kept = append(kept, e)
	}
	if len(kept) > 0 && len(kept) < len(obj.GetManagedFields()) {
		patch, err := json.Marshal([]map[string]any{{"op": "replace", "path": "/metadata/managedFields", "value": kept}})
		if err != nil {
			return "", false, err
		}
		if err := c.Patch(ctx, obj, client.RawPatch(types.JSONPatchType, patch)); err != nil {
			return "", false, fmt.Errorf("give the fields of the cluster to the apply: %w", err)
		}
	}
	return string(obj.GetUID()), true, nil
}

// recordNewCluster records the identity of the cluster that the operator has just made.
func recordNewCluster(ctx context.Context, c client.Client, owner client.Object, record **lasuitev1alpha1.DatabaseClusterRecord, uid string) error {
	if *record == nil {
		*record = &lasuitev1alpha1.DatabaseClusterRecord{}
	}
	return recordDatabaseCluster(ctx, c, owner, *record, uid)
}

// errUnmarked is what a write of the status says when it would persist the first conditions of an owner without the record of its database
// cluster: an owner with conditions and no record is taken for one that upgrades from v0.10, whose cluster is trusted once, so a new owner
// must never be left in that state by a write of the status. Every pass that sets a condition has set the record first, and the one write
// of the status carries both; this refuses the write that would not.
var errUnmarked = errors.New("internal error: the first conditions of an owner are never written without the record of its database cluster")

func unmarked(before []metav1.Condition, after []metav1.Condition, record *lasuitev1alpha1.DatabaseClusterRecord) bool {
	return len(before) == 0 && len(after) > 0 && record == nil
}

// markNewOwner records that the owner is new: it has no condition yet, so that nothing of it was ever made and the operator has seen no
// cluster of its that it could take for its own. An owner that upgrades from v0.10 has conditions and no record, and is decided on its
// first cluster (see clusterVerdict). The record is written with the status of the pass, whichever way the pass ends.
func markNewOwner(record **lasuitev1alpha1.DatabaseClusterRecord, conditions []metav1.Condition) {
	if *record == nil && len(conditions) == 0 {
		*record = &lasuitev1alpha1.DatabaseClusterRecord{}
	}
}

// clusterVerdict says what the operator may do with the cluster of the name of want, from the record that it holds of the cluster that it
// made. A team can write clusters, and an owner that a team can read can have its identity forged into a cluster's controller reference, so
// a reference proves nothing:
//   - there is none: the operator makes it, and records its identity;
//   - the record holds an identity: the cluster is the operator's if it has it, and foreign otherwise;
//   - the record exists with no identity (an owner that was new when the operator first saw it): any cluster is foreign, whatever it says;
//   - there is no record (an owner that upgrades from v0.10, whose clusters carry no identity): the cluster that the owner controls is
//     trusted once, and its identity is recorded.
//
// The identity is recorded by the caller, at once.
func clusterVerdict(ctx context.Context, rd client.Reader, owner client.Object, want *unstructured.Unstructured,
	record *lasuitev1alpha1.DatabaseClusterRecord) (verdict clusterState, uid string, err error) {
	have := &unstructured.Unstructured{}
	have.SetGroupVersionKind(want.GroupVersionKind())
	switch err := rd.Get(ctx, client.ObjectKeyFromObject(want), have); {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return clusterNew, "", nil
	case err != nil:
		return 0, "", fmt.Errorf("read the cluster of the database: %w", err)
	}
	uid = string(have.GetUID())
	switch {
	case record != nil && record.UID != "":
		if record.UID == uid {
			return clusterOurs, uid, nil
		}
		return clusterForeign, "", nil
	case record != nil:
		return clusterForeign, "", nil
	case metav1.IsControlledBy(have, owner):
		return clusterTrustedOnce, uid, nil
	}
	return clusterForeign, "", nil
}

// clusterState is what clusterVerdict says.
type clusterState int

const (
	clusterNew clusterState = iota + 1
	clusterOurs
	clusterTrustedOnce
	clusterForeign
)

// recordDatabaseCluster keeps the identity of the cluster that the operator made, in the status of the owner, at once: a merge patch of that
// field alone, which a conflict with the rest of the status cannot lose, since the cluster that is made and not recorded would be foreign to
// the next pass.
func recordDatabaseCluster(ctx context.Context, c client.Client, owner client.Object, status *lasuitev1alpha1.DatabaseClusterRecord, uid string) error {
	status.UID = uid
	patch := []byte(fmt.Sprintf(`{"status":{"databaseCluster":{"uid":%q}}}`, uid))
	stored := owner.DeepCopyObject().(client.Object)
	if err := c.Status().Patch(ctx, stored, client.RawPatch(types.MergePatchType, patch)); err != nil {
		return fmt.Errorf("record the identity of the cluster of the database: %w", err)
	}
	owner.SetResourceVersion(stored.GetResourceVersion())
	return nil
}

// sameSettings tells whether a record is the destination and the endpoint that the settings give: the bucket and the endpoint, as the
// service sees them, and the endpoint as it is written, since two regions of AWS are one place for the names of the buckets and two
// places for a request.
func sameSettings(r *lasuitev1alpha1.BackupRecord, want infra.BackupLocation, endpointURL string) bool {
	was, err := infra.ParseAppliedLocation(r.DestinationPath, r.EndpointURL)
	return err == nil && was == want && infra.EndpointKey(r.EndpointURL) == infra.EndpointKey(endpointURL)
}

// restoreSettings is what a lost object store of a database that runs is made again from: the record of the operator, with the Secret
// and the retention that it recorded, never the settings of the team. A record that predates the name of the Secret is trusted with
// the Secret of the settings only while that Secret is at the version that opened the bucket; otherwise nothing is made, and it says why.
func restoreSettings(in placeInput, mine *unstructured.Unstructured, running *lasuitev1alpha1.BackupRecord) (*lasuitev1alpha1.DatabaseBackup, string) {
	if mine != nil || running == nil || in.Record == nil {
		return nil, ""
	}
	rec := in.Record
	if rec.ClusterUID == "" {
		// The record does not hold the identity of the cluster yet (the operator writes it at the first pass after an upgrade): nothing
		// is made again from a record that cannot tell the cluster that it was made for from one that a team made.
		return nil, "the operator has not recorded the identity of the cluster of the database yet: it does so at the next pass, and the " +
			"object store is made again then"
	}
	b := in.Backup
	b.DestinationPath, b.EndpointURL = rec.DestinationPath, rec.EndpointURL
	switch {
	case rec.CredentialsSecretName != "":
		b.CredentialsSecretRef.Name, b.RetentionPolicy = rec.CredentialsSecretName, rec.RetentionPolicy
	case in.SecretVersion != "" && in.SecretVersion == rec.SecretVersion:
		// The Secret of the settings is the one that opened the bucket, unchanged.
	default:
		return nil, "it cannot be made again from the record, which does not name the Secret that opened the bucket: the cluster admin can create " +
			"it again (the destination and the credentials that were in use are in the status of this resource), or credentialsSecretRef can be " +
			"given a key that opens the bucket, and the operator makes it again"
	}
	return &b, ""
}

// appliedLocation is where the backups of the database go now: what the operator recorded when it made the object store or, for a
// database that predates the record, the object store that it made. It is read as it was applied, without the rule on the name of
// a bucket.
func appliedLocation(record *lasuitev1alpha1.BackupRecord, mine *unstructured.Unstructured) *infra.BackupLocation {
	if record != nil {
		if loc, err := infra.ParseAppliedLocation(record.DestinationPath, record.EndpointURL); err == nil {
			return &loc
		}
	}
	if mine != nil {
		if loc, err := storeLocation(mine); err == nil {
			return &loc
		}
	}
	return nil
}

// ownStore reads the object store that owner made, or nil: one that someone else made under the same name is not ours.
func ownStore(ctx context.Context, rd client.Reader, owner client.Object, namespace, name string) (*unstructured.Unstructured, error) {
	store := &unstructured.Unstructured{}
	store.SetGroupVersionKind(infra.BarmanObjectStore)
	err := rd.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, store)
	switch {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the object store of the backups: %w", err)
	case !metav1.IsControlledBy(store, owner):
		return nil, nil
	}
	return store, nil
}

// storeLocation is where an object store writes.
func storeLocation(store *unstructured.Unstructured) (infra.BackupLocation, error) {
	dest, _, _ := unstructured.NestedString(store.Object, "spec", "configuration", "destinationPath")
	endpoint, _, _ := unstructured.NestedString(store.Object, "spec", "configuration", "endpointURL")
	return infra.ParseAppliedLocation(dest, endpoint)
}

// backupPrefixMessage is the message of the condition BackupBucketShared.
const backupPrefixMessage = "the backups of the database are under a prefix of a bucket, and the key of the database can list every " +
	"object name in the bucket: move them to a bucket of their own (the migration is in the user guide, upgrading, backups of the databases)"

// The messages of the warnings about the placement of the backups.
const (
	backupKeyUnverifiedMessage = "the key of credentialsSecretRef does not open the bucket of the backups (or was not asked yet): the " +
		"object store of the backups is left as it is, and the key is asked again; give it a key that lists the bucket"
	backupEndpointNotAllowedMessage = "the platform no longer lists the S3 service of the backups (allowedS3Endpoints): the object " +
		"store of the backups is left as it is; list the service again, or move the backups to a service that is listed"
)

// setBackupConditions says, in Warning conditions that change neither Available nor Ready, how the backups of a database are placed:
// under a prefix, with a key that does not open the bucket or an endpoint that is no longer listed, or with settings that were not
// applied. They go when they are not true. A pass that leaves the object store as it is because the settings cannot be read, or that
// decides nothing yet, says nothing about the key: the warning of the last pass stays.
func setBackupConditions(conditions *[]metav1.Condition, generation int64, p backupPlace) {
	warn := func(conditionType, reason, message string, on bool) {
		if !on {
			meta.RemoveStatusCondition(conditions, conditionType)
			return
		}
		meta.SetStatusCondition(conditions, metav1.Condition{Type: conditionType, Status: metav1.ConditionTrue, Reason: reason,
			ObservedGeneration: generation, Message: message})
	}
	warn(lasuitev1alpha1.ConditionBackupBucketShared, lasuitev1alpha1.ReasonBackupPrefix, backupPrefixMessage, p.legacy)
	if (!p.keep || p.ignored == "") && !p.pending && p.waiting == "" && (p.refusal == "" || !p.running) {
		switch p.warning {
		case warnNone, warnKey:
			warn(lasuitev1alpha1.ConditionBackupKeyUnverified, lasuitev1alpha1.ReasonBackupKeyUnverified, backupKeyUnverifiedMessage,
				p.warning == warnKey)
		case warnEndpoint:
			warn(lasuitev1alpha1.ConditionBackupKeyUnverified, lasuitev1alpha1.ReasonBackupEndpointNotAllowed,
				backupEndpointNotAllowedMessage, true)
		}
	}
	warn(lasuitev1alpha1.ConditionBackupStoreLost, lasuitev1alpha1.ReasonBackupStoreNotRestored, "the object store of the backups is gone, and "+
		p.restoreBlocked, p.restoreBlocked != "")
	warn(lasuitev1alpha1.ConditionBackupSettingsKept, lasuitev1alpha1.ReasonBackupSettingsKept,
		"the backup settings were not applied, and the last ones are kept: "+p.ignored, p.ignored != "")
}

// removeBackupConditions removes the warnings of setBackupConditions: the operator makes no backup of this database.
func removeBackupConditions(conditions *[]metav1.Condition) {
	setBackupConditions(conditions, 0, backupPlace{})
}
