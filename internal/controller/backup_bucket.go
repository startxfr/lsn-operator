/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// backupPlace is where the object store of a database writes its backups, and why.
type backupPlace struct {
	// suffix is added to the destination path of the settings: empty for a bucket of its own, or the old path of a database that
	// backed up under a prefix before v0.11 and keeps doing so until its backups are moved.
	suffix string
	// legacy is true when the backups are under a prefix of a bucket (ADR-0024, amendment of 2026-12-13).
	legacy bool
	// keep is true when the object store that runs is left exactly as it is: the settings cannot be read, and a database that runs is
	// never moved or broken by that.
	keep bool
	// ignored is set with keep when the settings cannot be read: it says why, for the condition BackupSettingsKept, since an edit
	// that is not applied must not pass for one that is.
	ignored string
	// unverified is true with keep when the key of a database that runs, and whose destination did not change, does not open the
	// bucket now (or was not asked yet): the object store is left as it is and the condition BackupKeyUnverified says so, since
	// an advisory check must not stop a database that backs up.
	unverified bool
	// retry is when to look again, when something waits for it: the rest of the floor of the questions to the service, or the time
	// before a key that did not open its bucket is asked again.
	retry time.Duration
	// refusal says why the settings cannot be used.
	refusal string
	// unreachable is true when the refusal is that the key does not open the bucket (reason BackupBucketUnreachable).
	unreachable bool
	// pending is true when the key is not there yet, and nothing is decided about the bucket.
	pending bool
	// record is what the operator writes in the status once it has applied the object store.
	record lasuitev1alpha1.BackupRecord
}

// placeInput is what placeBackup decides from.
type placeInput struct {
	Owner client.Object
	// StoreNamespace and StoreName are the object store that Owner makes.
	StoreNamespace, StoreName string
	// Record is what the status of the owner says about the object store that the operator made, nil if it made none yet.
	Record *lasuitev1alpha1.BackupRecord
	Backup lasuitev1alpha1.DatabaseBackup
	// LegacySuffix is what v0.10 added to the destination of the settings.
	LegacySuffix string
	// SecretVersion is the version of the Secret of the key, empty while the Secret or its keys are not there.
	SecretVersion string
	// Reach asks the service whether the key opens a bucket.
	Reach reachFunc
}

// placeBackup decides where the backups of a database go (D5, ADR-0024): a bucket of its own, with nothing added to the destination,
// and a key that opens it. Nothing is said about who else uses a bucket: what keeps a team out of the bucket of another is the key,
// which the cluster admin limits to one bucket, not a rule of the operator.
//
// A database that already backs up under a prefix keeps it, and says so, while its settings still give that destination: the status
// of the owner records it (the operator wrote it when it made the object store), and a database that predates v0.11 has the object
// store itself, which carries the old path. A database that runs is never moved or broken by this: settings that cannot be read leave
// the object store as it is, and a lost object store is made again from the record, never from the cluster alone. The key is checked
// when the database is new, and when its destination, its endpoint or the version of its Secret changes, and at no other time.
func placeBackup(ctx context.Context, rd client.Reader, in placeInput) (backupPlace, error) {
	want, parseErr := infra.BackupSettingsLocation(in.Backup)
	mine, err := ownStore(ctx, rd, in.Owner, in.StoreNamespace, in.StoreName)
	if err != nil {
		return backupPlace{}, err
	}
	applied := appliedLocation(in.Record, mine)
	if parseErr != nil {
		if applied != nil {
			return backupPlace{keep: true, ignored: fmt.Sprintf("backup: %v", parseErr),
				legacy: applied.Path != "" && in.LegacySuffix != "" && strings.HasSuffix(applied.Path, in.LegacySuffix)}, nil
		}
		return backupPlace{refusal: fmt.Sprintf("backup: %v", parseErr)}, nil
	}
	// Under a prefix since before v0.11, and the settings still give that destination.
	if in.LegacySuffix != "" && applied != nil && applied.SameBucket(want) && applied.Path == strings.Trim(want.Path+"/"+in.LegacySuffix, "/") &&
		(in.Record == nil || in.Record.Prefixed) {
		return backupPlace{suffix: in.LegacySuffix, legacy: true, record: lasuitev1alpha1.BackupRecord{
			DestinationPath: infra.BackupDestination(in.Backup, in.LegacySuffix), EndpointURL: in.Backup.EndpointURL, Prefixed: true}}, nil
	}
	if want.Path != "" {
		return backupPlace{refusal: fmt.Sprintf("backup: destinationPath %q has a path: the backups of a database go to a bucket "+
			"of their own, name only the bucket (s3://%s)", in.Backup.DestinationPath, want.Bucket)}, nil
	}
	record := lasuitev1alpha1.BackupRecord{DestinationPath: infra.BackupDestination(in.Backup, ""), EndpointURL: in.Backup.EndpointURL,
		SecretVersion: in.SecretVersion}
	// The bucket was opened by this key at this destination: nothing is asked again.
	if r := in.Record; r != nil && !r.Prefixed && in.SecretVersion != "" && r.SecretVersion == in.SecretVersion {
		if was, err := infra.ParseBackupLocation(r.DestinationPath, r.EndpointURL); err == nil && was == want {
			return backupPlace{record: record}, nil
		}
	}
	if in.SecretVersion == "" {
		return backupPlace{pending: true}, nil
	}
	got, wait, err := in.Reach(ctx, want)
	switch {
	case err != nil:
		return backupPlace{}, err
	case got == reachOK:
		return backupPlace{record: record}, nil
	}
	// A database that runs, whose destination and endpoint are the ones that its key opened, is never stopped by a key that does not
	// open it now (the Secret was rotated, or written to): the object store is left as it is, the record keeps the version that was
	// opened so that the question is asked again, and the condition says it.
	retry := time.Duration(0)
	if got == reachLater {
		retry = wait + time.Second
	}
	if r := in.Record; r != nil && !r.Prefixed && r.SecretVersion != "" {
		if was, err := infra.ParseBackupLocation(r.DestinationPath, r.EndpointURL); err == nil && was == want {
			if retry == 0 {
				retry = unverifiedRecheck
			}
			return backupPlace{keep: true, unverified: true, retry: retry}, nil
		}
	}
	return backupPlace{unreachable: true, retry: retry, refusal: "backup: the bucket cannot be reached with the key of credentialsSecretRef: " +
		"make the bucket and a key that lists it first, on a service that the platform allows (allowedS3Endpoints)"}, nil
}

// unverifiedRecheck is when a key that does not open the bucket of a database that runs is asked again at the latest.
const unverifiedRecheck = 5 * time.Minute

// appliedLocation is where the backups of the database go now: what the operator recorded when it made the object store or, for a
// database that predates the record, the object store that it made.
func appliedLocation(record *lasuitev1alpha1.BackupRecord, mine *unstructured.Unstructured) *infra.BackupLocation {
	if record != nil {
		if loc, err := infra.ParseBackupLocation(record.DestinationPath, record.EndpointURL); err == nil {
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
	return infra.ParseBackupLocation(dest, endpoint)
}

// backupPrefixMessage is the message of the condition BackupBucketShared.
const backupPrefixMessage = "the backups of the database are under a prefix of a bucket, and the key of the database can list every " +
	"object name in the bucket: move them to a bucket of their own (the migration is in the user guide, upgrading, backups of the databases)"

// backupKeyUnverifiedMessage is the message of the condition BackupKeyUnverified.
const backupKeyUnverifiedMessage = "the key of credentialsSecretRef does not open the bucket of the backups (or was not asked yet): the " +
	"database keeps backing up as it did, and the key is asked again; give it a key that lists the bucket"

// setBackupConditions says, in Warning conditions that change neither Available nor Ready, how the backups of a database are placed:
// under a prefix, with a key that does not open the bucket, or with settings that were not applied. They go when they are not true.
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
	warn(lasuitev1alpha1.ConditionBackupKeyUnverified, lasuitev1alpha1.ReasonBackupKeyUnverified, backupKeyUnverifiedMessage, p.unverified)
	warn(lasuitev1alpha1.ConditionBackupSettingsKept, lasuitev1alpha1.ReasonBackupSettingsKept,
		"the backup settings were not applied, and the last ones are kept: "+p.ignored, p.ignored != "")
}

// removeBackupConditions removes the warnings of setBackupConditions: the operator makes no backup of this database.
func removeBackupConditions(conditions *[]metav1.Condition) {
	setBackupConditions(conditions, 0, backupPlace{})
}
