/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// store is an object store of the Barman Cloud plugin, as the operator or a person makes it.
func store(namespace, name, destination string, owner *lasuitev1alpha1.Suite) *unstructured.Unstructured {
	u := infra.BackupObjectStore(namespace, "c", nil, lasuitev1alpha1.DatabaseBackup{DestinationPath: destination}, "")
	u.SetName(name)
	if owner != nil {
		yes := true
		u.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: owner.Name, UID: owner.UID, Controller: &yes}})
	}
	return u
}

// TestWhereTheBackupsGo checks D5 (ADR-0024, amendment of 2026-12-13): a bucket of its own with nothing added to it, a key that opens
// it when the database is new or its destination, endpoint or Secret changes and never otherwise, and a database that backs up under a
// prefix, or that runs, never moved or broken. Nothing is said about who else uses a bucket: the key is what keeps a team out.
func TestWhereTheBackupsGo(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mine := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "acme-ns", UID: "acme-uid"}}
	theirs := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "other-ns", UID: "other-uid"}}
	storeName := infra.BackupStoreName(infra.ClusterName("acme"))
	settings := func(dest, endpoint string) lasuitev1alpha1.DatabaseBackup {
		return lasuitev1alpha1.DatabaseBackup{DestinationPath: dest, EndpointURL: endpoint,
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "team-secret"}, RetentionPolicy: "7d"}
	}
	const prefixed = "acme-ns/acme"
	for _, tc := range []struct {
		name    string
		backup  lasuitev1alpha1.DatabaseBackup
		objects []client.Object
		record  *lasuitev1alpha1.BackupRecord
		version string        // the version of the Secret of the key; "" while it is not there
		answer  reach         // what the service says
		wait    time.Duration // for reachLater, what is left of the floor
		deny    bool          // the platform does not list the service
		want    placeWant
	}{
		{name: "a new bucket is opened with the key, and recorded", backup: settings("s3://acme-backups", ""), version: "7", answer: reachOK,
			want: placeWant{asks: 1, record: "s3://acme-backups"}},
		{name: "the slash of a bucket does not matter", backup: settings("s3://acme-backups/", ""), version: "7", answer: reachOK,
			want: placeWant{asks: 1, record: "s3://acme-backups"}},
		{name: "a bucket with an upper-case letter is refused: the service and the plugin would read two names", backup: settings("s3://Acme-Backups", ""),
			version: "7", answer: reachOK, want: placeWant{refusal: "lower case"}},
		{name: "a path is refused for a new database", backup: settings("s3://shared/acme", ""), version: "7", answer: reachOK,
			want: placeWant{refusal: `destinationPath "s3://shared/acme" has a path`}},
		{name: "a cluster that has no record and no object store is a new database: a path is refused (nobody holds a bucket by it)",
			backup: settings("s3://victim/x", ""), version: "7", answer: reachOK, objects: []client.Object{cluster(mine)},
			want: placeWant{refusal: "has a path"}},
		{name: "a destination that is not S3 is refused", backup: settings("gs://x", ""), version: "7", answer: reachOK,
			want: placeWant{refusal: "does not start with s3://"}},
		{name: "a key that does not open the bucket is refused with words that tell nothing", backup: settings("s3://shared", ""),
			version: "7", answer: reachNo, want: placeWant{asks: 1, refusal: "cannot be reached with the key", unreachable: true}},
		{name: "a key that is not there yet decides nothing, and the service is not asked", backup: settings("s3://shared", ""),
			want: placeWant{pending: true}},
		{name: "another database in the same bucket is nothing to the operator: the key decides", backup: settings("s3://shared", ""),
			version: "7", answer: reachOK, objects: []client.Object{store("other-ns", "other-postgresql-backup", "s3://shared", theirs)},
			want: placeWant{asks: 1, record: "s3://shared"}},

		{name: "a database that predates the record keeps the prefix that v0.10 added, with no question",
			backup: settings("s3://shared/lab/", ""), answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    placeWant{suffix: prefixed, legacy: true, record: "s3://shared/lab/acme-ns/acme"}},
		{name: "a bare bucket that v0.10 completed keeps the completed path", backup: settings("s3://shared", ""), answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/acme-ns/acme", mine)},
			want:    placeWant{suffix: prefixed, legacy: true, record: "s3://shared/acme-ns/acme"}},
		{name: "the record keeps a lost object store at the old path", backup: settings("s3://shared/lab", ""), answer: reachNo,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared/lab/acme-ns/acme", Prefixed: true},
			want:   placeWant{suffix: prefixed, legacy: true, record: "s3://shared/lab/acme-ns/acme"}},
		{name: "a cluster alone does not make a database legacy (M1)", backup: settings("s3://victim/x", ""), version: "7", answer: reachOK,
			objects: []client.Object{cluster(mine)}, want: placeWant{refusal: "has a path"}},
		{name: "an object store that the Suite does not control is not the record of the Suite", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", nil)}, want: placeWant{refusal: "has a path"}},
		{name: "a record that says own bucket does not make a prefixed settings legacy", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want: placeWant{refusal: "has a path"}},
		{name: "a record that says own bucket is believed over the path of an object store", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared/lab/acme-ns/acme", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want: placeWant{refusal: "has a path"}},
		{name: "a legacy database whose destination is edited is a new destination, asked and not a prefix",
			backup: settings("s3://elsewhere", ""), version: "7", answer: reachOK,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    placeWant{asks: 1, record: "s3://elsewhere"}},
		{name: "a legacy database moved to a bucket that its key does not open is refused, and nothing is applied",
			backup: settings("s3://elsewhere", ""), version: "7", answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, legacy: true}},

		{name: "settings that do not parse leave the object store that runs as it is (S2)", backup: settings("shared", ""),
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/acme-ns/acme", mine)}, want: placeWant{keep: true, legacy: true, ignored: true}},
		{name: "settings that do not parse leave a recorded database as it is, and its lost object store is made again from the record",
			backup: settings("shared", ""), objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{keep: true, ignored: true, restore: "s3://shared", running: true}},
		{name: "settings that do not parse are refused for a new database", backup: settings("shared", ""),
			want: placeWant{refusal: "does not start with s3://"}},

		{name: "a bucket that was opened by this key is not asked again, though the service would refuse now",
			backup: settings("s3://shared", ""), version: "7", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{record: "s3://shared"}},
		{name: "an edit of the Secret asks again", backup: settings("s3://shared", ""), version: "8", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, record: "s3://shared"}},
		{name: "another endpoint asks again", backup: settings("s3://shared", "https://s3.example.com"), version: "7", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, record: "s3://shared"}},
		{name: "another bucket asks again", backup: settings("s3://other", ""), version: "7", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, record: "s3://other"}},

		// A database that runs is never stopped by a check that is only advisory (S2).
		{name: "a running database whose Secret was rotated to a key that does not open the bucket keeps its object store (S2), made again from the record if it is lost (SF2)",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, restore: "s3://shared", running: true}},
		{name: "a running database whose key was asked a moment ago keeps its object store, and asks again after the floor (S1)",
			backup: settings("s3://shared", ""), version: "8", answer: reachLater, wait: 20 * time.Second,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{asks: 1, keep: true, warning: warnKey, retry: 21 * time.Second, noVersion: true, restore: "s3://shared", running: true}},
		{name: "a new database whose key was asked a moment ago with another version waits, with its own text, and asks again (SF4)",
			backup: settings("s3://shared", ""), version: "8", answer: reachLater, wait: 20 * time.Second,
			want: placeWant{asks: 1, waiting: true, retry: 21 * time.Second, noVersion: true}},
		{name: "a running database moved to a bucket that its key does not open is refused: only the same destination is kept, and a lost store comes back",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		{name: "a running database moved to another endpoint that its key does not open is refused",
			backup: settings("s3://shared", "https://s3.example.com"), version: "8", answer: reachNo,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		{name: "settings that cannot be read leave the database as it is, and say that the edit was not applied (S3)",
			backup: settings("shared", ""), objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{keep: true, ignored: true, restore: "s3://shared", running: true}},
		{name: "an endpoint that is not a URL on a running database is not applied either (S3)", backup: settings("s3://shared", "not a url"),
			objects: []client.Object{cluster(mine)}, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want: placeWant{keep: true, ignored: true, restore: "s3://shared", running: true}},

		// What is already applied is read as it was applied, whatever the name of its bucket (SF1, B).
		{name: "a v0.10 prefix on a bucket with an underscore is kept, with no warning", backup: settings("s3://legacy_bucket/lab", ""),
			objects: []client.Object{store("acme-ns", storeName, "s3://legacy_bucket/lab/acme-ns/acme", mine)},
			want:    placeWant{suffix: prefixed, legacy: true, record: "s3://legacy_bucket/lab/acme-ns/acme"}},
		{name: "a record on a bucket of 200 characters is kept as it is when the key is the same",
			backup: settings("s3://"+strings.Repeat("b", 200), ""), version: "7", answer: reachNo,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://" + strings.Repeat("b", 200), SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{record: "s3://" + strings.Repeat("b", 200)}},
		{name: "a record on a bucket that the rule of the name refuses is kept when its Secret is rotated, with the warning of the key",
			backup: settings("s3://acme_backups", ""), version: "8", answer: reachNo,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://acme_backups", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, restore: "s3://acme_backups", running: true}},
		{name: "a bucket that the rule refuses is refused to a new database, though its name is near that of a running one",
			backup: settings("s3://acme_other", ""), version: "8", answer: reachOK,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://acme_backups", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{keep: true, ignored: true, restore: "s3://acme_backups", running: true}},

		// The record is no proof that a database runs, nor is its absence a proof that it does not (SF1 of lsn-security).
		{name: "a record whose cluster is gone is a new database: it is asked", backup: settings("s3://shared", ""), version: "7", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"}, want: placeWant{asks: 1, record: "s3://shared"}},
		{name: "a record whose cluster is gone is a new database: a key that does not open the bucket is refused, not kept",
			backup: settings("s3://shared", ""), version: "7", answer: reachNo,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true}},
		{name: "a status that was lost: the object store and the cluster say that it runs, and a key that does not open the bucket is kept",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo,
			objects: []client.Object{cluster(mine), store("acme-ns", storeName, "s3://shared", mine)},
			want:    placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, running: true}},

		// The platform lists the S3 services of its Suites (decided by the user, 2026-12-13).
		{name: "a running database whose service is no longer listed is kept, with its own reason, and not asked", backup: settings("s3://shared", ""),
			version: "7", answer: reachNo, deny: true, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{keep: true, warning: warnEndpoint, retry: unverifiedRecheck, restore: "s3://shared", running: true}},
		{name: "a new database whose service is not listed is refused with the same words, and not asked", backup: settings("s3://shared", ""),
			version: "7", answer: reachOK, deny: true, want: placeWant{refusal: "cannot be reached with the key", unreachable: true}},
		{name: "a record that moves from one region of AWS to another is asked, and refused when the key does not open it (SF3 of lsn-security)",
			backup: settings("s3://shared", "https://s3.us-west-2.amazonaws.com"), version: "7", answer: reachNo,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", EndpointURL: "https://s3.eu-west-3.amazonaws.com", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		{name: "the same region of AWS, written another way, is not asked again", backup: settings("s3://shared", "https://S3.EU-West-3.amazonaws.com/"),
			version: "7", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", EndpointURL: "https://s3.eu-west-3.amazonaws.com", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{record: "s3://shared"}},

		// A lost object store of a running database is made again from the record, with the Secret that was checked (B3, I2, I3 of lsn-security).
		{name: "a record that predates the name of the Secret is trusted with the Secret of the settings while it is at the version that opened the bucket",
			backup: settings("s3://shared", ""), version: "7", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   placeWant{record: "s3://shared"}},
		{name: "a record that predates the name of the Secret, whose Secret changed, does not make the lost object store again, and says so",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, blocked: true, running: true}},
		{name: "a running database moved to a bucket that its key does not open is refused, and its lost object store is made again from the record",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		{name: "a running database whose new bucket waits for its floor has its lost object store made again from the record",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachLater, wait: 20 * time.Second, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, waiting: true, retry: 21 * time.Second, noVersion: true, restore: "s3://shared", running: true}},
		{name: "settings that cannot be read do not make a lost object store again for a cluster that is gone (I3)", backup: settings("shared", ""),
			deny: true, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1"},
			want: placeWant{keep: true, ignored: true}},
		{name: "settings that cannot be read, on an endpoint that is no longer listed, say so (I3)", backup: settings("shared", ""), deny: true,
			objects: []client.Object{cluster(mine)},
			record:  &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want:    placeWant{keep: true, ignored: true, warning: warnEndpoint, restore: "s3://shared", running: true}},
		{name: "a lost object store comes back at the endpoint of the record, not the one that is written now (I4)",
			backup: settings("s3://shared", "https://s3.example.test"), version: "8", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", EndpointURL: "https://s3.eu-west-3.amazonaws.com", SecretVersion: "7",
				CredentialsSecretName: "opened-secret", ClusterUID: "uid-1", RetentionPolicy: "30d"},
			want: placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		// A team can write clusters (the roles of CloudNativePG are in admin and edit): one that it made is no proof that a database runs.
		{name: "a cluster that a team made under the name of the database is not a database that runs: the new bucket is asked and refused",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(nil)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true}},
		{name: "a cluster that a team made does not keep the key of another version: the key is refused, not kept",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(nil)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true}},

		// B7, I8, I10 and the survivors of lsn-security: the identity of the cluster, the refusal of a path, the bucket that is written another way.
		{name: "a cluster that has the identity that was recorded is the database that runs: a key that does not open the bucket is kept",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo, objects: []client.Object{clusterWithUID(mine, "uid-1")},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1",
				RetentionPolicy: "30d"},
			want: placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, restore: "s3://shared", running: true}},
		{name: "a cluster that says that the Suite controls it, and has another identity, is not the database that was recorded: it is a new one",
			backup: settings("s3://shared", ""), version: "8", answer: reachNo, objects: []client.Object{clusterWithUID(mine, "uid-2")},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret",
				ClusterUID: "uid-1"},
			want: placeWant{asks: 1, refusal: "cannot be reached", unreachable: true}},
		{name: "a cluster that was made again, with a service that is no longer listed, is not restored: it is refused",
			backup: settings("s3://shared", ""), version: "7", answer: reachOK, deny: true, objects: []client.Object{clusterWithUID(mine, "uid-2")},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret",
				ClusterUID: "uid-1"},
			want: placeWant{refusal: "cannot be reached", unreachable: true}},
		{name: "a destination with a path is refused for a running database, and its lost object store comes back (I8)",
			backup: settings("s3://shared/acme", ""), version: "8", answer: reachOK, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1",
				RetentionPolicy: "30d"},
			want: placeWant{refusal: "has a path", restore: "s3://shared", running: true}},
		{name: "a bucket that is written with an upper-case letter is refused though the applied one is the same bucket in lower case (I10)",
			backup: settings("s3://Acme-Backups", ""), version: "7", answer: reachOK, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://acme-backups", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1",
				RetentionPolicy: "30d"},
			want: placeWant{ignored: true, keep: true, restore: "s3://acme-backups", running: true}},
		{name: "a bucket that was applied with an upper-case letter, written as it was, is still read as it is (I10)",
			backup: settings("s3://Acme-Backups", ""), version: "7", answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://Acme-Backups", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1"},
			want:   placeWant{record: "s3://Acme-Backups"}},
		{name: "an object store that is there is not made again, whatever is decided about new settings",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachNo, objects: []client.Object{cluster(mine), store("acme-ns", storeName, "s3://shared", mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1"},
			want:   placeWant{asks: 1, refusal: "cannot be reached", unreachable: true, running: true}},
		{name: "a key that is not there yet decides nothing for a running database, and its lost object store comes back",
			backup: settings("s3://shared", ""), objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1",
				RetentionPolicy: "30d"},
			want: placeWant{pending: true, restore: "s3://shared", running: true}},
		{name: "a service that is no longer listed refuses the move of a running database, and its lost object store comes back",
			backup: settings("s3://elsewhere", ""), version: "8", answer: reachOK, deny: true, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", ClusterUID: "uid-1",
				RetentionPolicy: "30d"},
			want: placeWant{refusal: "cannot be reached", unreachable: true, restore: "s3://shared", running: true}},
		{name: "a record that holds no identity of its cluster restores nothing, and says so (B10)", backup: settings("s3://shared", ""), version: "8",
			answer: reachNo, objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "opened-secret", RetentionPolicy: "30d"},
			want:   placeWant{asks: 1, keep: true, warning: warnKey, retry: unverifiedRecheck, noVersion: true, blocked: true, running: true}},
		{name: "settings that cannot be read, for a record that does not name its Secret, say that the lost object store is not made again",
			backup: settings("shared", ""), version: "8", objects: []client.Object{cluster(mine)},
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   placeWant{keep: true, ignored: true, blocked: true, running: true}},

		// What a team writes is bounded before any request (M1 of the review).
		{name: "a name of a megabyte is refused before any question", backup: settings("s3://"+strings.Repeat("a", 1<<20), ""), version: "7",
			answer: reachOK, want: placeWant{refusal: "too long"}},
		{name: "a name of 64 characters is refused before any question", backup: settings("s3://"+strings.Repeat("a", 64), ""), version: "7",
			answer: reachOK, want: placeWant{refusal: "does not name a bucket of S3"}},
		{name: "a name with a character that no bucket has is refused before any question", backup: settings("s3://my_bucket", ""),
			version: "7", answer: reachOK, want: placeWant{refusal: "does not name a bucket of S3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.objects...).Build()
			asks := 0
			got, err := placeBackup(context.Background(), c, placeInput{Owner: mine, StoreNamespace: "acme-ns", StoreName: storeName,
				ClusterName: "acme-postgresql", Record: tc.record, Backup: tc.backup, LegacySuffix: prefixed, SecretVersion: tc.version,
				Allowed: func(infra.BackupLocation) bool { return !tc.deny },
				Reach: func(context.Context, infra.BackupLocation) (reach, time.Duration, error) {
					asks++
					return tc.answer, tc.wait, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			checkPlace(t, tc.record, got, tc.want, asks)
		})
	}
}

// placeWant is what a case of TestWhereTheBackupsGo expects.
type placeWant struct {
	refusal              string // a part of the refusal; empty when the settings are accepted
	suffix               string
	legacy, keep         bool
	pending, unreachable bool
	warning              backupWarning // why a database that runs is left as it is
	ignored, waiting     bool          // the settings were not applied; nothing is decided yet
	restore              string        // the destination that a lost object store is made again at, from the record
	retry                time.Duration // when to look again
	asks                 int           // how many times the service is asked for the bucket
	record               string        // the destination that is recorded
	noVersion            bool          // the record is not given the version of the Secret that was not verified
	blocked              bool          // a lost object store cannot be made again from the record, and it says so
	running              bool          // the database runs: a record or an object store of ours, and a cluster of ours
}

// checkPlace compares what placeBackup decided with what a case expects.
func checkPlace(t *testing.T, record *lasuitev1alpha1.BackupRecord, got backupPlace, want placeWant, asks int) {
	t.Helper()
	if want.refusal == "" && got.refusal != "" || want.refusal != "" && !strings.Contains(got.refusal, want.refusal) {
		t.Fatalf("refusal %q, want one with %q", got.refusal, want.refusal)
	}
	if strings.Contains(got.refusal, "used") || strings.Contains(got.refusal, "other-ns") {
		t.Errorf("the refusal speaks of who uses a bucket: %q", got.refusal)
	}
	if got.legacy != want.legacy || got.suffix != want.suffix || got.keep != want.keep || got.pending != want.pending ||
		got.unreachable != want.unreachable || got.warning != want.warning || (got.ignored != "") != want.ignored ||
		(got.waiting != "") != want.waiting || got.retry != want.retry {
		t.Errorf("got %+v, want %+v", got, want)
	}
	checkRestore(t, record, got, want, asks)
}

// checkRestore compares what placeBackup decided to make again of a lost object store, and what it recorded, with what a case expects.
func checkRestore(t *testing.T, record *lasuitev1alpha1.BackupRecord, got backupPlace, want placeWant, asks int) {
	t.Helper()
	if gotRestore := ""; got.restore != nil || want.restore != "" {
		if got.restore != nil {
			gotRestore = got.restore.DestinationPath
		}
		if gotRestore != want.restore {
			t.Errorf("the object store is made again at %q, want %q", gotRestore, want.restore)
		}
	}
	if got.restore != nil && record != nil && record.CredentialsSecretName != "" &&
		(got.restore.CredentialsSecretRef.Name != "opened-secret" || got.restore.RetentionPolicy != "30d") {
		t.Errorf("the object store is made again with the Secret %q and the retention %q: want those of the record",
			got.restore.CredentialsSecretRef.Name, got.restore.RetentionPolicy)
	}
	if got.restore != nil && record != nil && got.restore.EndpointURL != record.EndpointURL {
		t.Errorf("the object store is made again at the endpoint %q, want the one of the record, %q", got.restore.EndpointURL, record.EndpointURL)
	}
	if want.blocked != (got.restoreBlocked != "") {
		t.Errorf("restoreBlocked = %q, want blocked = %v", got.restoreBlocked, want.blocked)
	}
	if want.running != got.running {
		t.Errorf("running = %v, want %v", got.running, want.running)
	}
	if want.noVersion && got.record.SecretVersion != "" {
		t.Errorf("recorded the version %q of a key that did not open the bucket", got.record.SecretVersion)
	}
	if asks != want.asks {
		t.Errorf("the service was asked %d times, want %d", asks, want.asks)
	}
	if want.record != "" && got.record.DestinationPath != want.record {
		t.Errorf("recorded %q, want %q", got.record.DestinationPath, want.record)
	}
	if want.record != "" && got.record.Prefixed != want.legacy {
		t.Errorf("recorded prefixed = %v, want %v", got.record.Prefixed, want.legacy)
	}
}

// clusterWithUID is cluster with an identity.
func clusterWithUID(owner *lasuitev1alpha1.Suite, uid string) *unstructured.Unstructured {
	u := cluster(owner)
	u.SetUID(types.UID(uid))
	return u
}

// cluster is the CloudNativePG cluster of a database, controlled by owner when it is given.
func cluster(owner *lasuitev1alpha1.Suite) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(infra.CNPGCluster)
	u.SetNamespace("acme-ns")
	u.SetName("acme-postgresql")
	u.SetUID("uid-1")
	if owner != nil {
		yes := true
		u.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: owner.Name, UID: owner.UID, Controller: &yes}})
	}
	return u
}

// TestTheBackupsOfTheKeycloakDatabase checks the same rules for the database of Keycloak, its record in the status, and the condition
// BackupBucketShared of a platform: said while the backups are under a prefix, whatever else is missing; removed when they are not,
// when the settings go, and when the database is no longer the operator's.
func TestTheBackupsOfTheKeycloakDatabase(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	newPlatform := func(dest string) *lasuitev1alpha1.SuitePlatform {
		return &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "dev-uid"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
				Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Database: &lasuitev1alpha1.KeycloakDatabase{Managed: true,
					Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: dest,
						CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-s3"}}}}}}}
	}
	owned := func(sp *lasuitev1alpha1.SuitePlatform, o *unstructured.Unstructured) *unstructured.Unstructured {
		yes := true
		o.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "SuitePlatform",
			Name: sp.Name, UID: sp.UID, Controller: &yes}})
		return o
	}
	asks := 0
	run := func(sp *lasuitev1alpha1.SuitePlatform, answer bool, objects ...client.Object) (string, time.Duration) {
		objects = append(objects, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-s3", ResourceVersion: "5"},
			Data: map[string][]byte{infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("secret")}})
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
		r := &SuitePlatformReconciler{Client: c, Scheme: scheme, Providers: platform.StaticProviders{},
			S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
				asks++
				return infra.S3Bucket{Exists: answer}, nil
			}}
		msg, retry, _, err := r.reconcileDatabaseBackup(context.Background(), sp)
		if err != nil {
			t.Fatal(err)
		}
		return msg, retry
	}
	warning := func(sp *lasuitev1alpha1.SuitePlatform) *metav1.Condition {
		return meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)
	}
	identityCondition := func(sp *lasuitev1alpha1.SuitePlatform) *metav1.Condition {
		return meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	}

	// Under a prefix since v0.10: the plugin is missing, and the condition is there all the same, with no question to the service.
	resetBucketChecks()
	sp := newPlatform("s3://shared/lab")
	legacy := owned(sp, store("lasuite-dev", "dev-keycloak-db-backup", "s3://shared/lab/dev", nil))
	if msg, _ := run(sp, false, legacy); !strings.Contains(msg, "not installed") {
		t.Errorf("legacy: msg %q, want the plugin that is missing", msg)
	}
	if c := warning(sp); c == nil || c.Status != metav1.ConditionTrue || c.Reason != lasuitev1alpha1.ReasonBackupPrefix || asks != 0 {
		t.Errorf("legacy: condition %+v, %d questions", c, asks)
	}

	// A new platform with a path is refused, and the condition is not there.
	sp = newPlatform("s3://shared/lab")
	_, retry := run(sp, true)
	if c := identityCondition(sp); c == nil || c.Reason != lasuitev1alpha1.ReasonDatabaseUnavailable || !strings.Contains(c.Message, "has a path") ||
		retry == 0 || warning(sp) != nil {
		t.Errorf("path: IdentityReady %+v, retry %v, condition %+v", c, retry, warning(sp))
	}

	// A new platform whose key does not open the bucket: the reason is the one of the bucket, and the words tell nothing.
	resetBucketChecks()
	sp = newPlatform("s3://nobody")
	run(sp, false)
	if c := identityCondition(sp); c == nil || c.Reason != lasuitev1alpha1.ReasonBackupBucketUnreachable ||
		!strings.Contains(c.Message, "cannot be reached with the key") {
		t.Errorf("unreachable: IdentityReady %+v", c)
	}

	// Another database in the same bucket is nothing to the operator.
	resetBucketChecks()
	sp = newPlatform("s3://shared")
	run(sp, true, store("acme-ns", "acme-postgresql-backup", "s3://shared", nil))
	if c := identityCondition(sp); c == nil || !strings.Contains(c.Message, "not installed") {
		t.Errorf("shared bucket: IdentityReady %+v, want to go on to the plugin", c)
	}

	// The condition goes when the platform moves to a bucket of its own, when the settings go and when the database is not managed.
	for name, edit := range map[string]func(sp *lasuitev1alpha1.SuitePlatform){
		"a bucket of its own": func(sp *lasuitev1alpha1.SuitePlatform) {
			sp.Spec.Identity.Keycloak.Database.Backup.DestinationPath = "s3://own"
		},
		"no settings": func(sp *lasuitev1alpha1.SuitePlatform) { sp.Spec.Identity.Keycloak.Database.Backup = nil },
	} {
		resetBucketChecks()
		sp = newPlatform("s3://shared/lab")
		sp.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionBackupBucketShared, Status: metav1.ConditionTrue,
			Reason: lasuitev1alpha1.ReasonBackupPrefix}}
		edit(sp)
		run(sp, true)
		if warning(sp) != nil {
			t.Errorf("%s: the condition stayed", name)
		}
	}
	sp = newPlatform("s3://shared/lab")
	sp.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionBackupBucketShared, Status: metav1.ConditionTrue,
		Reason: lasuitev1alpha1.ReasonBackupPrefix}}
	sp.Status.KeycloakBackup = &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared/lab/dev", Prefixed: true}
	sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: false, External: &lasuitev1alpha1.ExternalPostgreSQL{}}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
	_, _, _ = r.reconcileIdentity(context.Background(), sp)
	if warning(sp) != nil || sp.Status.KeycloakBackup != nil {
		t.Error("an external database: the condition or the record stayed")
	}
}

// TestAnUnreachableBucketHasItsOwnReason checks that a refusal because the key does not open the bucket is the reason of the
// condition, over the generic one of a failed check, when nothing else failed (N6).
func TestAnUnreachableBucketHasItsOwnReason(t *testing.T) {
	st := &infraStatus{checkFailed: []string{"postgresql: backup: the bucket cannot be reached"}, backupUnreachable: true}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonBackupBucketUnreachable {
		t.Errorf("reason %q", c.Reason)
	}
	st = &infraStatus{checkFailed: []string{"postgresql: something else"}}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonComponentCheckFailed {
		t.Errorf("reason %q", c.Reason)
	}
	// Another failure, before or after, is not the backups: the reason is the generic one.
	for _, failed := range [][]string{{"x", "postgresql: backup: the bucket cannot be reached"},
		{"postgresql: backup: the bucket cannot be reached", "objectStorage: bucket b does not exist"}} {
		st = &infraStatus{checkFailed: failed, backupUnreachable: true}
		if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonComponentCheckFailed {
			t.Errorf("%v: reason %q, want the generic one", failed, c.Reason)
		}
	}
	// A missing provider still comes first.
	st = &infraStatus{providerMissing: []string{"postgresql: CloudNativePG is not installed"},
		checkFailed: []string{"x"}, backupUnreachable: true}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonProviderMissing {
		t.Errorf("reason %q", c.Reason)
	}
}

// TestEveryFailureIsTheSameAnswer checks bucketReach: the key and the region of the Secret go to the service, a timeout, a refused key
// and a missing bucket are the same answer, and two namespaces that name their Secret the same get separate answers.
func TestEveryFailureIsTheSameAnswer(t *testing.T) {
	secret := func(namespace string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "s3"}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk"), "AWS_REGION": []byte("eu-west-3")}}
	}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt", CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
	want := infra.BackupLocation{Bucket: "bkt"}
	var calls []infra.S3Target
	for name, answer := range map[string]func() (infra.S3Bucket, error){
		"a timeout":        func() (infra.S3Bucket, error) { return infra.S3Bucket{}, context.DeadlineExceeded },
		"a refused key":    func() (infra.S3Bucket, error) { return infra.S3Bucket{}, errors.New("AccessDenied (eu-west-1)") },
		"a missing bucket": func() (infra.S3Bucket, error) { return infra.S3Bucket{}, nil },
	} {
		resetBucketChecks()
		inspect := func(_ context.Context, target infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
			calls = append(calls, target)
			return answer()
		}
		got, _, err := bucketReach(inspect, secret("ns"), backup)(context.Background(), want)
		if err != nil || got != reachNo {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	if len(calls) != 3 || calls[0].AccessKeyID != "AKIA" || calls[0].Region != "eu-west-3" || calls[0].Endpoint != "https://s3.amazonaws.com" {
		t.Errorf("calls %+v", calls)
	}

	// Two namespaces with a Secret of the same name: the answer of one is not the answer of the other.
	resetBucketChecks()
	opened := map[string]bool{"ns-a": true, "ns-b": false}
	for _, ns := range []string{"ns-a", "ns-b"} {
		inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: opened[ns]}, nil
		}
		got, _, _ := bucketReach(inspect, secret(ns), backup)(context.Background(), want)
		if (got == reachOK) != opened[ns] {
			t.Errorf("%s: %v, the verdict of the other namespace was used", ns, got)
		}
	}

	// Two regions of AWS are two places for a request: the answer for one is not served for the other (SF3 of lsn-security).
	resetBucketChecks()
	asked := 0
	count := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		asked++
		return infra.S3Bucket{Exists: true}, nil
	}
	for _, endpoint := range []string{"https://s3.eu-west-3.amazonaws.com", "https://s3.us-west-2.amazonaws.com", "https://S3.US-WEST-2.amazonaws.com/"} {
		b := backup
		b.EndpointURL = endpoint
		_, _, _ = bucketReach(count, secret("ns"), b)(context.Background(), want)
	}
	if asked != 2 {
		t.Errorf("%d questions for two regions, one of them written two ways", asked)
	}
}

// TestWhatTheListLetsThrough checks that a service that the platform does not list gets no request at all, and that the answer is the
// one of any other failure; with a list, AWS is allowed only when it is listed (decision of the user, 2026-12-13).
func TestWhatTheListLetsThrough(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mine := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "acme-ns", UID: "acme-uid"}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "acme-ns", Name: "s3", ResourceVersion: "7"},
		Data: map[string][]byte{infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk")}}
	list := []string{"https://s3.example.com/", "http://minio.storage.svc:9000"}
	withAWS := append([]string{"https://s3.amazonaws.com"}, list...)
	for name, tc := range map[string]struct {
		endpoint string
		list     []string
		allowed  bool
	}{
		"AWS, no list":                 {"", nil, true},
		"AWS regional, no list":        {"https://s3.eu-west-3.amazonaws.com", nil, true},
		"another service, no list":     {"https://s3.example.com", nil, false},
		"AWS, a list that lacks it":    {"", list, false},
		"AWS regional, a list without": {"https://s3.eu-west-3.amazonaws.com", list, false},
		"AWS, listed":                  {"", withAWS, true},
		"AWS regional, global listed":  {"https://s3.eu-west-3.amazonaws.com", withAWS, true},
		"a service of the list":        {"https://S3.example.com", list, true},
		"a plain-HTTP one, listed":     {"http://minio.storage.svc:9000", list, true},
		"the same host, plain HTTP":    {"http://s3.example.com", list, false},
		"another service":              {"https://s3.other.example.com", withAWS, false},
		"the metadata service":         {"http://169.254.169.254", withAWS, false},
		"the loopback":                 {"http://127.0.0.1:8080", withAWS, false},
		"a service of the cluster":     {"http://kubernetes.default.svc:443", withAWS, false},
		"a load balancer of AWS":       {"https://evil.eu-west-3.elb.amazonaws.com", withAWS, false},
		"GovCloud":                     {"https://s3.us-gov-west-1.amazonaws.com", withAWS, false},
		// A listed host is not a prefix of another: not a longer host, another port, a path, an out-of-range port (S5).
		"a longer host":                    {"https://s3.example.com.example.net", withAWS, false},
		"a host that ends with the listed": {"https://evil.s3.example.com", withAWS, false},
		"another port":                     {"https://s3.example.com:8443", withAWS, false},
		"a path":                           {"https://s3.example.com/x", withAWS, false},
		"a port that is not one":           {"http://minio.storage.svc:90001", withAWS, false},
		"a shorter port":                   {"http://minio.storage.svc:900", withAWS, false},
		"credentials in the URL":           {"https://s3.example.com@example.net", withAWS, false},
	} {
		resetBucketChecks()
		calls := 0
		inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls++
			return infra.S3Bucket{Exists: true}, nil
		}
		backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt", EndpointURL: tc.endpoint,
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
		got, err := placeBackup(context.Background(), fake.NewClientBuilder().WithScheme(scheme).Build(), placeInput{Owner: mine,
			StoreNamespace: "acme-ns", StoreName: "acme-postgresql-backup", ClusterName: "acme-postgresql", Backup: backup, SecretVersion: "7",
			Allowed: func(l infra.BackupLocation) bool { return infra.BackupEndpointAllowed(l, tc.list) },
			Reach:   bucketReach(inspect, secret, backup)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if (got.refusal == "") != tc.allowed || (calls == 1) != tc.allowed || calls > 1 {
			t.Errorf("%s: refusal %q, %d calls; want allowed %v", name, got.refusal, calls, tc.allowed)
		}
	}
}

// answersWith is a cache of booleans whose clock the test sets.
func answersWith(now *time.Time) *answers[bool] {
	c := newAnswers(false)
	c.now = func() time.Time { return *now }
	return c
}

// TestTheFloorOfTheAnswers checks the floor of a minute for a key, and that an answer is never taken for the one of another version of
// the Secret (S1), with a wait that is never zero at the boundary (N1).
func TestTheFloorOfTheAnswers(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	calls := 0
	probe := func(ok bool) func(context.Context) (bool, probeStatus) {
		return func(context.Context) (bool, probeStatus) { calls++; return ok, probeDone }
	}

	// The floor: the same key is not asked twice within a minute, whatever the answer, and is asked again after.
	c := answersWith(&now)
	first, state, _ := c.check(ctx, "ns", "a", "1", probe(false))
	second, _, _ := c.check(ctx, "ns", "a", "1", probe(true))
	if first || second || state != answerFresh || calls != 1 {
		t.Errorf("within the minute: %d calls", calls)
	}
	now = now.Add(2 * time.Minute)
	if again, _, _ := c.check(ctx, "ns", "a", "1", probe(true)); !again || calls != 2 {
		t.Errorf("after the minute: %d calls", calls)
	}

	// The answer of a version is not the answer of another (S1): within the floor the question is not asked, and the answer is
	// "stale" with what is left of the floor, never the answer of the other version taken for this one.
	c, calls = answersWith(&now), 0
	if ok, state, wait := c.check(ctx, "ns", "k", "7", probe(true)); !ok || state != answerFresh || wait != 0 {
		t.Fatalf("the good key: %v %v %v", ok, state, wait)
	}
	now = now.Add(20 * time.Second)
	value, state, wait := c.check(ctx, "ns", "k", "8", probe(false))
	if state != answerStale || wait != 40*time.Second || calls != 1 || !value {
		t.Errorf("another version within the floor: state=%v wait=%v calls=%d value=%v, want stale, 40s, no call and the old answer", state, wait, calls, value)
	}
	if ok, state, _ := c.check(ctx, "ns", "k", "7", probe(false)); !ok || state != answerFresh || calls != 1 {
		t.Errorf("the same version within the floor: ok=%v state=%v calls=%d", ok, state, calls)
	}
	now = now.Add(41 * time.Second)
	if ok, state, wait := c.check(ctx, "ns", "k", "8", probe(false)); ok || state != answerFresh || wait != 0 || calls != 2 {
		t.Errorf("another version after the floor: ok=%v state=%v wait=%v calls=%d, want asked and refused", ok, state, wait, calls)
	}

	// At the boundary of the floor the wait is never zero: a wait of zero would read as a real answer (N1 of the review).
	c = answersWith(&now)
	c.check(ctx, "ns", "k", "7", probe(true))
	now = now.Add(bucketCheckFloor - time.Nanosecond)
	if _, state, wait := c.check(ctx, "ns", "k", "8", probe(true)); state != answerStale || wait < time.Nanosecond {
		t.Errorf("at the boundary: state=%v wait=%v", state, wait)
	}
}

// TestOneCallAtATimeForAKey checks that the callers that arrive while a call is under way wait for its answer, unless it was made with another
// version of the Secret, or their context is done.
func TestOneCallAtATimeForAKey(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	calls := 0
	probe := func(ok bool) func(context.Context) (bool, probeStatus) {
		return func(context.Context) (bool, probeStatus) { calls++; return ok, probeDone }
	}

	// One call at a time for a key: the callers that arrive while it is under way wait for its answer.
	c := answersWith(&now)
	var inside, most atomic.Int32
	release := make(chan struct{})
	var group sync.WaitGroup
	results := make([]bool, 8)
	for i := range results {
		group.Add(1)
		go func() {
			defer group.Done()
			results[i], _, _ = c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) {
				if n := inside.Add(1); n > most.Load() {
					most.Store(n)
				}
				<-release
				inside.Add(-1)
				return true, probeDone
			})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	group.Wait()
	if most.Load() != 1 {
		t.Errorf("%d calls at the same time for one key", most.Load())
	}
	for i, ok := range results {
		if !ok {
			t.Errorf("caller %d did not get the answer", i)
		}
	}

	// A caller that waits for a call made with another version of the Secret does not get its answer (S1).
	c = answersWith(&now)
	release = make(chan struct{})
	started := make(chan struct{})
	go func() {
		c.check(ctx, "ns", "k", "7", func(context.Context) (bool, probeStatus) { close(started); <-release; return true, probeDone })
	}()
	<-started
	var late bool
	var lateState answerState
	group.Add(1)
	go func() {
		defer group.Done()
		late, lateState, _ = c.check(ctx, "ns", "k", "8", func(context.Context) (bool, probeStatus) { return true, probeDone })
	}()
	time.Sleep(50 * time.Millisecond)
	close(release)
	group.Wait()
	if late || lateState != answerNone {
		t.Errorf("a caller of another version got the answer of the call under way: %v %v", late, lateState)
	}

	// A caller that waits gives up when its context is done, at once, and the call that is under way is not disturbed.
	c = answersWith(&now)
	release = make(chan struct{})
	started = make(chan struct{})
	go func() {
		c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) { close(started); <-release; return true, probeDone })
	}()
	<-started
	waiter, cancel := context.WithCancel(ctx)
	done := make(chan answerState, 1)
	go func() { _, st, _ := c.check(waiter, "ns", "k", "1", probe(true)); done <- st }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case st := <-done:
		if st != answerNone {
			t.Errorf("a cancelled waiter got %v", st)
		}
	case <-time.After(time.Second):
		t.Error("a cancelled waiter is still waiting")
	}
	close(release)
}

// TestAProbeThatFailsLeavesNothingHeld checks that a probe that panics gives the failure, is not kept and does not leave its key held, and that a
// probe that has no time left gives no answer and keeps nothing.
func TestAProbeThatFailsLeavesNothingHeld(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	calls := 0
	probe := func(ok bool) func(context.Context) (bool, probeStatus) {
		return func(context.Context) (bool, probeStatus) { calls++; return ok, probeDone }
	}

	// A probe that panics gives the failure to its callers, is not kept, and does not leave the key held: the next call is made, and
	// the cache goes on for every other key (the worker of the reconcile is one, and a wedge is for every team).
	c := answersWith(&now)
	if ok, state, _ := c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) { panic("a bug in what the server sent") }); ok || state != answerFresh {
		t.Errorf("the panic: ok=%v state=%v, want the failure", ok, state)
	}
	finished := make(chan bool, 1)
	go func() { ok, _, _ := c.check(ctx, "ns", "k", "1", probe(true)); finished <- ok }()
	select {
	case ok := <-finished:
		if !ok || calls != 1 {
			t.Errorf("after the panic: ok=%v calls=%d, want the key asked again", ok, calls)
		}
	case <-time.After(time.Second):
		t.Fatal("a second caller of the key that panicked is blocked forever")
	}

	// A probe that has no time left gives no answer and keeps nothing.
	c, calls = answersWith(&now), 0
	if _, state, wait := c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) { return false, probeDeferred }); state != answerNone || wait <= 0 {
		t.Errorf("no time left: state=%v wait=%v", state, wait)
	}
	if ok, state, _ := c.check(ctx, "ns", "k", "1", probe(true)); !ok || state != answerFresh || calls != 1 {
		t.Errorf("after the deferral: ok=%v state=%v calls=%d, want it asked", ok, state, calls)
	}
}

// TestTheMemoryOfTheAnswersIsBounded checks the limits on the number of answers, on their age, and on those of a namespace.
func TestTheMemoryOfTheAnswersIsBounded(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	calls := 0
	probe := func(ok bool) func(context.Context) (bool, probeStatus) {
		return func(context.Context) (bool, probeStatus) { calls++; return ok, probeDone }
	}

	// The number of answers and their age are bounded: a team that cycles bucket names cannot grow the memory.
	c := answersWith(&now)
	for i := range bucketCheckMax + 50 {
		now = now.Add(time.Millisecond)
		c.check(ctx, fmt.Sprintf("ns-%d", i/bucketCheckPerNamespace), strings.Repeat("k", i+1), "1", probe(true))
	}
	if len(c.byKey) != bucketCheckMax || c.order.Len() != bucketCheckMax {
		t.Errorf("%d answers kept, want %d", len(c.byKey), bucketCheckMax)
	}
	now = now.Add(bucketCheckKeep + time.Second)
	c.check(ctx, "ns", "fresh", "1", probe(true))
	if len(c.byKey) != 1 || len(c.byNS) != 1 {
		t.Errorf("%d answers and %d namespaces after the keeping time is over, want only the new one", len(c.byKey), len(c.byNS))
	}

	// A namespace is held to its own share: it evicts its own oldest answer, never the answer of another namespace (the cap).
	c = answersWith(&now)
	c.check(ctx, "other", "kept", "1", probe(true))
	for i := range 3 * bucketCheckPerNamespace {
		now = now.Add(time.Millisecond)
		c.check(ctx, "greedy", fmt.Sprintf("g-%d", i), "1", probe(true))
	}
	if n := c.byNS["greedy"].Len(); n != bucketCheckPerNamespace {
		t.Errorf("a namespace holds %d answers, want %d", n, bucketCheckPerNamespace)
	}
	if _, found := c.byKey["kept"]; !found {
		t.Error("a namespace that fills its share evicted the answer of another")
	}
	if _, found := c.byKey["g-0"]; found {
		t.Error("the oldest answer of the greedy namespace is still there")
	}
	if _, found := c.byKey[fmt.Sprintf("g-%d", 3*bucketCheckPerNamespace-1)]; !found {
		t.Error("the newest answer of the greedy namespace is gone")
	}
}

// TestTheKeyOfAnAnswerHasAFixedSize checks that what a team writes, however long, is a key of 64 characters, and that two different
// questions are two keys (the hash is of every field, which are told apart).
func TestTheKeyOfAnAnswerHasAFixedSize(t *testing.T) {
	big := strings.Repeat("a", 1<<20)
	if k := bucketKey("ns", big, big, big); len(k) != 64 {
		t.Errorf("a key of %d characters", len(k))
	}
	seen := map[string]string{}
	for name, k := range map[string]string{
		"base":         bucketKey("ns", "s3", "https://s3.example.com", "bkt"),
		"namespace":    bucketKey("ns2", "s3", "https://s3.example.com", "bkt"),
		"secret":       bucketKey("ns", "s32", "https://s3.example.com", "bkt"),
		"endpoint":     bucketKey("ns", "s3", "https://s3.example.org", "bkt"),
		"bucket":       bucketKey("ns", "s3", "https://s3.example.com", "bkt2"),
		"moved border": bucketKey("n", "ss3", "https://s3.example.com", "bkt"),
		"joined":       bucketKey("ns", "s3", "https://s3.example.com", "b", "kt"),
	} {
		if other, found := seen[k]; found {
			t.Errorf("%s and %s are the same key", name, other)
		}
		seen[k] = name
	}
}

// TestARunningKeycloakDatabaseIsNotStoppedByItsKey checks S2 and S3 of the review for the platform: a Secret that was rotated, or
// written to, so that its key does not open the bucket (or that was asked a moment ago with another version) does not stop the
// reconcile of the database. The object store is left as it is, and made again from the record if it was lost, the record keeps the
// version that was opened, the warning is set, the key is asked again, and IdentityReady is not made False by it; the warning goes
// when the key opens the bucket.
func TestARunningKeycloakDatabaseIsNotStoppedByItsKey(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "dev-uid"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Database: &lasuitev1alpha1.KeycloakDatabase{Managed: true,
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://shared",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-s3"}}}}}},
		Status: lasuitev1alpha1.SuitePlatformStatus{KeycloakBackup: &lasuitev1alpha1.BackupRecord{
			DestinationPath: "s3://shared", SecretVersion: "4", CredentialsSecretName: "kc-s3"}}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-s3", ResourceVersion: "5"},
		Data: map[string][]byte{infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("rotated")}}
	running := &unstructured.Unstructured{}
	running.SetGroupVersionKind(infra.CNPGCluster)
	running.SetNamespace("lasuite-dev")
	running.SetName(identity.DatabaseClusterName("dev"))
	running.SetUID("cluster-uid")
	yes := true
	running.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "SuitePlatform", Name: "dev",
		UID: "dev-uid", Controller: &yes}})
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret, running).Build()
	opens := false
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme, Providers: platform.StaticProviders{infra.ProviderBarmanCloud: true,
		infra.ProviderCNPG: true}, S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		return infra.S3Bucket{Exists: opens}, nil
	}}
	resetBucketChecks()
	warning := func() *metav1.Condition {
		return meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionBackupKeyUnverified)
	}
	storeKey := client.ObjectKey{Namespace: "lasuite-dev", Name: infra.BackupStoreName(identity.DatabaseClusterName("dev"))}
	destination := func() (string, bool) {
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		if err := c.Get(context.Background(), storeKey, store); err != nil {
			return "", false
		}
		d, _, _ := unstructured.NestedString(store.Object, "spec", "configuration", "destinationPath")
		return d, true
	}

	msg, retry, recheck, err := r.reconcileDatabaseBackup(context.Background(), sp)
	if err != nil || msg != "" || retry != 0 {
		t.Fatalf("the key does not open the bucket: msg %q, retry %v, err %v: the reconcile must go on", msg, retry, err)
	}
	if recheck != unverifiedRecheck {
		t.Errorf("recheck %v, want %v", recheck, unverifiedRecheck)
	}
	if w := warning(); w == nil || w.Status != metav1.ConditionTrue || w.Reason != lasuitev1alpha1.ReasonBackupKeyUnverified {
		t.Errorf("the warning: %+v", w)
	}
	if ready := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); ready != nil {
		t.Errorf("IdentityReady was set: %+v", ready)
	}
	if sp.Status.KeycloakBackup.ClusterUID != "cluster-uid" {
		t.Errorf("the record that predates the identity of the cluster was not stamped, whatever the decision about the key: %q", sp.Status.KeycloakBackup.ClusterUID)
	}
	if sp.Status.KeycloakBackup.SecretVersion != "4" {
		t.Errorf("the record keeps the version %q that was opened, not the one that was not", sp.Status.KeycloakBackup.SecretVersion)
	}
	// The object store is lost: it is made again from the record, so that the cluster does not archive to an object store that is not
	// there (SF2).
	if d, found := destination(); !found || d != "s3://shared" {
		t.Errorf("the object store: %q, found %v: it is made again from the record", d, found)
	}

	// The settings are edited to something that is not a bucket while the store is lost: the store is made again from the record, never
	// from the settings of the team.
	if err := c.Delete(context.Background(), &unstructured.Unstructured{Object: map[string]any{"apiVersion": infra.BarmanObjectStore.GroupVersion().String(),
		"kind": infra.BarmanObjectStore.Kind, "metadata": map[string]any{"namespace": storeKey.Namespace, "name": storeKey.Name}}}); err != nil {
		t.Fatal(err)
	}
	sp.Spec.Identity.Keycloak.Database.Backup.DestinationPath = "s3://not_a_bucket/x"
	if _, _, _, err := r.reconcileDatabaseBackup(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if d, found := destination(); !found || d != "s3://shared" {
		t.Errorf("the object store: %q, found %v: it is made again from the record, not from what was written", d, found)
	}
	if meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionBackupSettingsKept) == nil || warning() == nil {
		t.Errorf("a pass that leaves the settings alone says nothing about the key: both warnings stay, %+v", sp.Status.Conditions)
	}
	sp.Spec.Identity.Keycloak.Database.Backup.DestinationPath = "s3://shared"

	// The key opens the bucket at last: the record takes the version, the object store is applied, and the warning goes.
	opens = true
	resetBucketChecks()
	if msg, retry, recheck, err = r.reconcileDatabaseBackup(context.Background(), sp); err != nil || msg != "" || retry != 0 || recheck != 0 {
		t.Fatalf("the key opens the bucket: msg %q, retry %v, recheck %v, err %v", msg, retry, recheck, err)
	}
	if warning() != nil || sp.Status.KeycloakBackup.SecretVersion != "5" ||
		meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionBackupSettingsKept) != nil {
		t.Errorf("warning %+v, record %+v", warning(), sp.Status.KeycloakBackup)
	}
}

// TestSettingsThatAreNotAppliedAreSaid checks S3 of the review: a settings that cannot be read on a database that runs leaves the
// object store as it is and sets a warning that says the edit was not applied, and the warning goes when the settings can be read.
func TestSettingsThatAreNotAppliedAreSaid(t *testing.T) {
	var conditions []metav1.Condition
	setBackupConditions(&conditions, 3, backupPlace{keep: true, ignored: "backup: the endpoint of the backups is not a URL"})
	w := meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupSettingsKept)
	if w == nil || w.Status != metav1.ConditionTrue || w.Reason != lasuitev1alpha1.ReasonBackupSettingsKept || w.ObservedGeneration != 3 ||
		!strings.Contains(w.Message, "not applied") || !strings.Contains(w.Message, "is not a URL") {
		t.Errorf("the warning: %+v", w)
	}
	setBackupConditions(&conditions, 3, backupPlace{keep: true, warning: warnKey})
	if meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupSettingsKept) != nil ||
		meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupKeyUnverified) == nil {
		t.Errorf("the warnings: %+v", conditions)
	}
	// The endpoint that the platform no longer lists has its own reason on the same condition.
	setBackupConditions(&conditions, 3, backupPlace{keep: true, warning: warnEndpoint})
	if c := meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupKeyUnverified); c == nil ||
		c.Reason != lasuitev1alpha1.ReasonBackupEndpointNotAllowed || !strings.Contains(c.Message, "no longer lists") {
		t.Errorf("the warning for an endpoint that is not listed: %+v", c)
	}
	// A pass that decides nothing about the key (the settings cannot be read, the key is not there yet, no time was left) does not
	// clear what the last pass said about it.
	setBackupConditions(&conditions, 3, backupPlace{keep: true, warning: warnKey})
	for name, p := range map[string]backupPlace{"settings": {keep: true, ignored: "x"}, "pending": {pending: true}, "waiting": {waiting: "x"}} {
		setBackupConditions(&conditions, 3, p)
		if meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupKeyUnverified) == nil {
			t.Errorf("%s: the warning about the key was cleared by a pass that did not ask", name)
		}
	}
	setBackupConditions(&conditions, 3, backupPlace{legacy: true})
	if meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupKeyUnverified) != nil ||
		meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupBucketShared) == nil {
		t.Errorf("the warnings: %+v", conditions)
	}
	removeBackupConditions(&conditions)
	if len(conditions) != 0 {
		t.Errorf("the warnings stayed: %+v", conditions)
	}
}

// An endpoint that is too long, or that holds a user name, is refused without being echoed; 2048 characters still pass.
func TestAnExternalEndpointIsBoundedAndHoldsNoCredentials(t *testing.T) {
	host := "https://s3.example.test/"
	atLimit := host + strings.Repeat("a", 2048-len(host))
	if why := externalEndpointRefusal(atLimit); why != "" {
		t.Fatalf("an endpoint of 2048 characters must be read, got %q", why)
	}
	tooLong := atLimit + "a"
	if why := externalEndpointRefusal(tooLong); !strings.Contains(why, "too long") || strings.Contains(why, "example") {
		t.Fatalf("an endpoint of 2049 characters must be refused without being echoed, got %q", why)
	}
	why := externalEndpointRefusal("https://user:secret@s3.example.test")
	if !strings.Contains(why, "user name") || strings.Contains(why, "secret") || strings.Contains(why, "example") {
		t.Fatalf("an endpoint with a user name must be refused without being echoed, got %q", why)
	}
	for _, raw := range []string{"KEY:SECRET@s3.example.test", "https://u:pa%zz@h.example.test", "ftp://s3.example.test", "s3.example.test", ""} {
		if why := externalEndpointRefusal(raw); why == "" || strings.Contains(why, "SECRET") || strings.Contains(why, "example") {
			t.Errorf("%q must be refused without being echoed, got %q", raw, why)
		}
	}
	if why := externalEndpointRefusal("https://s3.example.test"); why != "" {
		t.Fatalf("a plain endpoint must be read, got %q", why)
	}
}

// A probe that panics gives the failure of its cache, and not the zero value of the type: a cache of the answers of a service whose
// failure is "refused" must not read a panic as "allowed".
func TestAProbeThatPanicsGivesTheFailureOfTheCache(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := newAnswers(true)
	c.now = func() time.Time { return now }
	value, state, _ := c.check(context.Background(), "ns", "k", "1", func(context.Context) (bool, probeStatus) { panic("a bug") })
	if !value || state != answerFresh {
		t.Errorf("the panic: value=%v state=%v, want the failure value of the cache", value, state)
	}
	// It is not kept: the next call asks again, and gets the real answer.
	if value, state, _ = c.check(context.Background(), "ns", "k", "1",
		func(context.Context) (bool, probeStatus) { return false, probeDone }); value || state != answerFresh {
		t.Errorf("after the panic: value=%v state=%v, want the probe asked again", value, state)
	}
}

// A caller that waits for a call that had no time is told that nothing was asked, and not that the answer is the zero value of the
// type (a refusal): lsn-security I4.
func TestAWaiterOnACallThatHadNoTimeIsToldNothingWasAsked(t *testing.T) {
	c := newAnswers(false)
	ctx := context.Background()
	release, started := make(chan struct{}), make(chan struct{})
	go c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) {
		close(started)
		<-release
		return false, probeDeferred
	})
	<-started
	result := make(chan answerState, 1)
	go func() {
		_, state, _ := c.check(ctx, "ns", "k", "1", func(context.Context) (bool, probeStatus) { return true, probeDone })
		result <- state
	}()
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case state := <-result:
		if state != answerNone {
			t.Errorf("the waiter was given state %v, want answerNone", state)
		}
	case <-time.After(time.Second):
		t.Fatal("the waiter is not woken")
	}
}

// A call that was cut (its context is done) is no answer, whatever the probe said: it is not kept for the floor.
func TestACallThatWasCutIsNotKept(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	cut, cancel := context.WithCancel(context.Background())
	_, state, _ := c.check(cut, "ns", "k", "1", func(context.Context) (bool, probeStatus) { cancel(); return false, probeDone })
	if state != answerNone {
		t.Errorf("a cut call: state %v, want answerNone", state)
	}
	asked := 0
	if ok, state, _ := c.check(context.Background(), "ns", "k", "1", func(context.Context) (bool, probeStatus) { asked++; return true, probeDone }); !ok || state != answerFresh || asked != 1 {
		t.Errorf("after the cut call: ok=%v state=%v asked=%d, want the key asked again", ok, state, asked)
	}
}

// The answer for another version of the Secret is never the proof that this key opens the bucket (lsn-security I4).
func TestTheAnswerOfAnotherVersionIsNotAProof(t *testing.T) {
	resetBucketChecks()
	secret := func(version string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: version}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk")}}
	}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt", CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
	want := infra.BackupLocation{Bucket: "bkt"}
	opens := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		return infra.S3Bucket{Exists: true}, nil
	}
	if got, _, _ := bucketReach(opens, secret("1"), backup)(context.Background(), want); got != reachOK {
		t.Fatalf("the first key: %v", got)
	}
	if got, wait, _ := bucketReach(opens, secret("2"), backup)(context.Background(), want); got != reachLater || wait <= 0 {
		t.Errorf("the key of another version within the floor: %v after %v, want reachLater", got, wait)
	}
}

// A refusal of the settings that are written now says nothing about the key of a database that runs: the warning of the last pass
// stays, and the database is not told that its key is fine (lsn-security I2). A new database has none to keep.
func TestARefusalLeavesTheWarningOfARunningDatabase(t *testing.T) {
	warned := func() *[]metav1.Condition {
		var c []metav1.Condition
		setBackupConditions(&c, 1, backupPlace{keep: true, warning: warnKey, running: true})
		if meta.FindStatusCondition(c, lasuitev1alpha1.ConditionBackupKeyUnverified) == nil {
			t.Fatal("the warning was not set")
		}
		return &c
	}
	c := warned()
	setBackupConditions(c, 2, backupPlace{refusal: unreachableRefusal, unreachable: true, running: true})
	if meta.FindStatusCondition(*c, lasuitev1alpha1.ConditionBackupKeyUnverified) == nil {
		t.Error("a refusal of new settings cleared the warning of the key of a database that runs")
	}
	c = warned()
	setBackupConditions(c, 2, backupPlace{refusal: unreachableRefusal, unreachable: true})
	if meta.FindStatusCondition(*c, lasuitev1alpha1.ConditionBackupKeyUnverified) != nil {
		t.Error("a database that does not run keeps a warning about a key that it no longer uses")
	}
}

// When the cache is full, the namespaces that hold the most lose their oldest answers: sixteen of them that fill their share do not push
// out the answers of another namespace (lsn-security I5).
func TestNamespacesThatFillTheCacheDoNotPushOutTheOthers(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	ctx := context.Background()
	ask := func(ns, key string) {
		now = now.Add(time.Millisecond)
		c.check(ctx, ns, key, "1", func(context.Context) (bool, probeStatus) { return true, probeDone })
	}
	ask("quiet", "quiet-0")
	for n := 0; n < bucketCheckMax/bucketCheckPerNamespace; n++ {
		for i := 0; i < bucketCheckPerNamespace; i++ {
			ask(fmt.Sprintf("greedy-%d", n), fmt.Sprintf("g-%d-%d", n, i))
		}
	}
	if _, found := c.byKey["quiet-0"]; !found {
		t.Fatal("the answer of a quiet namespace was pushed out by sixteen that fill their share")
	}
	ask("another", "another-0")
	if _, found := c.byKey["quiet-0"]; !found {
		t.Error("a new namespace pushed out the answer of a quiet one")
	}
	if _, found := c.byKey["another-0"]; !found {
		t.Error("a new namespace has no room for its answer")
	}
	if c.order.Len() > bucketCheckMax {
		t.Errorf("the cache holds %d answers, at most %d", c.order.Len(), bucketCheckMax)
	}
}

// When the cache is full and two namespaces hold the same number of answers, the one whose oldest answer is the oldest loses it
// (lsn-security I12).
func TestTheOldestOfTwoEqualNamespacesGoesFirst(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	ctx := context.Background()
	ask := func(ns, key string) {
		now = now.Add(time.Second)
		c.check(ctx, ns, key, "1", func(context.Context) (bool, probeStatus) { return true, probeDone })
	}
	ask("b", "b-0") // the oldest of all
	ask("a", "a-0")
	ask("b", "b-1")
	ask("a", "a-1")
	c.mu.Lock()
	chosen := c.oldestOfTheLargest()
	c.mu.Unlock()
	if chosen == nil || chosen.key != "b-0" {
		t.Errorf("the answer to forget is %+v, want b-0", chosen)
	}
}

// A pass that has no time left says so, and a check that is under way when the time goes is cut: the tests give the call a cap of its
// own, so that a missing deadline fails in seconds and does not hold the package (lsn-security I12).
func TestTheDeadlineOfThePassCutsTheCheck(t *testing.T) {
	previous := probePassBudget
	probePassBudget = 50 * time.Millisecond
	defer func() { probePassBudget = previous }()
	ctx := withProbeBudget(context.Background(), probePassBudget)
	if !budgetLeft(ctx) {
		t.Fatal("a pass that has asked nothing has all its time")
	}
	resetBucketChecks()
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk")}}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt", CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
	hang := func(ctx context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		select {
		case <-ctx.Done():
			return infra.S3Bucket{}, ctx.Err()
		case <-time.After(3 * time.Second):
			t.Error("the pass deadline did not cut the call")
			return infra.S3Bucket{}, nil
		}
	}
	started := time.Now()
	got, wait, err := bucketReach(hang, secret, backup)(ctx, infra.BackupLocation{Bucket: "bkt"})
	if err != nil || got != reachLater || wait <= 0 || time.Since(started) > time.Second {
		t.Errorf("a cut check: %v after %v (err %v), in %v: want reachLater at once", got, wait, err, time.Since(started))
	}
	if budgetLeft(ctx) {
		t.Error("the time of the pass is gone, and it says that there is some")
	}
	st := &infraStatus{}
	if !st.outOfTime(ctx, "valkey") || len(st.notReady) != 1 || st.retry <= 0 {
		t.Errorf("a check that finds the time gone must wait, not fail: %+v", st)
	}
	if (&infraStatus{}).outOfTime(context.Background(), "valkey") {
		t.Error("a pass with no budget is out of time")
	}
}

// The identity of the cluster of ours is recorded with the object store, once, and a record that holds one is compared with it
// (lsn-security B7): a record that predates it takes the identity of the cluster that the owner controls.
func TestTheIdentityOfTheClusterIsRecorded(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mine := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "acme-ns", UID: "acme-uid"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(clusterWithUID(mine, "uid-9")).Build()
	got, err := placeBackup(context.Background(), c, placeInput{Owner: mine, StoreNamespace: "acme-ns", StoreName: "s", ClusterName: "acme-postgresql",
		Record:        &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7", CredentialsSecretName: "k"},
		Backup:        lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://shared", CredentialsSecretRef: corev1.LocalObjectReference{Name: "k"}},
		SecretVersion: "7", Reach: func(context.Context, infra.BackupLocation) (reach, time.Duration, error) { return reachOK, 0, nil }})
	if err != nil || got.record.ClusterUID != "uid-9" {
		t.Errorf("recorded %q (err %v), want the identity of the cluster", got.record.ClusterUID, err)
	}
}

// A check that failed is not asked again for a minute, then two, four, eight, and fifteen at most, per namespace, component and target; only
// a success of the same target starts it again; and a namespace has a budget of failures for an hour that no success gives back
// (lsn-security I6c, B9).
func TestAFailedCheckWaitsLongerAtEachFailure(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := newFailureBackoff()
	b.now = func() time.Time { return now }
	waits := make([]time.Duration, 0, 7)
	for range 7 {
		waits = append(waits, b.failed("k", "ns"))
		now = now.Add(b.remaining("k", "ns"))
		if len(b.recent("ns", now)) >= namespaceFailures {
			break
		}
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i := range waits {
		if waits[i] != want[i] {
			t.Errorf("failure %d: wait %v, want %v", i+1, waits[i], want[i])
		}
	}
	b.failed("k", "ns")
	if b.remaining("other", "ns2") != 0 || b.remaining("k2", "ns2") != 0 {
		t.Error("the wait of one key is the wait of another")
	}
	if b.remaining("k", "ns") <= 0 {
		t.Error("a failure does not start the wait")
	}
	b.reset("k")
	if b.remaining("k", "elsewhere") != 0 || b.failed("k", "elsewhere") != time.Minute {
		t.Error("a success does not start it again")
	}
	for i := range 2 * backoffEntries {
		now = now.Add(time.Millisecond)
		b.failed(fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i))
	}
	if len(b.entries) > backoffEntries || len(b.namespaces) > backoffEntries {
		t.Errorf("%d keys and %d namespaces, at most %d", len(b.entries), len(b.namespaces), backoffEntries)
	}
}

// The oldest key goes first when there are too many (the eviction is by age, not by chance).
func TestTheOldestFailureIsForgottenFirst(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := newFailureBackoff()
	b.now = func() time.Time { return now }
	for i := range backoffEntries + 1 {
		now = now.Add(time.Second)
		b.failed(fmt.Sprintf("k-%d", i), "ns")
	}
	if _, found := b.entries["k-0"]; found {
		t.Error("the oldest key was kept")
	}
	if _, found := b.entries[fmt.Sprintf("k-%d", backoffEntries)]; !found {
		t.Error("the newest key was forgotten")
	}
}

// The success of one target does not start the wait of another, and the failures of a namespace stay when a target answers: a team that
// puts its own server first, and the victim second, is not asked faster (lsn-security B9).
func TestTheSuccessOfAnotherTargetDoesNotStartTheWaitAgain(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	previous := externalBackoff.now
	externalBackoff.now = func() time.Time { return now }
	defer func() { externalBackoff.now = previous }()
	ctx := context.Background()
	boom := errors.New("refused")
	waits := make([]time.Duration, 0, 5)
	for range 5 {
		st := &infraStatus{}
		if out, _ := st.externalCheck(ctx, "ns", "valkey", "own-server:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
			t.Fatal("the team's own server answers")
		}
		st = &infraStatus{}
		out, text := st.externalCheck(ctx, "ns", "valkey", "victim:6379/u", true, func(context.Context) error { return boom })
		if out != outcomeFailed || text == "" {
			t.Fatalf("the victim: %v %q", out, text)
		}
		waits = append(waits, st.retry)
		now = now.Add(st.retry + time.Second)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("guess %d: wait %v, want %v: the success of the other target gave the wait back", i+1, waits[i], want[i])
		}
	}
}

// Another Suite of the namespace that names another target is not put off by the failures of the first (the key is the target), and a
// platform default that the admin wrote is neither put off nor read as the name of a team (lsn-security B9, I13).
func TestAnotherTargetAndAPlatformDefaultAreNotPutOff(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	ctx := context.Background()
	boom := errors.New("refused")
	st := &infraStatus{}
	st.externalCheck(ctx, "ns", "postgresql", "a:5432/u", true, func(context.Context) error { return boom })
	asked := 0
	st = &infraStatus{}
	if out, _ := st.externalCheck(ctx, "ns", "postgresql", "b:5432/u", true, func(context.Context) error { asked++; return nil }); out != outcomeOK || asked != 1 {
		t.Errorf("another target of the namespace was not asked: %v, asked %d", out, asked)
	}
	var team bool
	check := func(c context.Context) error {
		_, team = infra.TeamNamespace(c)
		return boom
	}
	for range 3 {
		st = &infraStatus{}
		if out, _ := st.externalCheck(ctx, "ns", "postgresql", "a:5432/u", false, check); out != outcomeFailed {
			t.Fatal("a failed default is a failure")
		}
	}
	if team {
		t.Error("a default of the platform is checked under the rules of the names of a team")
	}
	st = &infraStatus{}
	if st.externalCheck(ctx, "ns", "postgresql", "a:5432/u", false, func(context.Context) error { asked++; return nil }); asked != 2 {
		t.Error("a default of the platform was put off after its failures")
	}
}

// A namespace that has used its failures waits for the window, whatever its other targets and its successes do (lsn-main B9).
func TestANamespaceHasABudgetOfFailures(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	previous := externalBackoff.now
	externalBackoff.now = func() time.Time { return now }
	defer func() { externalBackoff.now = previous }()
	ctx := context.Background()
	boom := errors.New("refused")
	for i := range namespaceFailures {
		st := &infraStatus{}
		st.externalCheck(ctx, "ns", "valkey", fmt.Sprintf("victim-%d:6379/u", i), true, func(context.Context) error { return boom })
		now = now.Add(time.Second)
	}
	asked := 0
	st := &infraStatus{}
	out, text := st.externalCheck(ctx, "ns", "valkey", "another-name-for-the-victim:6379/u", true, func(context.Context) error { asked++; return nil })
	if out != outcomeFailed || asked != 0 || !strings.Contains(text, "next check at") || st.retry < 30*time.Minute {
		t.Errorf("a namespace over its failures: %v, asked %d, %q, retry %v", out, asked, text, st.retry)
	}
	if out, _ := (&infraStatus{}).externalCheck(ctx, "other", "valkey", "x:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Error("the budget of a namespace is the budget of another")
	}
	now = now.Add(time.Hour)
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", "another-name-for-the-victim:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Error("the window does not give the failures back")
	}
}

// A check that the deadline of the pass cut says that it ran out of time and starts no wait; one whose reconcile was stopped says
// nothing and starts none (lsn-security I16).
func TestACutCheckIsNoFailure(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	ctx := withProbeBudget(context.Background(), 20*time.Millisecond)
	st := &infraStatus{}
	out, _ := st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(c context.Context) error {
		select {
		case <-c.Done():
			return c.Err()
		case <-time.After(3 * time.Second):
			t.Error("the pass deadline did not cut the call")
			return nil
		}
	})
	if out != outcomeCut || len(st.notReady) != 1 || !strings.Contains(st.notReady[0], "ran out of time") || len(externalBackoff.entries) != 0 {
		t.Errorf("a check cut by the deadline: %v, %v, %d waits", out, st.notReady, len(externalBackoff.entries))
	}
	stopped, cancel := context.WithCancel(context.Background())
	st = &infraStatus{}
	out, _ = st.externalCheck(stopped, "ns", "valkey", "h:6379/u", true, func(c context.Context) error { cancel(); return errors.New("canceled") })
	if out != outcomeCut || len(st.notReady) != 0 || len(externalBackoff.entries) != 0 {
		t.Errorf("a check of a reconcile that was stopped: %v, %v, %d waits", out, st.notReady, len(externalBackoff.entries))
	}
}

// A recorded identity of the cluster is never replaced by none, a record without one is given the identity of the cluster that the owner
// controls and of no other, and nothing is made again from a record that has none (lsn-security B10).
func TestTheIdentityOfTheClusterIsNeverLost(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	mine := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "acme-ns", UID: "acme-uid"}}
	in := func(record *lasuitev1alpha1.BackupRecord) placeInput {
		return placeInput{Owner: mine, StoreNamespace: "acme-ns", StoreName: "s", ClusterName: "acme-postgresql", Record: record,
			Backup:        lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://shared", CredentialsSecretRef: corev1.LocalObjectReference{Name: "k"}},
			SecretVersion: "8", Reach: func(context.Context, infra.BackupLocation) (reach, time.Duration, error) { return reachOK, 0, nil }}
	}
	// No cluster: the record that is written keeps the identity that it had.
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	got, err := placeBackup(context.Background(), c, in(&lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7",
		CredentialsSecretName: "k", ClusterUID: "uid-1"}))
	if err != nil || got.record.ClusterUID != "uid-1" {
		t.Errorf("no cluster: recorded %q (err %v), want the identity that was recorded", got.record.ClusterUID, err)
	}
	// Stamping.
	forged := cluster(nil) // a cluster that a team made: no controller reference
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(forged).Build()
	record := &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared"}
	if err := stampClusterUID(context.Background(), c, mine, "acme-ns", "acme-postgresql", record); err != nil || record.ClusterUID != "" {
		t.Errorf("the identity of a cluster that the owner does not control was recorded: %q (err %v)", record.ClusterUID, err)
	}
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(clusterWithUID(mine, "uid-5")).Build()
	if err := stampClusterUID(context.Background(), c, mine, "acme-ns", "acme-postgresql", record); err != nil || record.ClusterUID != "uid-5" {
		t.Errorf("the identity of the cluster of the owner was not recorded: %q (err %v)", record.ClusterUID, err)
	}
	record.ClusterUID = "uid-1"
	if err := stampClusterUID(context.Background(), c, mine, "acme-ns", "acme-postgresql", record); err != nil || record.ClusterUID != "uid-1" {
		t.Errorf("a recorded identity was replaced: %q (err %v)", record.ClusterUID, err)
	}
}

// An object store that cannot be made again is said in a condition of its own, which the Suite does not stop for, and the key warning
// stays beside it (lsn-security I14).
func TestALostStoreThatCannotBeRestoredIsSaid(t *testing.T) {
	var conditions []metav1.Condition
	setBackupConditions(&conditions, 1, backupPlace{keep: true, warning: warnKey, running: true, restoreBlocked: "no key"})
	lost := meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupStoreLost)
	if lost == nil || lost.Status != metav1.ConditionTrue || !strings.Contains(lost.Message, "no key") {
		t.Errorf("the lost store: %+v", lost)
	}
	if meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupKeyUnverified) == nil {
		t.Error("the warning about the key is hidden by the lost store")
	}
	setBackupConditions(&conditions, 2, backupPlace{})
	if meta.FindStatusCondition(conditions, lasuitev1alpha1.ConditionBackupStoreLost) != nil {
		t.Error("the condition stays after the store is back")
	}
}

// A lost object store that cannot be made again is said, and the reconcile of the Keycloak database goes on: one store must not freeze the
// identity of every Suite of the platform (lsn-security I14, I16).
func TestALostStoreOfTheKeycloakDatabaseDoesNotStopTheReconcile(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "dev-uid"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev", Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Database: &lasuitev1alpha1.KeycloakDatabase{Managed: true,
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://shared",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-s3"}}}}}},
		// A record of an earlier candidate: it holds no name of the Secret, and the Secret has changed since.
		Status: lasuitev1alpha1.SuitePlatformStatus{KeycloakBackup: &lasuitev1alpha1.BackupRecord{
			DestinationPath: "s3://shared", SecretVersion: "4", ClusterUID: "cluster-uid"}}}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-s3", ResourceVersion: "5"},
		Data: map[string][]byte{infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("rotated")}}
	running := &unstructured.Unstructured{}
	running.SetGroupVersionKind(infra.CNPGCluster)
	running.SetNamespace("lasuite-dev")
	running.SetName(identity.DatabaseClusterName("dev"))
	running.SetUID("cluster-uid")
	yes := true
	running.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "SuitePlatform", Name: "dev",
		UID: "dev-uid", Controller: &yes}})
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret, running).Build()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme, Providers: platform.StaticProviders{infra.ProviderBarmanCloud: true,
		infra.ProviderCNPG: true}, S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		return infra.S3Bucket{}, nil
	}}
	resetBucketChecks()
	msg, retry, _, err := r.reconcileDatabaseBackup(context.Background(), sp)
	if err != nil || msg != "" || retry != 0 {
		t.Fatalf("a lost store that is not made again stops the reconcile: msg %q, retry %v, err %v", msg, retry, err)
	}
	if lost := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionBackupStoreLost); lost == nil {
		t.Errorf("the lost store is not said: %+v", sp.Status.Conditions)
	}
	if ready := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); ready != nil {
		t.Errorf("IdentityReady was set by it: %+v", ready)
	}
}

// Only the success of the same target starts the wait again (lsn-security B9).
func TestACheckThatAnswersStartsItsWaitAgain(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	previous := externalBackoff.now
	externalBackoff.now = func() time.Time { return now }
	defer func() { externalBackoff.now = previous }()
	ctx := context.Background()
	boom := errors.New("refused")
	st := &infraStatus{}
	st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return boom })
	now = now.Add(time.Minute + time.Second)
	st = &infraStatus{}
	st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return boom }) // two minutes
	now = now.Add(2*time.Minute + time.Second)
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Fatal("a check that is asked again after its wait, and answers, is ok")
	}
	st = &infraStatus{}
	st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return boom })
	if st.retry != time.Minute {
		t.Errorf("after a success the wait starts from a minute again: %v", st.retry)
	}
}
