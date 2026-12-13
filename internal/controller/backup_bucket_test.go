/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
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
		return lasuitev1alpha1.DatabaseBackup{DestinationPath: dest, EndpointURL: endpoint}
	}
	const prefixed = "acme-ns/acme"
	type want struct {
		refusal              string // a part of the refusal; empty when the settings are accepted
		suffix               string
		legacy, keep         bool
		pending, unreachable bool
		asks                 int    // how many times the service is asked for the bucket
		record               string // the destination that is recorded
	}
	for _, tc := range []struct {
		name    string
		backup  lasuitev1alpha1.DatabaseBackup
		objects []client.Object
		record  *lasuitev1alpha1.BackupRecord
		version string // the version of the Secret of the key; "" while it is not there
		answer  reach  // what the service says
		want    want
	}{
		{name: "a new bucket is opened with the key, and recorded", backup: settings("s3://acme-backups", ""), version: "7", answer: reachOK,
			want: want{asks: 1, record: "s3://acme-backups"}},
		{name: "the slash and the case of a bucket do not matter", backup: settings("s3://Acme-Backups/", ""), version: "7", answer: reachOK,
			want: want{asks: 1, record: "s3://Acme-Backups"}},
		{name: "a path is refused for a new database", backup: settings("s3://shared/acme", ""), version: "7", answer: reachOK,
			want: want{refusal: `destinationPath "s3://shared/acme" has a path`}},
		{name: "a cluster that has no record and no object store is a new database: a path is refused (nobody holds a bucket by it)",
			backup: settings("s3://victim/x", ""), version: "7", answer: reachOK, objects: []client.Object{cluster("acme-ns", "acme-postgresql", mine)},
			want: want{refusal: "has a path"}},
		{name: "a destination that is not S3 is refused", backup: settings("gs://x", ""), version: "7", answer: reachOK,
			want: want{refusal: "does not start with s3://"}},
		{name: "a key that does not open the bucket is refused with words that tell nothing", backup: settings("s3://shared", ""),
			version: "7", answer: reachNo, want: want{asks: 1, refusal: "cannot be reached with the key", unreachable: true}},
		{name: "a key that is not there yet decides nothing, and the service is not asked", backup: settings("s3://shared", ""),
			want: want{pending: true}},
		{name: "another database in the same bucket is nothing to the operator: the key decides", backup: settings("s3://shared", ""),
			version: "7", answer: reachOK, objects: []client.Object{store("other-ns", "other-postgresql-backup", "s3://shared", theirs)},
			want: want{asks: 1, record: "s3://shared"}},

		{name: "a database that predates the record keeps the prefix that v0.10 added, with no question",
			backup: settings("s3://shared/lab/", ""), answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    want{suffix: prefixed, legacy: true, record: "s3://shared/lab/acme-ns/acme"}},
		{name: "a bare bucket that v0.10 completed keeps the completed path", backup: settings("s3://shared", ""), answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/acme-ns/acme", mine)},
			want:    want{suffix: prefixed, legacy: true, record: "s3://shared/acme-ns/acme"}},
		{name: "the record keeps a lost object store at the old path", backup: settings("s3://shared/lab", ""), answer: reachNo,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared/lab/acme-ns/acme", Prefixed: true},
			want:   want{suffix: prefixed, legacy: true, record: "s3://shared/lab/acme-ns/acme"}},
		{name: "a cluster alone does not make a database legacy (M1)", backup: settings("s3://victim/x", ""), version: "7", answer: reachOK,
			objects: []client.Object{cluster("acme-ns", "acme-postgresql", mine)}, want: want{refusal: "has a path"}},
		{name: "an object store that the Suite does not control is not the record of the Suite", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", nil)}, want: want{refusal: "has a path"}},
		{name: "a record that says own bucket does not make a prefixed settings legacy", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want: want{refusal: "has a path"}},
		{name: "a record that says own bucket is believed over the path of an object store", backup: settings("s3://shared/lab", ""),
			version: "7", answer: reachOK, record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared/lab/acme-ns/acme", SecretVersion: "7"},
			want: want{refusal: "has a path"}},
		{name: "a legacy database whose destination is edited is a new destination, asked and not a prefix",
			backup: settings("s3://elsewhere", ""), version: "7", answer: reachOK,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    want{asks: 1, record: "s3://elsewhere"}},
		{name: "a legacy database moved to a bucket that its key does not open is refused, and nothing is applied",
			backup: settings("s3://elsewhere", ""), version: "7", answer: reachNo,
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/lab/acme-ns/acme", mine)},
			want:    want{asks: 1, refusal: "cannot be reached", unreachable: true}},

		{name: "settings that do not parse leave the object store that runs as it is (S2)", backup: settings("shared", ""),
			objects: []client.Object{store("acme-ns", storeName, "s3://shared/acme-ns/acme", mine)}, want: want{keep: true, legacy: true}},
		{name: "settings that do not parse leave a recorded database as it is", backup: settings("shared", ""),
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"}, want: want{keep: true}},
		{name: "settings that do not parse are refused for a new database", backup: settings("shared", ""),
			want: want{refusal: "does not start with s3://"}},

		{name: "a bucket that was opened by this key is not asked again, though the service would refuse now",
			backup: settings("s3://shared", ""), version: "7", answer: reachNo,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   want{record: "s3://shared"}},
		{name: "an edit of the Secret asks again", backup: settings("s3://shared", ""), version: "8", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   want{asks: 1, record: "s3://shared"}},
		{name: "another endpoint asks again", backup: settings("s3://shared", "https://s3.example.com"), version: "7", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   want{asks: 1, record: "s3://shared"}},
		{name: "another bucket asks again", backup: settings("s3://other", ""), version: "7", answer: reachOK,
			record: &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://shared", SecretVersion: "7"},
			want:   want{asks: 1, record: "s3://other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.objects...).Build()
			asks := 0
			got, err := placeBackup(context.Background(), c, placeInput{Owner: mine, StoreNamespace: "acme-ns", StoreName: storeName,
				Record: tc.record, Backup: tc.backup, LegacySuffix: prefixed, SecretVersion: tc.version,
				Reach: func(context.Context, infra.BackupLocation) (reach, error) { asks++; return tc.answer, nil }})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want.refusal == "" && got.refusal != "" || tc.want.refusal != "" && !strings.Contains(got.refusal, tc.want.refusal) {
				t.Fatalf("refusal %q, want one with %q", got.refusal, tc.want.refusal)
			}
			if strings.Contains(got.refusal, "used") || strings.Contains(got.refusal, "other-ns") {
				t.Errorf("the refusal speaks of who uses a bucket: %q", got.refusal)
			}
			if got.legacy != tc.want.legacy || got.suffix != tc.want.suffix || got.keep != tc.want.keep || got.pending != tc.want.pending ||
				got.unreachable != tc.want.unreachable {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
			if asks != tc.want.asks {
				t.Errorf("the service was asked %d times, want %d", asks, tc.want.asks)
			}
			if tc.want.record != "" && got.record.DestinationPath != tc.want.record {
				t.Errorf("recorded %q, want %q", got.record.DestinationPath, tc.want.record)
			}
			if tc.want.record != "" && got.record.Prefixed != tc.want.legacy {
				t.Errorf("recorded prefixed = %v, want %v", got.record.Prefixed, tc.want.legacy)
			}
		})
	}
}

// cluster is the CloudNativePG cluster of a database, controlled by owner when it is given.
func cluster(namespace, name string, owner *lasuitev1alpha1.Suite) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(infra.CNPGCluster)
	u.SetNamespace(namespace)
	u.SetName(name)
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
		msg, retry, err := r.reconcileDatabaseBackup(context.Background(), sp)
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
// condition, over the generic one of a failed check.
func TestAnUnreachableBucketHasItsOwnReason(t *testing.T) {
	st := &infraStatus{checkFailed: []string{"postgresql: backup: the bucket cannot be reached"},
		checkReason: lasuitev1alpha1.ReasonBackupBucketUnreachable}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonBackupBucketUnreachable {
		t.Errorf("reason %q", c.Reason)
	}
	st = &infraStatus{checkFailed: []string{"postgresql: something else"}}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonComponentCheckFailed {
		t.Errorf("reason %q", c.Reason)
	}
	// A missing provider still comes first.
	st = &infraStatus{providerMissing: []string{"postgresql: CloudNativePG is not installed"},
		checkFailed: []string{"x"}, checkReason: lasuitev1alpha1.ReasonBackupBucketUnreachable}
	if c := st.condition(1); c.Reason != lasuitev1alpha1.ReasonProviderMissing {
		t.Errorf("reason %q", c.Reason)
	}
}

// TestEveryFailureIsTheSameAnswer checks bucketReach: the key and the region of the Secret go to the service, a timeout, a refused key,
// a missing bucket and a service that the platform does not list are the same answer, and two namespaces that name their Secret the
// same get separate answers.
func TestEveryFailureIsTheSameAnswer(t *testing.T) {
	secret := func(namespace string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "s3"}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk"), "AWS_REGION": []byte("eu-west-3")}}
	}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b", CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
	want := infra.BackupLocation{Bucket: "b"}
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
		got, err := bucketReach(inspect, secret("ns"), backup, nil)(context.Background(), want)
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
		got, _ := bucketReach(inspect, secret(ns), backup, nil)(context.Background(), want)
		if (got == reachOK) != opened[ns] {
			t.Errorf("%s: %v, the verdict of the other namespace was used", ns, got)
		}
	}
}

// TestTheEndpointsOfThePlatformAreTheOnesCalled checks that a service that the platform does not list gets no request at all, and that
// the answer is the one of any other failure; AWS is always allowed (the operator is not a way to call where a team points).
func TestTheEndpointsOfThePlatformAreTheOnesCalled(t *testing.T) {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3"},
		Data: map[string][]byte{infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("sk")}}
	allowed := []string{"https://s3.example.com/", "http://minio.storage.svc:9000"}
	for name, tc := range map[string]struct {
		endpoint string
		want     reach
		calls    int
	}{
		"AWS, with no endpoint":     {"", reachOK, 1},
		"AWS, regional":             {"https://s3.eu-west-3.amazonaws.com", reachOK, 1},
		"a service of the list":     {"https://S3.example.com", reachOK, 1},
		"a plain-HTTP one, listed":  {"http://minio.storage.svc:9000", reachOK, 1},
		"the same host, plain HTTP": {"http://s3.example.com", reachNo, 0},
		"another service":           {"https://s3.other.example.com", reachNo, 0},
		"the metadata service":      {"http://169.254.169.254", reachNo, 0},
		"the loopback":              {"http://127.0.0.1:8080", reachNo, 0},
		"a service of the cluster":  {"http://kubernetes.default.svc:443", reachNo, 0},
		"a load balancer of AWS":    {"https://evil.eu-west-3.elb.amazonaws.com", reachNo, 0},
		"GovCloud":                  {"https://s3.us-gov-west-1.amazonaws.com", reachNo, 0},
	} {
		resetBucketChecks()
		calls := 0
		inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls++
			return infra.S3Bucket{Exists: true}, nil
		}
		backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b", EndpointURL: tc.endpoint,
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}
		want, err := infra.BackupSettingsLocation(backup)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		reached := bucketReach(inspect, secret, backup, func(l infra.BackupLocation) bool { return infra.BackupEndpointAllowed(l, allowed) })
		got, err := reached(context.Background(), want)
		if err != nil || got != tc.want || calls != tc.calls {
			t.Errorf("%s: %v %v, %d calls; want %v and %d calls", name, got, err, calls, tc.want, tc.calls)
		}
	}
}

// TestTheMemoryOfTheAnswers checks the cache of the answers: a floor of a minute for a key, one call at a time for a key, a limit on
// the number of answers and on their age.
func TestTheMemoryOfTheAnswers(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := newBucketChecks()
	c.now = func() time.Time { return now }

	// The floor: the same key is not asked twice within a minute, whatever the answer, and is asked again after.
	calls := 0
	probe := func(ok bool) func() bool { return func() bool { calls++; return ok } }
	if c.check("a", probe(false)) || c.check("a", probe(true)) || calls != 1 {
		t.Errorf("within the minute: %d calls", calls)
	}
	now = now.Add(2 * time.Minute)
	if !c.check("a", probe(true)) || calls != 2 {
		t.Errorf("after the minute: %d calls", calls)
	}

	// One call at a time for a key: the callers that arrive while it is under way wait for its answer.
	c = newBucketChecks()
	c.now = func() time.Time { return now }
	var inside, max atomic.Int32
	release := make(chan struct{})
	var group sync.WaitGroup
	results := make([]bool, 8)
	for i := range results {
		group.Add(1)
		go func() {
			defer group.Done()
			results[i] = c.check("k", func() bool {
				if n := inside.Add(1); n > max.Load() {
					max.Store(n)
				}
				<-release
				inside.Add(-1)
				return true
			})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	group.Wait()
	if max.Load() != 1 {
		t.Errorf("%d calls at the same time for one key", max.Load())
	}
	for i, ok := range results {
		if !ok {
			t.Errorf("caller %d did not get the answer", i)
		}
	}

	// The number of answers and their age are bounded: a team that cycles bucket names cannot grow the memory.
	c = newBucketChecks()
	c.now = func() time.Time { return now }
	for i := range bucketCheckMax + 50 {
		now = now.Add(time.Millisecond)
		c.check(strings.Repeat("k", i+1), func() bool { return true })
	}
	if len(c.byKey) != bucketCheckMax || c.order.Len() != bucketCheckMax {
		t.Errorf("%d answers kept, want %d", len(c.byKey), bucketCheckMax)
	}
	now = now.Add(bucketCheckKeep + time.Second)
	c.check("fresh", func() bool { return true })
	if len(c.byKey) != 1 {
		t.Errorf("%d answers after the keeping time is over, want only the new one", len(c.byKey))
	}
}
