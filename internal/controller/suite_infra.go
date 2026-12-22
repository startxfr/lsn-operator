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
	"net/url"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// Requeue delays of the infrastructure: while a component is not ready, and once every
// component is ready (external components are checked again).
const (
	infraWaitDelay   = 15 * time.Second
	infraResyncDelay = 10 * time.Minute
)

// infraStatus collects the problems of the components of a Suite. The reason of the
// condition is the most serious one: a missing provider, then a failed check, then a
// component that is not ready yet.
type infraStatus struct {
	providerMissing, checkFailed, notReady []string
	// backupUnreachable is true when the failed check is that the key of the backups does not open its bucket, and nothing else
	// failed: the reason of the condition is then BackupBucketUnreachable, in place of ComponentCheckFailed.
	backupUnreachable bool
	// notVersioned is true when a failed check is that the documents bucket of Grist is not versioned, or that its versioning cannot be read:
	// with no other failed check, the reason of the condition is BucketNotVersioned.
	notVersioned bool
	// backup is how the backups of the PostgreSQL are placed, once it was decided this pass: the warnings about them (a prefix, a key
	// that does not open the bucket, settings that were not applied) are set or removed only then, so that an early return (a
	// missing Secret, a provider that is missing, a refusal) does not make them flap while the old store keeps archiving.
	backup *backupPlace
	// backupChecked is true when the operator makes no backup of the database this pass: the warnings are removed.
	backupChecked bool
	// retry is when to look again, sooner than the usual delay, when a question to the service waits for its floor or a key that
	// does not open its bucket is to be asked again.
	retry time.Duration
	// cuts is how many checks of the pass were cut: the Suite is asked again after a delay that grows while they are (cutDelays).
	cuts int
}

// outOfTime says, when the checks of the pass have used the time of the pass, that the check of component is not made and is asked
// again in a moment: it is not a failure of the service, and a service that does not answer never makes the other checks of the Suite
// fail.
func (st *infraStatus) outOfTime(ctx context.Context, component string) bool {
	if budgetLeft(ctx) {
		return false
	}
	st.cut(component)
	return true
}

// cut says that the checks of the pass had no time for component: it is asked again in a moment, and it did not fail.
func (st *infraStatus) cut(component string) {
	st.notReady = append(st.notReady, component+": the checks of this pass ran out of time, they are asked again in a moment")
	st.cuts++
}

func (st *infraStatus) ready() bool {
	return len(st.providerMissing)+len(st.checkFailed)+len(st.notReady) == 0
}

// condition returns InfrastructureReady for the problems found.
func (st *infraStatus) condition(generation int64) metav1.Condition {
	return st.conditionOf(lasuitev1alpha1.ConditionInfrastructureReady, generation,
		"the components are ready and the connection Secrets are written")
}

// conditionOf returns a condition of type t for the problems found, with the message ok
// when there is none.
func (st *infraStatus) conditionOf(t string, generation int64, ok string) metav1.Condition {
	c := metav1.Condition{Type: t, ObservedGeneration: generation, Status: metav1.ConditionFalse}
	all := append(append(append([]string{}, st.providerMissing...), st.checkFailed...), st.notReady...)
	switch {
	case len(st.providerMissing) > 0:
		c.Reason = lasuitev1alpha1.ReasonProviderMissing
	case len(st.checkFailed) > 0:
		c.Reason = lasuitev1alpha1.ReasonComponentCheckFailed
		if st.backupUnreachable && len(st.checkFailed) == 1 {
			c.Reason = lasuitev1alpha1.ReasonBackupBucketUnreachable
		}
		if st.notVersioned && len(st.checkFailed) == 1 {
			c.Reason = lasuitev1alpha1.ReasonBucketNotVersioned
		}
	case len(st.notReady) > 0:
		c.Reason = lasuitev1alpha1.ReasonComponentNotReady
	default:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled, ok
		return c
	}
	c.Message = strings.Join(all, "; ")
	return c
}

// reconcileInfra provides the components that the enabled apps need and writes their
// connection Secrets (ADR-0005, ADR-0015). OpenSearch reports in SearchReady instead of
// InfrastructureReady: Messages runs without search, so a search problem does not make
// the Suite unavailable.
func (r *SuiteReconciler) reconcileInfra(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, providerProblems map[lasuitev1alpha1.ComponentKind]string) (time.Duration, error) {
	comps := infra.Effective(sp.Spec.Components, s.Spec.Components)
	st, search, gr := &infraStatus{}, &infraStatus{}, &infraStatus{}
	// The probes of the services that a team names, in this pass, share a budget of time: a service that does not answer never holds
	// the worker for more than that.
	ctx = withProbeBudget(ctx, probePassBudget)
	for _, kind := range infra.Needed(r.infraApps(s, sp)) {
		if kind == lasuitev1alpha1.ComponentOpenSearch {
			if msg := providerProblems[kind]; msg != "" {
				search.providerMissing = append(search.providerMissing, msg)
			} else if err := r.reconcileOpenSearch(ctx, s, sp, comps[kind], search); err != nil {
				return 0, err
			}
			continue
		}
		if msg := providerProblems[kind]; msg != "" {
			st.providerMissing = append(st.providerMissing, msg)
			continue
		}
		var err error
		switch kind {
		case lasuitev1alpha1.ComponentPostgreSQL:
			err = r.reconcilePostgreSQL(ctx, s, sp, comps[kind], st)
		case lasuitev1alpha1.ComponentValkey:
			err = r.reconcileValkey(ctx, s, sp, comps[kind], st, gr)
		case lasuitev1alpha1.ComponentObjectStorage:
			err = r.reconcileObjectStorage(ctx, s, sp, comps[kind], st, gr)
		}
		if err != nil {
			return 0, err
		}
	}
	if !slices.Contains(infra.Needed(r.infraApps(s, sp)), lasuitev1alpha1.ComponentPostgreSQL) {
		// No app needs the database: nothing is backed up, and nothing is recorded about it.
		s.Status.Backup, st.backupChecked = nil, true
	}
	meta.SetStatusCondition(&s.Status.Conditions, st.condition(s.Generation))
	switch {
	case st.backup != nil:
		setBackupConditions(&s.Status.Conditions, s.Generation, *st.backup)
	case st.backupChecked:
		removeBackupConditions(&s.Status.Conditions)
	}
	// The part of the infrastructure that only Grist needs (its Valkey and its bucket) is told apart: it holds Grist, not the other apps.
	if msg := gristPlatformDefaultRefusal(sp, s.Spec.Components); msg != "" && r.EnableGrist && infra.GristEnabled(s.Spec.Apps) {
		// D2: nothing is made for Grist, and the condition says why. The other apps keep their state.
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionGristInfrastructureReady, Status: metav1.ConditionFalse,
			Reason: lasuitev1alpha1.ReasonPlatformDefaultServiceRefused, Message: msg, ObservedGeneration: s.Generation})
	} else if infra.GristEnabled(r.infraApps(s, sp)) {
		meta.SetStatusCondition(&s.Status.Conditions, gr.conditionOf(lasuitev1alpha1.ConditionGristInfrastructureReady,
			s.Generation, "the Valkey and the documents bucket of Grist are ready and its connection Secrets are written"))
	} else {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady)
	}
	if messagesEnabled(s) {
		meta.SetStatusCondition(&s.Status.Conditions, search.conditionOf(lasuitev1alpha1.ConditionSearchReady,
			s.Generation, "OpenSearch is ready and the search connection Secret is written"))
	} else {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady)
	}
	// A pass whose checks were cut is asked again after a delay that grows, in place of the usual one, so that a service that never
	// answers costs a worker a pass every five minutes in the end, not every few seconds; a pass with no cut gives the delay back.
	// What a service that waits for its own time says (st.retry) still comes first.
	delay := infraWaitDelay
	if st.ready() && search.ready() && gr.ready() {
		delay = infraResyncDelay
	}
	suiteKey := s.Namespace + "/" + s.Name
	if st.cuts+search.cuts+gr.cuts > 0 {
		delay = cuts.next(suiteKey)
	} else {
		cuts.reset(suiteKey)
	}
	return sooner(delay, sooner(st.retry, gr.retry)), nil
}

// reconcilePostgreSQL provides the databases of the enabled apps: a CloudNativePG cluster
// of the Suite, or an external server checked by logging in to each database.
func (r *SuiteReconciler) reconcilePostgreSQL(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	if !c.Managed {
		st.backupChecked = true // no backup of the operator: nothing to say about it, and no record
		s.Status.Backup = nil
		return r.externalPostgreSQL(ctx, s, sp, c, st)
	}
	dbs := infra.Databases(r.infraApps(s, sp), nil)
	host := infra.ClusterHost(s.Namespace, s.Name)

	// The apps verify the server against the CA of the cluster, once CloudNativePG made it.
	tlsCfg := infra.DatabaseTLS{}
	ca, err := r.secretKey(ctx, s.Namespace, infra.ClusterCASecretName(s.Name), infra.KeyCACert)
	if err != nil {
		return err
	}
	if len(ca) > 0 {
		tlsCfg = infra.DatabaseTLS{Mode: infra.SSLModeVerifyFull, CA: ca}
	}

	// The database Secret of an app also holds its role password, which is generated once.
	passwords := map[string]string{}
	for _, role := range infra.Roles(dbs) {
		pw, err := r.secretKey(ctx, s.Namespace, infra.SecretName(s.Name, role, infra.ConnectionDatabase), "password")
		if err != nil {
			return err
		}
		if len(pw) == 0 {
			pw = []byte(infra.Password())
		}
		passwords[role] = string(pw)
	}
	for _, db := range dbs {
		name := infra.SecretName(s.Name, db.App, db.Connection)
		secret := infra.ConnectionSecret(s.Namespace, name, s.Name, infra.DatabaseConnection{
			Host: host, Port: infra.PostgreSQLPort, Database: db, Username: db.Role,
			Password: passwords[db.Role], TLS: tlsCfg,
		}, db.Connection == infra.ConnectionDatabase)
		if err := r.applyOwned(ctx, s, secret); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}

	cluster, err := infra.PostgreSQLCluster(s.Namespace, s.Name,
		infra.Image(infra.EnvPostgreSQLImage, infra.PostgreSQLImage), c, dbs,
		infra.MergePlacement(sp.Spec.Placement, s.Spec.Placement))
	if err != nil {
		return err
	}
	if ok, err := r.reconcileBackupStore(ctx, s, sp, c, st); err != nil || !ok {
		return err
	}
	if err := r.applyOwned(ctx, s, cluster); err != nil {
		return fmt.Errorf("apply the PostgreSQL cluster: %w", err)
	}
	for _, db := range dbs {
		if err := r.applyOwned(ctx, s, infra.PostgreSQLDatabase(s.Namespace, s.Name, db)); err != nil {
			return fmt.Errorf("apply database %s: %w", db.Database, err)
		}
	}

	// Read back from the API server after the apply, not from the cache (S3 of the G1 audit of lsn-security).
	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.CNPGCluster)
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(cluster), observed); err != nil {
		return err
	}
	if ok, msg := infra.ClusterReady(observed, infra.Roles(dbs)); !ok {
		st.notReady = append(st.notReady, "postgresql: "+msg)
		return nil
	}
	for _, db := range dbs {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(infra.CNPGDatabase)
		key := client.ObjectKey{Namespace: s.Namespace, Name: infra.DatabaseObjectName(s.Name, db.Database)}
		if err := r.Get(ctx, key, obj); err != nil {
			return err
		}
		if ok, msg := infra.DatabaseReady(obj); !ok {
			st.notReady = append(st.notReady, "postgresql: "+msg)
		}
	}
	if tlsCfg.Mode == "" {
		st.notReady = append(st.notReady, fmt.Sprintf("postgresql: waiting for the CA of the cluster (Secret %s)",
			infra.ClusterCASecretName(s.Name)))
	}
	return nil
}

// externalPostgreSQL checks an external server: one login per database, with the
// credentials of the component, then writes the connection Secrets.
func (r *SuiteReconciler) externalPostgreSQL(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	fail := func(format string, args ...any) error {
		st.checkFailed = append(st.checkFailed, "postgresql: "+fmt.Sprintf(format, args...))
		return nil
	}
	endpoint, err := infra.ParseEndpoint(c.External.Endpoint, infra.PostgreSQLPort)
	if err != nil {
		return fail("%v", err)
	}
	ns := infra.ExternalNamespace(s.Spec.Components, lasuitev1alpha1.ComponentPostgreSQL, s.Namespace, sp.Spec.Namespace)
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: ns, Name: c.External.CredentialsSecretRef.Name}
	if err := r.Get(ctx, key, creds); err != nil {
		if apierrors.IsNotFound(err) {
			return fail("credentials Secret %s not found", key)
		}
		return err
	}
	user, password := string(creds.Data["username"]), string(creds.Data["password"])
	if user == "" || password == "" {
		return fail("credentials Secret %s needs the keys username and password", key)
	}
	tlsCfg := infra.DatabaseTLS{Mode: infra.SSLMode(c.External)}
	if ref := c.External.CASecretRef; ref != nil {
		caKey := client.ObjectKey{Namespace: ns, Name: ref.Name}
		ca, err := r.secretKey(ctx, ns, ref.Name, infra.KeyCACert)
		if err != nil {
			return err
		}
		if len(ca) == 0 {
			return fail("CA Secret %s not found or without the key %s", caKey, infra.KeyCACert)
		}
		tlsCfg.CA = ca
	}
	login := r.PostgreSQLLogin
	if login == nil {
		login = infra.PostgreSQLLogin
	}
	// The logins of the pass are under the deadline of the pass: a server that answers slowly to each of them does not hold the worker.
	for _, db := range infra.Databases(r.infraApps(s, sp), c.External.Settings) {
		outcome, text := st.externalCheckWith(ctx, s.Namespace, "postgresql", fmt.Sprintf("%s:%d/%s/%s", endpoint.Host, endpoint.Port, user, db.Database),
			verdictInputs(endpoint.Host, fmt.Sprint(endpoint.Port), db.Database, user, password, tlsCfg.Mode, string(tlsCfg.CA)),
			ns == s.Namespace, func(c context.Context) error {
				return login(c, infra.PostgreSQLTarget{Host: endpoint.Host, Port: endpoint.Port, Database: db.Database,
					User: user, Password: password, TLS: tlsCfg})
			})
		switch outcome {
		case outcomeFailed:
			return fail("%s", text)
		case outcomeCut:
			return nil
		}
		name := infra.SecretName(s.Name, db.App, db.Connection)
		secret := infra.ConnectionSecret(s.Namespace, name, s.Name, infra.DatabaseConnection{
			Host: endpoint.Host, Port: endpoint.Port, Database: db, Username: user, Password: password, TLS: tlsCfg,
		}, false)
		if err := r.applyOwned(ctx, s, secret); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}
	return nil
}

// reconcileValkey provides the caches of the enabled apps: the Valkey cache, and the
// durable Valkey when Docs is enabled, built in or external; and the Valkey of Grist, which is a third instance
// of its own, built in only, whose password only Grist gets (ADR-0031).
func (r *SuiteReconciler) reconcileValkey(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st, gr *infraStatus) error {
	if !infra.ValkeyNeeded(r.infraApps(s, sp)) {
		return nil
	}
	if infra.SharedValkeyNeeded(r.infraApps(s, sp)) {
		if err := r.reconcileSharedValkey(ctx, s, sp, c, st); err != nil {
			return err
		}
	}
	if infra.GristEnabled(r.infraApps(s, sp)) {
		return r.reconcileGristValkey(ctx, s, sp, c, gr)
	}
	return nil
}

// reconcileGristValkey provides the Valkey of Grist and its connection Secret. Grist records in Valkey which worker serves which
// document, and keeps the sessions of its users there: it has an instance of its own per Suite, built in whatever the Valkey component of
// the Suite or of the platform says, with a password of its own that is in no other connection Secret, never a database index of the
// cache or of the durable instance, and never an external server (the credentials of an external Valkey are one set for the whole Suite,
// shared with the other apps).
func (r *SuiteReconciler) reconcileGristValkey(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	// The component may be an external server: its endpoint and credentials are not read here, and the API allows no instances, storage or
	// resources on an external component, so the built-in instance gets the defaults.
	// The memory limit and the maxmemory of this instance are the operator's, not the component's (D3): noeviction and the append-only file must not fill the volume or the node.
	password, err := r.managedValkey(ctx, s, sp, infra.GristValkeySized(c), infra.ValkeyGrist, st)
	if err != nil {
		return err
	}
	name := infra.SecretName(s.Name, release.AppGrist, infra.ConnectionCache)
	valkeyURL := infra.ValkeyURL(infra.ValkeyHost(s.Namespace, s.Name, infra.ValkeyGrist), infra.ValkeyPort, "default", password,
		infra.CacheDatabase(infra.ValkeyGrist, release.AppGrist))
	if err := r.applyOwned(ctx, s, infra.CacheSecret(s.Namespace, name, s.Name, valkeyURL)); err != nil {
		return fmt.Errorf("apply Secret %s: %w", name, err)
	}
	return nil
}

// reconcileSharedValkey provides the cache and the durable instances of Docs, Drive, Messages and the file scanner.
func (r *SuiteReconciler) reconcileSharedValkey(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st *infraStatus) error {
	apps := infra.CacheApps(r.infraApps(s, sp))
	// Every app with Celery keeps its task queues in the durable instance.
	instances := []string{infra.ValkeyCache, infra.ValkeyDurable}

	// urls returns the URL of the database db of an instance.
	var urls func(instance string, db int) string
	if c.Managed {
		passwords := map[string]string{}
		for _, instance := range instances {
			pw, err := r.managedValkey(ctx, s, sp, c, instance, st)
			if err != nil {
				return err
			}
			passwords[instance] = pw
		}
		// The default user is named: some clients, such as valkey-cli, read an empty user
		// name in redis://:password@ as a user called "".
		urls = func(instance string, db int) string {
			return infra.ValkeyURL(infra.ValkeyHost(s.Namespace, s.Name, instance), infra.ValkeyPort, "default",
				passwords[instance], db)
		}
	} else {
		var ok bool
		var err error
		urls, ok, err = r.externalValkey(ctx, s, sp, c, instances, st)
		if err != nil || !ok {
			return err
		}
	}

	for _, app := range apps {
		for connection, instance := range map[string]string{
			infra.ConnectionCache: infra.ValkeyCache, infra.ConnectionDurableCache: infra.ValkeyDurable,
		} {
			name := infra.SecretName(s.Name, app, connection)
			secret := infra.CacheSecret(s.Namespace, name, s.Name, urls(instance, infra.CacheDatabase(instance, app)))
			if err := r.applyOwned(ctx, s, secret); err != nil {
				return fmt.Errorf("apply Secret %s: %w", name, err)
			}
		}
	}
	// The queue of the file scanner, in the durable instance only (ADR-0018).
	if enabledApp(s.Spec.Apps.FileScanner) != nil {
		name := infra.SecretName(s.Name, release.AppFileScanner, infra.ConnectionDurableCache)
		secret := infra.CacheSecret(s.Namespace, name, s.Name,
			urls(infra.ValkeyDurable, infra.CacheDatabase(infra.ValkeyDurable, release.AppFileScanner)))
		if err := r.applyOwned(ctx, s, secret); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}
	return nil
}

// managedValkey applies one built-in Valkey instance and returns its password, generated
// once.
func (r *SuiteReconciler) managedValkey(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, instance string, st *infraStatus) (string, error) {
	name := infra.ValkeyName(s.Name, instance)
	pw, err := r.secretKey(ctx, s.Namespace, name, "password")
	if err != nil {
		return "", err
	}
	password := string(pw)
	if password == "" {
		password = infra.Password()
	}
	maxMemory := infra.ValkeyMaxMemory(c)
	if err := r.applyOwned(ctx, s, infra.ValkeySecret(s.Namespace, s.Name, instance, password, maxMemory)); err != nil {
		return "", fmt.Errorf("apply Secret %s: %w", name, err)
	}
	if err := r.applyOwned(ctx, s, infra.ValkeyService(s.Namespace, s.Name, instance)); err != nil {
		return "", fmt.Errorf("apply Service %s: %w", name, err)
	}
	sts, err := infra.ValkeyStatefulSet(infra.ValkeyParams{
		Namespace: s.Namespace, Suite: s.Name, Instance: instance,
		Image:     infra.Image(infra.EnvValkeyImage, infra.ValkeyImage),
		Component: c, Config: infra.ValkeyConfig(instance, password, maxMemory),
		OpenShift: sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift,
		DeletePVC: s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete,
		Placement: infra.MergePlacement(sp.Spec.Placement, s.Spec.Placement),
	})
	if err != nil {
		return "", err
	}
	observed := &appsv1.StatefulSet{}
	err = r.Get(ctx, client.ObjectKeyFromObject(sts), observed)
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return "", err
	default:
		// The volume claim templates of a StatefulSet cannot change: a new size applies to
		// a new Suite only.
		sts.Spec.VolumeClaimTemplates = observed.Spec.VolumeClaimTemplates
	}
	if err := r.applyOwned(ctx, s, sts); err != nil {
		return "", fmt.Errorf("apply StatefulSet %s: %w", name, err)
	}
	// Read back from the API server, not from the cache: a cached copy from before the apply is ready for the generation before, and
	// would say so (S2 of the G1 audit of lsn-security).
	err = r.reader().Get(ctx, client.ObjectKeyFromObject(sts), observed)
	switch {
	case apierrors.IsNotFound(err):
		// Just created, and not served yet.
		st.notReady = append(st.notReady, fmt.Sprintf("valkey: %s: starting", name))
		return password, nil
	case err != nil:
		return "", err
	}
	if ok, msg := infra.StatefulSetReady(observed); !ok {
		st.notReady = append(st.notReady, "valkey: "+msg)
	}
	return password, nil
}

// externalValkey checks an external server, or two when settings.durableEndpoint is set,
// and returns the URLs of their databases.
func (r *SuiteReconciler) externalValkey(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, instances []string,
	st *infraStatus) (func(string, int) string, bool, error) {
	fail := func(format string, args ...any) (func(string, int) string, bool, error) {
		st.checkFailed = append(st.checkFailed, "valkey: "+fmt.Sprintf(format, args...))
		return nil, false, nil
	}
	endpoints := map[string]infra.External{}
	for _, instance := range instances {
		raw := c.External.Endpoint
		if d := c.External.Settings["durableEndpoint"]; instance == infra.ValkeyDurable && d != "" {
			raw = d
		}
		e, err := infra.ParseEndpoint(raw, infra.ValkeyPort)
		if err != nil {
			return fail("%v", err)
		}
		endpoints[instance] = e
	}
	ns := infra.ExternalNamespace(s.Spec.Components, lasuitev1alpha1.ComponentValkey, s.Namespace, sp.Spec.Namespace)
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: ns, Name: c.External.CredentialsSecretRef.Name}
	if err := r.Get(ctx, key, creds); err != nil {
		if apierrors.IsNotFound(err) {
			return fail("credentials Secret %s not found", key)
		}
		return nil, false, err
	}
	user, password := string(creds.Data["username"]), string(creds.Data["password"])
	ping := r.ValkeyPing
	if ping == nil {
		ping = infra.ValkeyPing
	}
	checked := map[infra.External]bool{}
	for _, instance := range instances {
		e := endpoints[instance]
		if checked[e] {
			continue
		}
		checked[e] = true
		outcome, text := st.externalCheckWith(ctx, s.Namespace, "valkey", fmt.Sprintf("%s:%d/%s", e.Host, e.Port, user),
			verdictInputs(e.Host, fmt.Sprint(e.Port), user, password), ns == s.Namespace,
			func(c context.Context) error {
				return ping(c, infra.ValkeyTarget{Host: e.Host, Port: e.Port, Username: user, Password: password})
			})
		switch outcome {
		case outcomeFailed:
			return fail("%s", text)
		case outcomeCut:
			return nil, false, nil
		}
	}
	return func(instance string, db int) string {
		e := endpoints[instance]
		return infra.ValkeyURL(e.Host, e.Port, user, password, db)
	}, true, nil
}

// bucketNameRefusal says what is wrong with the name of the bucket of an app, before any call ("" when nothing is). The upper-case name is refused
// as the bucket of the backups is (infra.BackupLocation), with no value: S3 names have no upper-case letter, and the service would answer for another
// name than the one written (O1, nit N2 of lsn-security). It is told where the other refusals of that app are told: only Grist waits for its own bucket.
func bucketNameRefusal(app, bucket string) string {
	switch {
	case bucket == "":
		return fmt.Sprintf("settings has no bucket.%s", app)
	case len(bucket) > infra.MaxBucketName:
		return fmt.Sprintf("settings bucket.%s is too long: a bucket has at most %d characters", app, infra.MaxBucketName)
	case bucket != strings.ToLower(bucket):
		return fmt.Sprintf("settings bucket.%s must be written in lower case: S3 names have no upper-case letter", app)
	}
	return ""
}

// reconcileObjectStorage checks the buckets of the enabled apps on an external S3
// service, and the CORS rules of the buckets that browsers upload to, then writes the
// objectStorage connection Secrets. Managed object storage is not implemented: its
// provider is reported missing before this point.
func (r *SuiteReconciler) reconcileObjectStorage(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, c lasuitev1alpha1.Component, st, gr *infraStatus) error {
	if c.Managed {
		return nil
	}
	fail := func(format string, args ...any) {
		st.checkFailed = append(st.checkFailed, "objectStorage: "+fmt.Sprintf(format, args...))
	}
	settings := c.External.Settings
	ns := infra.ExternalNamespace(s.Spec.Components, lasuitev1alpha1.ComponentObjectStorage, s.Namespace, sp.Spec.Namespace)
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: ns, Name: c.External.CredentialsSecretRef.Name}
	if err := r.Get(ctx, key, creds); err != nil {
		if apierrors.IsNotFound(err) {
			fail("credentials Secret %s not found", key)
			return nil
		}
		return err
	}
	target := infra.S3Target{
		Endpoint: c.External.Endpoint, Region: settings["region"], SignatureVersion: settings["signatureVersion"],
		AccessKeyID: string(creds.Data[infra.KeyAccessKeyID]), SecretAccessKey: string(creds.Data[infra.KeySecretAccessKey]),
	}
	if target.AccessKeyID == "" || target.SecretAccessKey == "" {
		fail("credentials Secret %s needs the keys %s and %s", key, infra.KeyAccessKeyID, infra.KeySecretAccessKey)
		return nil
	}
	if why := externalEndpointRefusal(target.Endpoint); why != "" {
		fail("%s", why)
		return nil
	}
	// The endpoint is written by a team and the operator calls it: when the platform lists the S3 services that its Suites may use,
	// another one gets no request, AWS included unless it is listed. Unset, the names that a team may use are limited as for its
	// other external services (below); the addresses that are never called stay refused in either case.
	listed := len(sp.Spec.AllowedS3Endpoints) > 0
	if listed && !infra.EndpointListed(target.Endpoint, sp.Spec.AllowedS3Endpoints) {
		fail("the endpoint of the external object storage is not one that the platform allows (allowedS3Endpoints)")
		return nil
	}
	// With no list, the names that a team may use are the same as for its PostgreSQL, Valkey and OpenSearch: a name with a domain, or a
	// service of its own namespace. A service of another namespace is listed by the admin (allowedS3Endpoints). What the platform wrote
	// is the admin's, and is read as it is written.
	team := ns == s.Namespace
	names := team && !listed
	if names && !teamMayName(target.Endpoint, s.Namespace) {
		fail("the host of the external object storage is a name that a team may not use here: a name with no domain, or a service of " +
			"another namespace; the platform lists such a service in allowedS3Endpoints")
		return nil
	}
	inspect := r.S3Inspect
	if inspect == nil {
		inspect = infra.S3Inspect
	}
	for _, app := range infra.StorageApps(r.infraApps(s, sp)) {
		// What is wrong with the bucket of Grist holds Grist, and nothing else: it is told in GristInfrastructureReady, not in the
		// condition of the Suite, so that enabling Grist on a running Suite never stops the apps that are there.
		sink := st
		if app == release.AppGrist {
			sink = gr
		}
		failIn := func(format string, args ...any) {
			sink.checkFailed = append(sink.checkFailed, "objectStorage: "+fmt.Sprintf(format, args...))
		}
		bucket := settings["bucket."+app]
		if why := bucketNameRefusal(app, bucket); why != "" {
			failIn("%s", why)
			continue
		}
		var waited time.Duration
		var own bool
		// The documents bucket of Grist must be versioned (its snapshots are the versions of its objects): the operator reads it with the
		// keys of the app, and sets nothing on the bucket.
		appTarget := target
		appTarget.CheckVersioning = app == release.AppGrist
		probe := storageProbe{inspect: inspect, target: appTarget, bucket: bucket, browser: slices.Contains(infra.BrowserUploadApps, app),
			origin: "https://" + appHostname(s, app), team: team, names: names, namespace: s.Namespace, waited: &waited, own: &own, parent: ctx}
		if !probe.browser {
			probe.origin = ""
		}
		// What the service answers is asked once in a while, whatever the edits of the Suite. A verdict that another version of the
		// Secret made is shown while it is waited for the floor: the condition of a Suite that works does not flap for a write to
		// its Secret. What a team is told is a fixed text.
		bctx, cancel := withinBudget(ctx)
		skey := storageKey(ns, creds.Name, probe)
		verdict, state, wait := checkedStorage.checkFor(bctx, probe.team, s.Namespace, skey, creds.ResourceVersion, probe.verdict)
		cancel()
		// A check of a team that was put off (a worker is at another one, the namespace has no time, the pass is out of time) says nothing of
		// the service: what was last kept for the same Secret, at most bucketCheckKeep (ten minutes) ago, is still the answer, and a Suite that runs does not go to
		// not ready. A key that waits for its own failures says so.
		if state == answerNone {
			if kept, ok := keptStorageVerdict(probe.team, skey, creds.ResourceVersion, waited, own); ok {
				verdict, state, waited = kept, answerFresh, 0
			}
		}
		if state == answerStale {
			sink.retry = sooner(sink.retry, wait+time.Second)
		}
		if state == answerNone && waited > 0 {
			sink.bucketWaits(bucket, waited, own, listed)
			continue
		}
		if state == answerNone {
			// No answer and none asked: the pass had no time, or the call of another worker is under way. It counts as a cut: the delay
			// grows while it goes on (cutDelays), where a wait that is given (waited) has its own.
			sink.cuts++
			sink.notReady = append(sink.notReady, fmt.Sprintf("objectStorage: bucket %s is read again in a moment", infra.Shorten(bucket, 64)))
			continue
		}
		// One form of the name in every text: a long name read in full in one and cut in another would tell a failure from a bucket that is
		// not there, which is what the one text of an open list is for.
		shown := infra.Shorten(bucket, 64)
		if text := bucketProblem(verdict, shown, listed); text != "" {
			failIn("%s", text)
			continue
		}
		switch verdict.cors {
		case corsUnreadable:
			failIn("cannot read the CORS rules of bucket %s (the credentials need s3:GetBucketCORS)", shown)
		case corsMissing:
			failIn("bucket %s has no CORS rule allowing PUT from %s; expected rule: %s", shown, probe.origin,
				infra.ExpectedCORS(probe.origin))
		}
		if app == release.AppGrist && refuseUnversioned(sink, verdict.versioning, shown) {
			continue
		}
		name := infra.SecretName(s.Name, app, infra.ConnectionObjectStorage)
		if err := r.applyOwned(ctx, s, infra.ObjectStorageSecret(s.Namespace, name, s.Name, bucket, target)); err != nil {
			return fmt.Errorf("apply Secret %s: %w", name, err)
		}
	}
	return nil
}

// refuseUnversioned tells whether the documents bucket of Grist is refused for its versioning, and says why in sink. Only an answer that says
// "enabled" lets Grist start: not versioned, suspended, unreadable, or not asked all refuse.
func refuseUnversioned(sink *infraStatus, versioning infra.Versioning, bucket string) bool {
	if versioning == infra.VersioningEnabled {
		return false
	}
	sink.notVersioned = true
	text := fmt.Sprintf("bucket %s is not versioned: Grist keeps the snapshots of its documents as the versions of their objects, "+
		"enable versioning on the bucket", bucket)
	if versioning == infra.VersioningUnreadable {
		text = fmt.Sprintf("cannot read the versioning of bucket %s (the credentials need s3:GetBucketVersioning)", bucket)
	}
	sink.checkFailed = append(sink.checkFailed, "objectStorage: "+text)
	return true
}

// bucketProblem is what a team reads of a bucket that cannot be used: with a list of services, the class of the failure or that the bucket
// does not exist; with none, the one text of any failure, and nothing for a bucket that is there.
func bucketProblem(verdict storedBucket, shown string, listed bool) string {
	switch {
	case verdict.failure != infra.FailureNone && listed:
		return fmt.Sprintf("cannot read bucket %s: %s", shown, verdict.failure)
	case verdict.failure != infra.FailureNone:
		return fmt.Sprintf("cannot read bucket %s: %s", shown, infra.S3FailureOpen)
	case !verdict.exists && listed:
		return fmt.Sprintf("bucket %s does not exist", shown)
	case !verdict.exists:
		return fmt.Sprintf("cannot read bucket %s: %s", shown, infra.S3FailureOpen)
	}
	return ""
}

// keptStorageVerdict is the answer that was last kept for the key of a team's bucket and the same Secret, for a check that was put off: a
// worker is at it, the namespace has no time, or the pass has none. A key that waits for its own failures has none: it says so.
func keptStorageVerdict(team bool, key, version string, waited time.Duration, own bool) (storedBucket, bool) {
	if !team || waited > 0 && own {
		return storedBucket{}, false
	}
	kept, state, _ := checkedStorage.lastKnown(key, version)
	return kept, state == answerFresh
}

// appHostname is the hostname of an app of a Suite: its own, or <app>.<domain>.
func appHostname(s *lasuitev1alpha1.Suite, app string) string {
	var settings *lasuitev1alpha1.AppSettings
	switch app {
	case release.AppDocs:
		if s.Spec.Apps.Docs != nil {
			settings = &s.Spec.Apps.Docs.AppSettings
		}
	case release.AppDrive:
		if s.Spec.Apps.Drive != nil {
			settings = &s.Spec.Apps.Drive.AppSettings
		}
	case release.AppMessages:
		if s.Spec.Apps.Messages != nil {
			settings = &s.Spec.Apps.Messages.AppSettings
		}
	case release.AppGrist:
		if s.Spec.Apps.Grist != nil {
			settings = &s.Spec.Apps.Grist.AppSettings
		}
	}
	if settings != nil && settings.Hostname != "" {
		return settings.Hostname
	}
	return app + "." + s.Spec.Domain
}

// secretKey returns a key of a Secret, or nothing when the Secret or the key does not exist.
// It reads the API server, not the cache: a generated password must never be generated
// again because the cache has not seen its Secret yet.
func (r *SuiteReconciler) secretKey(ctx context.Context, namespace, name, key string) ([]byte, error) {
	var reader client.Reader = r.Client
	if r.APIReader != nil {
		reader = r.APIReader
	}
	secret := &corev1.Secret{}
	err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret)
	switch {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return secret.Data[key], nil
}

// secretNotControlledError: a Secret that the Suite writes or reads exists under its name, and the Suite does not control it.
// The Suite reports it in its conditions (ReasonSecretNotControlled), never only in the log: a Secret planted under a name that
// the Suite will use is a security signal.
type secretNotControlledError struct {
	name string
	// immutable: the Suite controls the Secret, someone made it immutable, and the Suite does not make it again (rederived).
	immutable bool
}

func (e *secretNotControlledError) Error() string {
	if e.immutable {
		return fmt.Sprintf("the Secret %s was made immutable by someone else: the Suite can no longer write it, and does not make "+
			"again a credential that it generated once; delete it, and the Suite makes it again", e.name)
	}
	return fmt.Sprintf("the Secret %s exists and the Suite does not control it: the Suite neither uses nor takes it over; "+
		"delete it", e.name)
}

// rederived tells whether the Suite makes the whole content of one of its Secrets again from what the platform and Keycloak hold: the
// oidc Secrets of its clients and the identity sync Secret of Messages (the client secrets that Keycloak keeps, the URLs and the CA of
// the platform). The others hold a credential that the Suite generated once (the passwords of the database roles and of Valkey, the
// keys of the file scanner): making them again would give new credentials (F3 of lsn-security on 7a0343e..04ef54c).
func rederived(s *lasuitev1alpha1.Suite, name string) bool {
	return strings.HasSuffix(name, "-"+identity.ConnectionOIDC) ||
		name == infra.SecretName(s.Name, release.AppMessages, identity.ConnectionIdentitySync)
}

// ownSecret reads a Secret that the Suite writes, through the cache then, on a miss, without it. It returns nil when there is
// none; released tells a Secret that a Suite of this name released with deletionPolicy Retain (releaseInfra: no controller, the
// label of the Suite), which the Suite takes back by replacing its whole content. Any other Secret that the Suite does not
// control is a secretNotControlledError.
func (r *SuiteReconciler) ownSecret(ctx context.Context, s *lasuitev1alpha1.Suite, name string) (*corev1.Secret, bool, error) {
	existing := &corev1.Secret{}
	key := client.ObjectKey{Namespace: s.Namespace, Name: name}
	err := r.Get(ctx, key, existing)
	if apierrors.IsNotFound(err) {
		// The cache may not have seen a Secret made a moment ago.
		err = r.reader().Get(ctx, key, existing)
	}
	switch {
	case apierrors.IsNotFound(err):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case metav1.IsControlledBy(existing, s):
		return existing, false, nil
	case metav1.GetControllerOf(existing) == nil && existing.Labels[infra.LabelSuite] == s.Name:
		return existing, true, nil
	}
	return nil, false, &secretNotControlledError{name: name}
}

// deleteOwnSecret deletes a Secret that the Suite no longer needs, only when the Suite controls it, and only that very object
// (its UID). A Secret of that name that the Suite does not control is left alone.
func (r *SuiteReconciler) deleteOwnSecret(ctx context.Context, s *lasuitev1alpha1.Suite, name string) error {
	existing, released, err := r.ownSecret(ctx, s, name)
	var notControlled *secretNotControlledError
	switch {
	case errors.As(err, &notControlled):
		return nil
	case err != nil:
		return err
	case existing == nil || released:
		return nil
	}
	uid := existing.UID
	return client.IgnoreNotFound(r.Delete(ctx, existing, client.Preconditions{UID: &uid}))
}

// applyOwned server-side applies an object of the Suite, controlled by the Suite. A Secret of that name that the Suite does not
// control is not taken over (secretNotControlledError): its readers were chosen by whoever made it (a standalone app that names
// it), and the Suite would write its credentials there. A Secret that a Suite of this name released with deletionPolicy Retain is
// taken back with its whole content replaced by what the Suite writes, never applied over: a key that the Suite does not write
// does not survive. The values that the Suite reads from it first and writes again (the password of a kept database, which
// Retain must keep) are kept, as infrastructure.md says.
func (r *SuiteReconciler) applyOwned(ctx context.Context, s *lasuitev1alpha1.Suite, obj client.Object) error {
	absent := false
	if isSecret(obj) {
		existing, released, err := r.ownSecret(ctx, s, obj.GetName())
		if err != nil {
			return err
		}
		if released {
			return r.takeBackSecret(ctx, s, existing, obj)
		}
		if existing != nil && existing.Immutable != nil && *existing.Immutable && !rederived(s, existing.Name) {
			return &secretNotControlledError{name: existing.Name, immutable: true}
		}
		if existing != nil && existing.Immutable != nil && *existing.Immutable {
			// The Suite never makes a Secret immutable: one that it controls and that is, was made so by someone else, and no apply
			// can change it any more (a ca.crt that a team wrote would stay for good; R11 of lsn-security on 7a0343e..cc8f0fc, M1).
			// That very object (its UID) is deleted, and made again at the next pass. Running pods that mount it may keep the copy that
			// the kubelet cached until they restart (the known limit of identity.md).
			if err := r.Delete(ctx, existing, client.Preconditions{UID: &existing.UID}); client.IgnoreNotFound(err) != nil {
				return fmt.Errorf("delete the immutable Secret %s: %w", existing.Name, err)
			}
			return fmt.Errorf("the Secret %s was made immutable by someone else: it is deleted and made again", existing.Name)
		}
		if existing != nil {
			// The apply goes by name: the UID of the object read makes it apply to that object only. The API server refuses a
			// UID that is not the one of the object, so a Secret made again since the read is not written (envtest).
			obj.SetUID(existing.UID)
			// Fields that the operator holds through an update (a create whose handover was missed, a take back) go to its apply
			// manager first, or a key that the Suite stops writing would never be dropped (B-S1 of lsn-security, 5458afff).
			if err := r.handOverFields(ctx, existing); err != nil {
				return err
			}
		}
		absent = existing == nil
	}
	if err := controllerutil.SetControllerReference(s, obj, r.Scheme); err != nil {
		return err
	}
	if absent {
		return r.createOwnedSecret(ctx, obj)
	}
	return r.serverSideApply(ctx, obj)
}

// serverSideApply applies obj with the field manager of the operator, taking the fields it sends.
func (r *SuiteReconciler) serverSideApply(ctx context.Context, obj client.Object) error {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return err
		}
		u = &unstructured.Unstructured{Object: m}
		dropEmpty(u.Object)
		delete(u.Object, "status")
	}
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// createOwnedSecret creates a Secret of the Suite that neither the cache nor the API server had: a create, never an apply, so that a
// Secret that someone made between the read and the write is not taken over (AlreadyExists stops the pass, and the next one reads
// it). The fields of the create are then handed to the apply manager of the operator, as if an apply had made them: the next
// applies drop a key that the Suite no longer writes (csaupgrade), which a create manager would otherwise keep.
func (r *SuiteReconciler) createOwnedSecret(ctx context.Context, obj client.Object) error {
	want := obj.DeepCopyObject().(client.Object)
	if err := r.Create(ctx, obj, client.FieldOwner(apply.FieldOwner)); err != nil {
		return fmt.Errorf("create Secret %s: %w", obj.GetName(), err)
	}
	if err := r.handOverFields(ctx, obj); err != nil {
		return err
	}
	// One apply of what the Suite writes, on that very object: the pass ends with the Secret as the next applies leave it, so
	// that they change nothing (its resource version is what the apps record, suite_trust.go).
	want.SetUID(obj.GetUID())
	return r.serverSideApply(ctx, want)
}

// handOverFields gives the apply manager of the operator the fields that its update manager holds on obj (csaupgrade): nothing
// when there are none. The patch tests the resource version of obj, so a stale read changes nothing and the pass reads again.
func (r *SuiteReconciler) handOverFields(ctx context.Context, obj client.Object) error {
	patch, err := csaupgrade.UpgradeManagedFieldsPatch(obj, sets.New(apply.FieldOwner), apply.FieldOwner)
	if err != nil || patch == nil {
		return err
	}
	return r.Patch(ctx, obj, client.RawPatch(types.JSONPatchType, patch))
}

// dropEmpty removes the null creation timestamps that the conversion of a typed object
// writes, also in the templates it contains, so that they are not applied.
func dropEmpty(m map[string]any) {
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			if k == "metadata" && x["creationTimestamp"] == nil {
				delete(x, "creationTimestamp")
			}
			dropEmpty(x)
		case []any:
			for _, item := range x {
				if im, ok := item.(map[string]any); ok {
					dropEmpty(im)
				}
			}
		}
	}
}

// infraKinds are the kinds of the infrastructure objects of a Suite.
var infraKinds = []schema.GroupVersionKind{
	corev1.SchemeGroupVersion.WithKind("Secret"),
	infra.CNPGCluster,
	infra.CNPGDatabase,
	// The object store that the cluster archives to, and the backups taken before an upgrade:
	// a retained cluster keeps them.
	infra.BarmanObjectStore,
	infra.CNPGBackup,
	infra.OpenSearchCluster,
}

// releaseInfra keeps the data of a Suite with deletionPolicy Retain: it removes the
// Suite's owner references from its infrastructure objects, so that the garbage collector
// leaves them. A kind whose API is not served is skipped. The client Secrets (the oidc
// Secrets and the identity sync Secret of Messages, rederived) are not data: they hold the
// secrets of clients that the deletion revokes, and they go with the Suite (M6 of
// lsn-security, user decision B).
func (r *SuiteReconciler) releaseInfra(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	for _, gvk := range infraKinds {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		err := r.List(ctx, list, client.InNamespace(s.Namespace), client.MatchingLabels{infra.LabelSuite: s.Name})
		switch {
		case meta.IsNoMatchError(err) || apierrors.IsNotFound(err):
			continue
		case err != nil:
			return err
		}
		for i := range list.Items {
			obj := &list.Items[i]
			if gvk.Kind == secretTypeMeta.Kind && rederived(s, obj.GetName()) {
				continue
			}
			refs := obj.GetOwnerReferences()
			kept := make([]metav1.OwnerReference, 0, len(refs))
			for _, ref := range refs {
				if ref.UID != s.UID {
					kept = append(kept, ref)
				}
			}
			if len(kept) == len(refs) {
				continue
			}
			var value any = kept
			if len(kept) == 0 {
				value = nil // a merge patch removes the field with null
			}
			body, err := json.Marshal(map[string]any{"metadata": map[string]any{"ownerReferences": value}})
			if err != nil {
				return err
			}
			if err := r.Patch(ctx, obj, client.RawPatch(types.MergePatchType, body)); err != nil {
				return err
			}
		}
	}
	return nil
}

// reconcileBackupStore applies the object store of the backups of the cluster of a Suite
// when its PostgreSQL has backup settings, and removes it when it has none. It returns
// false, with the reason in st, when the cluster must not be applied yet: the credentials
// Secret of the settings is missing or lacks a key, and a cluster applied without its
// backups would stop archiving its WAL.
func (r *SuiteReconciler) reconcileBackupStore(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	c lasuitev1alpha1.Component, st *infraStatus) (bool, error) {
	cluster := infra.ClusterName(s.Name)
	if c.Backup == nil {
		st.backupChecked = true
		s.Status.Backup = nil
		// Only an object store that this Suite made: one that the user made by hand under the
		// same name is not ours to delete.
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: infra.BackupStoreName(cluster)}, store)
		switch {
		case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
			return true, nil
		case err != nil:
			return false, fmt.Errorf("read the object store of the backups: %w", err)
		case !metav1.IsControlledBy(store, s):
			return true, nil
		}
		if err := r.Delete(ctx, store); err != nil && !apierrors.IsNotFound(err) {
			return false, fmt.Errorf("delete the object store of the backups: %w", err)
		}
		return true, nil
	}
	// The key is read once: the bucket is opened with the very Secret whose version is recorded.
	name := c.Backup.CredentialsSecretRef.Name
	creds := &corev1.Secret{}
	credsErr := r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name}, creds)
	if credsErr != nil && !apierrors.IsNotFound(credsErr) {
		return false, credsErr
	}
	missingKey := ""
	for _, key := range []string{infra.KeyAccessKeyID, infra.KeySecretAccessKey} {
		if credsErr != nil || len(creds.Data[key]) == 0 {
			missingKey = key
			break
		}
	}
	version := ""
	if missingKey == "" {
		version = creds.ResourceVersion
	}
	// A bucket of its own (D5); the old path has the namespace too, for a Suite that already backs up under a prefix. This comes
	// before the check of the credentials, so that the condition is right whatever else is missing.
	place, err := placeBackup(ctx, r.reader(), placeInput{Owner: s, StoreNamespace: s.Namespace, StoreName: infra.BackupStoreName(cluster),
		ClusterName: cluster, Record: s.Status.Backup, Backup: *c.Backup, LegacySuffix: s.Namespace + "/" + s.Name, SecretVersion: version,
		Allowed: func(want infra.BackupLocation) bool {
			return infra.BackupEndpointAllowed(want, sp.Spec.AllowedS3Endpoints)
		},
		Reach: bucketReachFor(r.S3Inspect, creds, *c.Backup, true)})
	if err != nil {
		return false, err
	}
	st.backup, st.retry = &place, sooner(st.retry, place.retry)
	if place.cut {
		st.cuts++
	}
	// A database that runs gets a lost object store back from its record, whatever is decided about the settings that are written now:
	// a cluster that archives to an object store that is not there fills its disk.
	if place.restore != nil {
		store := infra.BackupObjectStore(s.Namespace, cluster, infra.Labels(s.Name), *place.restore, "")
		if err := r.applyOwned(ctx, s, store); err != nil {
			return false, fmt.Errorf("apply the object store of the backups again: %w", err)
		}
	}
	switch {
	case place.refusal != "":
		st.backupUnreachable = place.unreachable
		st.checkFailed = append(st.checkFailed, "postgresql: "+place.refusal)
		return false, nil
	case place.waiting != "":
		st.notReady = append(st.notReady, "postgresql: "+place.waiting)
		return false, nil
	case missingKey != "":
		st.checkFailed = append(st.checkFailed, fmt.Sprintf(
			"postgresql: the backup credentials Secret %s of the namespace %s has no key %s", name, s.Namespace, missingKey))
		return false, nil
	case place.keep:
		return true, nil
	}
	store := infra.BackupObjectStore(s.Namespace, cluster, infra.Labels(s.Name), *c.Backup, place.suffix)
	if err := r.applyOwned(ctx, s, store); err != nil {
		return false, fmt.Errorf("apply the object store of the backups: %w", err)
	}
	// The record of the operator, in the status that a team cannot write: written once the object store is applied.
	s.Status.Backup = &place.record
	return true, nil
}

// teamMayName says whether the host of an endpoint is a name that a team of the namespace may use (infra.TeamHost). An endpoint that
// cannot be read is no name that it may use.
func teamMayName(endpoint, namespace string) bool {
	u, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	_, err = infra.TeamHost(u.Hostname(), namespace)
	return err == nil
}

// bucketWaits says why a bucket of the external object storage is not asked now, and when it is asked again. A bucket that failed a moment
// ago says what it said at the failure: with no list a team reads one text for any failure and no time, so that a failure and a bucket
// that is not there are not told apart; with a list, that the last check failed, and when it is asked again. A bucket that waits for the
// budget of its namespace is pending, with the time: it is no failure of the bucket, and no cut.
func (st *infraStatus) bucketWaits(bucket string, waited time.Duration, own, listed bool) {
	st.retry = sooner(st.retry, waited)
	name := infra.Shorten(bucket, 64)
	switch {
	case !listed:
		// With no list a team reads one text for any failure and no time, whatever the reason for the wait (its own failure, the budget of
		// its namespace): a bucket that waits is told apart from one that is not there by none of them.
		st.checkFailed = append(st.checkFailed, fmt.Sprintf("objectStorage: cannot read bucket %s: %s", name, infra.S3FailureOpen))
	case own:
		st.checkFailed = append(st.checkFailed, fmt.Sprintf("objectStorage: cannot read bucket %s: the last check failed; %s", name,
			nextCheckText(externalBackoff.at().Add(waited))))
	default:
		st.notReady = append(st.notReady, fmt.Sprintf("objectStorage: bucket %s is not asked again before this time; %s", name,
			nextCheckText(externalBackoff.at().Add(waited))))
	}
}

// takeBackSecret replaces the whole content of a Secret that a Suite of this name released with deletionPolicy Retain with what
// the Suite writes, and makes the Suite its controller. The next pass applies it as any other.
func (r *SuiteReconciler) takeBackSecret(ctx context.Context, s *lasuitev1alpha1.Suite, existing *corev1.Secret,
	obj client.Object) error {
	want := &corev1.Secret{}
	if u, ok := obj.(*unstructured.Unstructured); ok {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, want); err != nil {
			return err
		}
	} else if typed, ok := obj.(*corev1.Secret); ok {
		want = typed.DeepCopy()
	}
	wantType, haveType := want.Type, existing.Type
	if wantType == "" {
		wantType = corev1.SecretTypeOpaque
	}
	if haveType == "" {
		haveType = corev1.SecretTypeOpaque
	}
	// A type or an immutable Secret that an update cannot change: not the Secret that the Suite released.
	if wantType != haveType || existing.Immutable != nil && *existing.Immutable {
		return &secretNotControlledError{name: existing.Name}
	}
	existing.Labels, existing.Annotations = want.Labels, want.Annotations
	existing.Data, existing.StringData = want.Data, want.StringData
	existing.OwnerReferences, existing.Finalizers = nil, nil
	if err := controllerutil.SetControllerReference(s, existing, r.Scheme); err != nil {
		return err
	}
	return r.Update(ctx, existing, client.FieldOwner(apply.FieldOwner))
}

// isSecret tells whether obj is a Secret, typed or unstructured.
func isSecret(obj client.Object) bool {
	if _, ok := obj.(*corev1.Secret); ok {
		return true
	}
	u, ok := obj.(*unstructured.Unstructured)
	return ok && u.GetAPIVersion() == "v1" && u.GetKind() == "Secret"
}
