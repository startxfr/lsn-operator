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
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/release"
)

// identityRecheck is when a Suite that uses the managed Keycloak looks at its realm again,
// so that a realm or a client deleted or changed in the console is repaired within a few
// minutes: a pass without change reads the realm and lists its clients, two Admin API
// calls per Suite (the profile, the flows and the client secrets only when the realm or
// the Suite changes).
const identityRecheck = 3 * time.Minute

// trustWait is when a Suite looks again while OpenShift has not yet filled the ConfigMaps of the CA that its apps need to reach
// Keycloak over HTTPS: the platform keeps HTTP open until the Suites have them, so the wait should be short.
const trustWait = 10 * time.Second

// adminCache keeps one Admin API client per Keycloak, so that its token is reused across
// reconciles; a client for other credentials or another CA replaces it.
type adminCache struct {
	mu sync.Mutex
	m  map[string]cachedAdmin
}

type cachedAdmin struct {
	creds  keycloak.ClientCredentials
	ca     string
	onlyCA bool
	admin  keycloak.Admin
}

func (c *adminCache) get(cfg keycloak.Config, creds keycloak.ClientCredentials,
	make func() (keycloak.Admin, error)) (keycloak.Admin, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	url := cfg.URL
	if e, ok := c.m[url]; ok && e.creds == creds && e.ca == string(cfg.CA) && e.onlyCA == cfg.OnlyCA {
		return e.admin, nil
	}
	a, err := make()
	if err != nil {
		return nil, err
	}
	if c.m == nil {
		c.m = map[string]cachedAdmin{}
	}
	c.m[url] = cachedAdmin{creds: creds, ca: string(cfg.CA), onlyCA: cfg.OnlyCA, admin: a}
	return a, nil
}

// freshTransport reads the status of the platform again, without the cache, when the copy that the cache gave does not say that HTTPS
// is recorded: the URL of the Admin client, the CA, and the hold of a Suite that says https all come from that status, and a cache that
// is one step behind would send the secret of the client of the operator to the HTTP URL of a platform that has moved on. A copy that
// says https is not read again: the transport only goes forward, so the cache cannot be ahead of the API. The status read is
// copied into sp; the rest of sp is left as it is.
func (r *SuiteReconciler) freshTransport(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	if r.APIReader == nil || !sp.Spec.Identity.Keycloak.Managed || identity.HTTPSRecorded(sp) {
		return nil
	}
	fresh := &lasuitev1alpha1.SuitePlatform{}
	if err := r.APIReader.Get(ctx, client.ObjectKey{Name: sp.Name}, fresh); err != nil {
		// Not found is not "nothing to read": the copy that the pass has says no transport, and an Admin client made from it would go to the
		// HTTP URL. The pass fails, and asks again.
		return fmt.Errorf("read SuitePlatform %s again: %w", sp.Name, err)
	}
	if fresh.UID != sp.UID {
		// Another object of that name (the platform deleted and made again): its status says nothing of the platform that the pass
		// checked. The pass fails, and starts again from a new read (A3' of lsn-main's round-3 verdict).
		return fmt.Errorf("read SuitePlatform %s again: another object of that name (UID %s, not %s)", sp.Name, fresh.UID, sp.UID)
	}
	fresh.Status.DeepCopyInto(&sp.Status)
	return nil
}

// errHoldHTTPS is what realmAdmin answers while a Suite holds HTTPS (holdsHTTPS): the caller waits and asks again.
var errHoldHTTPS = errors.New(holdHTTPSMessage)

// realmAdmin returns the Admin API client of the platform's managed Keycloak, logged in
// as the operator's client, or why it cannot yet. It makes none while the Suite holds HTTPS: the URL that it would give is the HTTP one, and
// the secret of the client of the operator would go to it in clear text. The gate is here, and not in each caller, so that every caller,
// now and later, gets it.
func (r *SuiteReconciler) realmAdmin(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) (keycloak.Admin, string, error) {
	if err := r.freshTransport(ctx, sp); err != nil {
		return nil, "", err
	}
	if holdsHTTPS(s, sp) {
		return nil, "", errHoldHTTPS
	}
	sec := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName(sp.Name)}, sec)
	switch {
	case apierrors.IsNotFound(err):
		return nil, fmt.Sprintf("the lsn-operator client of SuitePlatform %s is not bootstrapped yet", sp.Name), nil
	case err != nil:
		return nil, "", err
	}
	creds := keycloak.ClientCredentials{ClientID: string(sec.Data[keyClientID]), Secret: string(sec.Data[keyClientSecret])}
	cfg, why, err := externalAdminConfig(ctx, r.Client, sp)
	if err != nil || why != "" {
		return nil, why, err
	}
	newAdmin := r.NewKeycloakAdmin
	if newAdmin == nil {
		newAdmin = keycloak.New
	}
	a, err := r.admins.get(cfg, creds, func() (keycloak.Admin, error) {
		return newAdmin(cfg, creds)
	})
	return a, "", err
}

// reconcileIdentity reconciles the realm of a Suite that uses the platform's managed
// Keycloak (ADR-0007, WP-0004 T9): created through the Admin API with the declared
// settings, user profile and first broker login flow, and checked on every pass. Owned
// settings changed in the console are set back; the profile and the flows are checked
// when the realm is created and when the Suite changes. A realm that exists without the
// ownership tag, or with the tag of another Suite, is never adopted (ADR-0022). It sets IdentityReady and returns when to look again.
func (r *SuiteReconciler) reconcileIdentity(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	switch {
	case !identity.SignsIn(s):
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		return 0, nil
	case identity.ClientsRefused(s, sp):
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonClientsNotAllowed, fmt.Sprintf(
			"SuitePlatform %s manages the realms: the operator creates the clients; remove spec.identity.clients", sp.Name))
		return 0, nil
	case !identity.UsesManagedIdentity(s, sp):
		return r.connectionOnly(ctx, s)
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c == nil || c.Status != metav1.ConditionTrue {
		msg := fmt.Sprintf("the Keycloak of SuitePlatform %s is not ready", sp.Name)
		if c != nil {
			msg += ": " + c.Message
		}
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformIdentityNotReady, msg)
		return 0, nil // the platform's change reconciles its Suites
	}
	if err := r.freshTransport(ctx, sp); err != nil {
		return 0, err
	}
	if holdsHTTPS(s, sp) {
		// Decided before any call: the Admin client of a platform that does not say that HTTPS is recorded would go to the HTTP URL, and
		// send the secret of the client of the operator in clear text.
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, holdHTTPSMessage)
		return trustWait, nil
	}
	admin, why, err := r.realmAdmin(ctx, s, sp)
	if err != nil || why != "" {
		if why != "" {
			setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformIdentityNotReady, why)
		}
		return 0, err
	}

	name := identity.RealmName(s)
	owner := identity.Owner(s)
	want := identity.DesiredRealm(name, owner)
	prev := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	deep := prev == nil || prev.Status != metav1.ConditionTrue || prev.ObservedGeneration != s.Generation ||
		prev.Reason == lasuitev1alpha1.ReasonRealmDrift
	if name == keycloak.MasterRealm {
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmConflict, "realm master is the one of Keycloak itself, "+
			"which no Suite uses: "+anotherRealm(s))
		return identityRecheck, nil
	}
	got, err := admin.GetRealm(ctx, name)
	switch {
	case keycloak.ListedNotFound(err):
		// The realm is listed and answered 404: something in front of Keycloak answered. It is there: nothing is made, and the
		// record is not touched (F2 of lsn-security's review of d8d13f21).
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, fmt.Sprintf("realm %s answered 404 "+
			"although Keycloak lists it: something in front of Keycloak answered; the operator changes nothing and checks again",
			name))
		return keycloakPoll, nil
	case errors.Is(err, keycloak.ErrNotFound), keycloak.RealmListRefused(err):
		// A confirmed 404, or one that the operator cannot confirm because it sees no realm at all: the first Suite on a new
		// Keycloak gets 403 for the list of the realms, and its realm must still be made. Creating only adds what is missing, and
		// Keycloak answers 409 when the realm is there after all. A probe that got no answer is no answer (the case err != nil).
		// Recorded, and the record written, before the realm is made: a pass whose last status write conflicts would leave a realm
		// that no record names, and a deletion right after would leave it with its clients (S3 of lsn-main's review of 11fc4df1).
		// No write, no realm. Only a confirmed 404 says that the realm is not on this Keycloak (present false). The realm is made
		// marked with the UID of the Suite (decision I): a Suite made again under the same name never takes it alone.
		present := !errors.Is(err, keycloak.ErrNotFound)
		if made, retry, err := r.createRealm(ctx, admin, s, sp, identity.StampedRealm(name, s), present); !made {
			return retry, err
		}
		deep = true
	case errors.Is(err, keycloak.ErrForbidden), err == nil && !got.Managed():
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmConflict, unownedRealmMessage(s, sp, name, got, err))
		return identityRecheck, nil
	case err != nil:
		return r.realmProblem(ctx, s, "cannot read realm "+name, err)
	default:
		// Ownership, then the mark, then the drift (P2 of lsn-security's design review of decision I): the drift repair writes the
		// attributes as read, the mark with them.
		if got, err = r.ownRealm(ctx, admin, s, sp, got); err != nil || got == nil {
			return identityRecheck, err
		}
		if drift := identity.RealmDrift(*got, want); len(drift) > 0 {
			logf.FromContext(ctx).Info("setting back realm settings changed outside the operator", "realm", name,
				"settings", strings.Join(drift, ", "))
			want.Attributes = mergedAttributes(got.Attributes, want.Attributes)
			if err := admin.UpdateRealm(ctx, want); err != nil {
				return r.realmProblem(ctx, s, "cannot update realm "+name, err)
			}
		}
	}
	// The realm is the Suite's own now (created, or tagged with the Suite): the record says so, and is what the operator later acts
	// on when the Suite leaves it or is deleted (F20). A Suite that an operator before v0.12 managed gets its record here, on its first
	// pass.
	if err := r.recordRealm(ctx, s, sp, name, true); err != nil {
		return 0, err
	}
	// A drift of the content of the realm (the user profile, the first broker login flow)
	// that the operator cannot repair is reported, but it neither stops the clients, through
	// which the users sign in, nor makes the Suite unavailable: that flow only serves
	// identity brokering.
	drift := ""
	if deep {
		why, err := syncRealmContent(ctx, admin, name)
		if err != nil {
			return r.realmProblem(ctx, s, "cannot reconcile the content of realm "+name, err)
		}
		drift = why
	}
	return r.reconcileClients(ctx, admin, s, sp, name, deep, drift)
}

// createRealm records the realm want of a Suite, writes that record, then makes the realm (recordBeforeCreate): it tells whether
// the realm was made, and else when to look again.
func (r *SuiteReconciler) createRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, want keycloak.Realm, present bool) (bool, time.Duration, error) {
	if recorded, err := r.recordBeforeCreate(ctx, s, sp, want.Name, present); err != nil || !recorded {
		return false, identityRecheck, err
	}
	if err := admin.CreateRealm(ctx, want); err != nil {
		if errors.Is(err, keycloak.ErrConflict) {
			r.lookOnlyUnlessOurs(ctx, admin, s, sp, want.Name)
		}
		retry, err := r.realmProblem(ctx, s, "cannot create realm "+want.Name, err)
		return false, retry, err
	}
	// The answer to the create is no proof: the realm is read again, and the profile, the flows and the clients go only into a
	// realm that shows this Suite as its owner (n6 of lsn-main's review of f684f820): by the one ownership rule, tagged with the
	// Suite and marked with its UID (C1 of lsn-security's kit on decision I).
	got, err := admin.GetRealm(ctx, want.Name)
	if err != nil {
		retry, err := r.realmProblem(ctx, s, "cannot read realm "+want.Name+" again after its create", err)
		return false, retry, err
	}
	if own, _ := realmOwnership(got, s, sp, s.Status.ManagedIdentity); own != identity.Owned {
		r.lookOnlyUnlessOurs(ctx, admin, s, sp, want.Name)
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmConflict, fmt.Sprintf("realm %s answered its "+
			"create, and read again it does not show this Suite as its owner: the operator writes nothing in it", want.Name))
		return false, identityRecheck, nil
	}
	return true, 0, nil
}

// lookOnlyUnlessOurs makes the entry of realm in the record of s a look (FromSpec), when Keycloak shows it whole and tagged with
// another owner: it was recorded only so that it could be made, and it was never the Suite's. A look gives no entry of the platform
// when the Suite is deleted (lsn-main's review of 319b59d1), while a realm that was the Suite's and was tagged again does (S8 of its
// review of a979a23f). A read that fails keeps the entry as it is. Another owner is said by the one ownership rule (C1 of
// lsn-security's kit on decision I): a realm tagged with the Suite and marked by another Suite of this name, or kept before
// v0.12 once the marking is complete, is not the Suite's either; one whose marking has not begun keeps its entry.
func (r *SuiteReconciler) lookOnlyUnlessOurs(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, name string) {
	got, err := admin.GetRealm(ctx, name)
	if err != nil || len(got.Attributes) == 0 || s.Status.ManagedIdentity == nil {
		return
	}
	if own, _ := realmOwnership(got, s, sp, s.Status.ManagedIdentity); own != identity.NotOwned {
		return
	}
	rec := s.Status.ManagedIdentity.DeepCopy()
	changed := false
	for i := range rec.Realms {
		// Only an entry as recordBeforeCreate adds it: one that the record follows (verified, revoked, with kept clients) stays
		// (lsn-security's R11 on 374d9fdb). recordRealm adds a plain entry before the create, so a followed one reaches here only if
		// a later change records it otherwise: a guard, held by TestA409MakesALookOfAnotherOwnersRealmOnly.
		if x := rec.Realms[i]; x.Name == name && !x.FromSpec && !x.Verified && !x.Revoked && len(x.Kept) == 0 {
			rec.Realms[i].FromSpec, changed = true, true
		}
	}
	if !changed {
		return
	}
	if err := r.persistRecordLive(ctx, s, rec); err != nil {
		logf.FromContext(ctx).Error(err, "cannot record that a realm of another owner is only a look", "realm", name)
	}
}

// recordBeforeCreate records the realm of a Suite, and writes that record, before the realm is made (S3 of lsn-main's review of
// 11fc4df1): it tells whether the realm may be made. When a confirmed 404 says that the realm is not on this Keycloak (present
// false), a former record of another key gives RecordMismatch for it, not EndpointChanged (S-g of lsn-security's review of
// 72625407); a 404 that cannot be confirmed gives EndpointChanged, whose Warning names the residual of the other Keycloak for its
// owner, nothing through a former URL (F2 of its review of d8d13f21, the user's decision of 2026-12-26). A full record records nothing, and then no realm is made (S-f).
func (r *SuiteReconciler) recordBeforeCreate(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	name string, present bool) (bool, error) {
	if err := r.recordRealm(ctx, s, sp, name, present); err != nil {
		return false, err
	}
	if !slices.ContainsFunc(s.Status.ManagedIdentity.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == name }) {
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, fmt.Sprintf("realm %s is not made: "+
			"the record of the realms of this Suite is full, and the operator makes no realm that it does not record "+
			"(identity.md)", name))
		return false, nil
	}
	if err := r.persistRecordLive(ctx, s, s.Status.ManagedIdentity); err != nil {
		return false, fmt.Errorf("record realm %s before it is made: %w", name, err)
	}
	return true, nil
}

// holdsHTTPS tells whether a Suite that says https reads a platform that does not say that HTTPS is recorded: its status was lost, or
// the read is stale. The Suite then changes nothing, and calls nothing.
func holdsHTTPS(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) bool {
	// A platform that is not managed (switched to an external Keycloak) records no transport any more, and a Suite does not wait for one.
	return sp.Spec.Identity.Keycloak.Managed && s.Status.IdentityTransport == identity.TransportHTTPS && !identity.HTTPSRecorded(sp)
}

const holdHTTPSMessage = "the apps of this Suite use the URL and the CA of HTTPS, and the platform does not say that HTTPS is recorded " +
	"(its status may have been lost): the Secrets of the apps are left as they are and nothing is asked of Keycloak until it does"

// reconcileClients reconciles the clients of the realm of a Suite and the oidc Secrets that they feed, then sets IdentityReady from
// what it found: the drift of the content of the realm that was reported before, or a realm and clients that are reconciled.
func (r *SuiteReconciler) reconcileClients(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, name string, deep bool, drift string) (time.Duration, error) {
	// Over HTTPS the apps need the CA that validates Keycloak: it goes in their oidc connection Secrets.
	ca, wait, err := r.oidcTrust(ctx, sp)
	if err != nil {
		return 0, err
	}
	// While the bundle is not there, the clients of the realm are still reconciled, so that a client deleted or changed in the console
	// is repaired; the oidc Secrets are not touched, since the apps would get the URL of HTTPS without the CA that validates it.
	// A Suite that says https has Secrets with the URL and the CA of HTTPS, and its apps use them. A platform that does not say that HTTPS
	// is recorded (its status was lost, or the read is stale) must not make the Suite write the HTTP URL again, and take the CA away,
	// under apps that run: the Secrets are left as they are, and the Suite waits.
	hold := holdsHTTPS(s, sp)
	reason, why, err := r.syncClients(ctx, admin, s, sp, name, deep, ca, wait == "" && !hold)
	switch {
	case err != nil:
		return r.realmProblem(ctx, s, "cannot reconcile the clients of realm "+name, err)
	case why != "":
		setSuiteIdentity(s, metav1.ConditionFalse, reason, why)
		return identityRecheck, nil
	case hold:
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, holdHTTPSMessage)
		return trustWait, nil
	case wait != "":
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, wait)
		return trustWait, nil // nothing wakes the Suite when OpenShift fills the ConfigMap: look again soon, HTTP waits for this
	}
	// The oidc Secrets hold the transport of the platform now. The Suite says https, so that the platform may close HTTP, only once
	// its apps run with those Secrets: that they hold the URL is not enough, since pods that were not rolled out still use HTTP.
	// Once it says https it does not go back.
	recheck, note := identityRecheck, ""
	if s.Status.IdentityTransport != identity.TransportHTTPS {
		s.Status.IdentityTransport = identity.TransportHTTP
		if identity.HTTPSRecorded(sp) && len(ca) > 0 {
			waiting, err := r.appsHoldHTTPS(ctx, s)
			if err != nil {
				return 0, err
			}
			if len(waiting) == 0 {
				s.Status.IdentityTransport = identity.TransportHTTPS
			} else {
				note = "; the apps " + strings.Join(waiting, ", ") + " do not use the URL and the CA of HTTPS yet, and the HTTP port " +
					"of Keycloak stays open until they do"
				recheck = moveWait
			}
		}
	}
	if drift != "" {
		setSuiteIdentity(s, metav1.ConditionTrue, lasuitev1alpha1.ReasonRealmDrift,
			"the clients of realm "+name+" are reconciled, but "+drift+note)
		return recheck, nil
	}
	setSuiteIdentity(s, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("realm %s and its clients are reconciled%s", name, note))
	return recheck, nil
}

// desiredClient is a client of the realm of a Suite, with the Secret it feeds.
type desiredClient struct {
	app    string
	client keycloak.OIDCClient
	// mapper is added to the client when it has none of that name.
	mapper *keycloak.ProtocolMapper
}

// desiredClients are the clients of the enabled apps of a Suite (WP-0004 T10): one per app that signs users in. The Messages
// identity sync client is not one any more: nothing used it, and it could manage the users of the realm (F28); a client of that
// ID that the Suite made before is unwanted, and deleteUnwantedClients revokes it.
func desiredClients(s *lasuitev1alpha1.Suite, grist bool) (out []desiredClient, ignored []string) {
	siret := identity.SiretMapper()
	owner := identity.Owner(s)
	add := func(app, name string, enabled bool) {
		if enabled {
			out = append(out, desiredClient{app: app, client: identity.AppClient(app, name, appHostname(s, app), owner),
				mapper: &siret})
		}
	}
	apps := s.Spec.Apps
	add(release.AppDocs, "Docs", apps.Docs != nil && apps.Docs.Enabled)
	add(release.AppDrive, "Drive", apps.Drive != nil && apps.Drive.Enabled)
	add(release.AppMessages, "Messages", apps.Messages != nil && apps.Messages.Enabled)
	// Grist has a client of its own (its callback is /oauth2/callback, and it has no back-channel logout), and only when this operator runs Grist: with the flag off a Suite that enables it gets no
	// client for an app that does not run. No mapper: Grist reads the e-mail, never the SIRET.
	if grist && apps.Grist != nil && apps.Grist.Enabled {
		out = append(out, desiredClient{app: release.AppGrist, client: identity.GristClient(appHostname(s, release.AppGrist), owner)})
	}
	// One definition per client ID, the operator's client of an app first: an entry of extraClients that has the ID of a client of the operator (the API server refuses it now, and a Suite stored before did
	// not) would be a second definition of the same client and of the same Secret, and the two would alternate in Keycloak. It is ignored, and the caller says so.
	seen := map[string]bool{}
	for _, d := range out {
		seen[d.client.ClientID] = true
	}
	for _, e := range s.Spec.Identity.ExtraClients {
		if seen[e.ClientID] {
			ignored = append(ignored, e.ClientID)
			continue
		}
		seen[e.ClientID] = true
		out = append(out, desiredClient{app: e.ClientID, client: identity.ExtraClient(e, owner)})
	}
	return out, ignored
}

// clientSecretName is the connection Secret of a client of the realm of a Suite.
func clientSecretName(s *lasuitev1alpha1.Suite, clientID string) string {
	if clientID == identity.IdentitySyncClientID {
		return infra.SecretName(s.Name, release.AppMessages, identity.ConnectionIdentitySync)
	}
	return infra.SecretName(s.Name, clientID, identity.ConnectionOIDC)
}

// deleteUnwantedClients deletes the clients of the realm that the Suite owns and no longer
// wants, such as the client of a disabled app, of a removed extraClients entry, or the
// identity sync client of Messages (F28), with their connection Secrets. Clients of other
// owners, and the ones without the ownership tag, are never touched. The client goes first, so
// that its secret stops working in Keycloak whatever happens to the Secret; then its Secret, and
// only once Keycloak deleted the client or answered that it is gone (M8 of lsn-security): a
// Secret whose client is still alive is kept, so that its credential is never lost while it
// still works. The Secret of the identity sync client is left to revokeIdentitySync, which deletes
// it once that client is gone from every realm of the Suite (M7 of the R11). It returns the clients
// that are not revoked, and the errors of Keycloak; a Keycloak that does not answer stops the loop and the pass
// (keycloakSilent). A Secret that cannot be deleted is logged and fails nothing (lsn-security's R11 on de6fe46). An oidc
// Secret is left for pruneClientSecrets on a later pass; the prune keeps the Secret of every client that this returns (M8).
func (r *SuiteReconciler) deleteUnwantedClients(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	realm string, existing []keycloak.OIDCClient, wanted map[string]bool) ([]string, error) {
	owner := identity.Owner(s)
	// Every unwanted client is revoked in the pass, whatever Keycloak answers for another one (an HTTP status): the errors are
	// joined at the end. A Keycloak that does not answer (a transport error, the end of the pass, or a gateway status from a
	// router or a proxy in front of it) stops the loop, so that a hung Keycloak costs one timeout per pass, not one per client.
	var errs []error
	var failed, deleted []string
	for _, c := range existing {
		if wanted[c.ClientID] || (c.Owner() != owner && c.Owner() != keycloak.LegacyOwner) {
			continue
		}
		clientErr := admin.DeleteClient(ctx, realm, c.ID)
		switch {
		case clientErr == nil || errors.Is(clientErr, keycloak.ErrNotFound):
			logf.FromContext(ctx).Info("deleted a client that the Suite no longer has", "realm", realm, "client", c.ClientID)
		case keycloakAnswered(clientErr):
			errs, failed = append(errs, clientErr), append(failed, c.ClientID)
			continue
		default:
			// The pass stops here (keycloakSilent): no prune runs, so the Secrets of the clients not asked stay too.
			joined := errors.Join(append(errs, clientErr)...)
			logf.FromContext(ctx).Error(joined, "Keycloak did not answer the revocation of a client that the Suite no longer has",
				"realm", realm, "client", c.ClientID)
			return append(failed, c.ClientID), &keycloakSilent{joined}
		}
		if c.ClientID == identity.IdentitySyncClientID {
			// revokeIdentitySync deletes its Secret once it is gone from every realm: it looks again.
			if rec := s.Status.ManagedIdentity; rec != nil {
				rec.IdentitySyncRevoked = false
			}
			continue
		}
		deleted = append(deleted, c.ClientID)
	}
	alive, err := r.deleteSecretsOfGone(ctx, admin, s, realm, deleted)
	if err != nil {
		return append(failed, alive...), &keycloakSilent{errors.Join(append(errs, err)...)}
	}
	return append(failed, alive...), errors.Join(errs...)
}

// deleteSecretsOfGone deletes the Secret of each client of deleted that a new list of the realm no longer shows, and returns the
// others, whose Secrets stay (M8): a delete that Keycloak, or something in front of it, answered with success or 404 is not proof
// that the client is gone (S-b of lsn-security's review of 72625407). A list that fails keeps them all; the prune of a later pass
// deletes the Secrets of the clients that are gone by then.
func (r *SuiteReconciler) deleteSecretsOfGone(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite, realm string,
	deleted []string) ([]string, error) {
	if len(deleted) == 0 {
		return nil, nil
	}
	after, err := admin.ListClients(ctx, realm)
	if err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the clients of the realm again: their Secrets stay for now", "realm", realm)
		if !keycloakAnswered(err) {
			return deleted, err // a Keycloak that does not answer stops the pass (keycloakSilent)
		}
		return deleted, nil
	}
	if len(after) == 0 {
		return deleted, nil // an empty list with no error is never read as "all gone": the Secrets stay
	}
	listed := map[string]bool{}
	for _, c := range after {
		listed[c.ClientID] = true
	}
	var alive []string
	for _, id := range deleted {
		if listed[id] {
			alive = append(alive, id)
			continue
		}
		// Only the Secret that the Suite controls, that very object (deleteOwnSecret).
		name := clientSecretName(s, id)
		if err := r.deleteOwnSecret(ctx, s, name); err != nil {
			logf.FromContext(ctx).Error(err, "cannot delete the Secret of a client that the Suite no longer has", "secret", name)
		}
	}
	return alive, nil
}

// keycloakSilent is the error of a loop that a Keycloak that does not answer stopped: the pass stops there too.
type keycloakSilent struct{ err error }

// Error is a fixed text: realmProblem puts it in IdentityReady, which the team reads, and a transport error names the Admin URL
// and the address of Keycloak (S9 of lsn-security's R11 re-check). The error itself goes to the log.
func (e *keycloakSilent) Error() string {
	return "Keycloak did not answer; the operator log has the error"
}
func (e *keycloakSilent) Unwrap() error { return e.err }

// keycloakAnswered tells an HTTP status of Keycloak from an error where Keycloak did not answer: a transport error, the end of
// the pass, or 502, 503 or 504, which a router or a proxy in front of a Keycloak that does not answer gives (the independent
// review of f72a710).
func keycloakAnswered(err error) bool {
	if errors.Is(err, keycloak.ErrNothing) {
		return true // a 2xx that gives nothing (an empty client secret): Keycloak answered, nothing hangs
	}
	var answered *keycloak.Error
	return errors.As(err, &answered) && !answered.ProbeUnanswered &&
		(answered.Status < http.StatusBadGateway || answered.Status > http.StatusGatewayTimeout)
}

// keptClientSecrets are the names of the client Secrets that the Suite writes for the clients it wants: the name that
// writeClientSecret gives (from the app of the client) and the name of its client id.
func keptClientSecrets(s *lasuitev1alpha1.Suite, desired []desiredClient) map[string]bool {
	keep := map[string]bool{}
	for _, d := range desired {
		keep[clientSecretName(s, d.client.ClientID)] = true
		keep[infra.SecretName(s.Name, d.app, identity.ConnectionOIDC)] = true
	}
	return keep
}

// pruneClientSecrets deletes the oidc Secrets of clients that the Suite controls and that no wanted client names: the
// Secret of a client that went from Keycloak before its Secret did (deleted in the console, then its app disabled; or a
// Secret delete that failed after the client delete, in an earlier version). It goes by the clients that the spec wants,
// never by what Keycloak lists. It only deletes a Secret named <suite>-<client>-oidc that this Suite controls, that very
// object (deleteOwnSecret, by UID): never a Secret that a team wrote, one that another Suite controls, one that a Suite of
// this name released with Retain. The identity sync Secret of Messages is not an oidc Secret: deleteUnwantedClients deletes it
// with its client. alive are the clients that deleteUnwantedClients did not revoke in this pass: Keycloak still has them, so
// their Secrets stay until a pass revokes them (M8; a regression of the fix of M2 in the R11, which let the pass go on).
func (r *SuiteReconciler) pruneClientSecrets(ctx context.Context, s *lasuitev1alpha1.Suite, desired []desiredClient,
	alive []string) error {
	list := &corev1.SecretList{}
	if err := r.List(ctx, list, client.InNamespace(s.Namespace), client.MatchingLabels{infra.LabelSuite: s.Name}); err != nil {
		return err
	}
	keep := keptClientSecrets(s, desired)
	for _, id := range alive {
		keep[clientSecretName(s, id)] = true
	}
	prefix, suffix := s.Name+"-", "-"+identity.ConnectionOIDC
	var errs []error
	for i := range list.Items {
		sec := &list.Items[i]
		if keep[sec.Name] || !metav1.IsControlledBy(sec, s) || len(sec.Name) <= len(prefix)+len(suffix) ||
			!strings.HasPrefix(sec.Name, prefix) || !strings.HasSuffix(sec.Name, suffix) {
			continue
		}
		// A Conflict is a Secret made again or changed since the list: the next pass looks at it again.
		switch err := r.deleteOwnSecret(ctx, s, sec.Name); {
		case apierrors.IsConflict(err):
		case err != nil:
			errs = append(errs, &pruneError{name: sec.Name, err: err})
		default:
			logf.FromContext(ctx).Info("deleted the Secret of a client that the Suite no longer has", "secret", sec.Name)
		}
	}
	return errors.Join(errs...)
}

// pruneError is a client Secret that the prune could not delete: the event names the Secret, the log has the error, which
// may name the operator and its namespace.
type pruneError struct {
	name string
	err  error
}

func (e *pruneError) Error() string { return "the Secret " + e.name + ": " + e.err.Error() }
func (e *pruneError) Unwrap() error { return e.err }

// prunedNamesShown is how many Secret names the event of a failed prune gives: an event of events.k8s.io has a note of at most
// eventNoteMax bytes, which the recorder does not cut.
const prunedNamesShown = 3

// pruneEventNote is the note of the event of a failed prune; %s is what pruneFailures gives.
const pruneEventNote = "the Secrets of the clients that the Suite no longer has are not all deleted (%s): the operator log " +
	"has the error, and the next pass tries again"

// pruneFailures names the Secrets of a failed prune, for the event that the team reads: the first prunedNamesShown, then how
// many more; a failure that names no Secret (the list) is said in general.
func pruneFailures(err error) string {
	var names []string
	var joined interface{ Unwrap() []error }
	errs := []error{err}
	if errors.As(err, &joined) {
		errs = joined.Unwrap()
	}
	for _, e := range errs {
		var p *pruneError
		if errors.As(e, &p) {
			names = append(names, p.name)
		}
	}
	switch {
	case len(names) == 0:
		return "the list of its Secrets failed"
	case len(names) > prunedNamesShown:
		return fmt.Sprintf("the Secrets %s and %d more are left", strings.Join(names[:prunedNamesShown], ", "),
			len(names)-prunedNamesShown)
	}
	return "the Secrets " + strings.Join(names, ", ") + " are left"
}

// syncClients reconciles the clients of the realm of a Suite and their connection Secrets.
// Every pass lists the clients once: a client deleted in the console is created again,
// with a new secret written to its Secret. Owned fields are compared, and the Secrets
// read back from Keycloak, when the Suite changes or a Secret is missing. A client that
// exists without the ownership tag, or with the tag of another Suite, is never adopted; a
// client of the operator v0.5 in the Suite's realm is tagged with the Suite. It returns a
// reason and a message when the clients cannot be reconciled.
func (r *SuiteReconciler) syncClients(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, realm string, deep bool, ca []byte, secrets bool) (string, string, error) {
	list, err := admin.ListClients(ctx, realm)
	if err != nil {
		return "", "", err
	}
	existing := map[string]keycloak.OIDCClient{}
	for _, c := range list {
		existing[c.ClientID] = c
	}
	desired, wanted := r.wantedClients(s)
	// A client that Keycloak does not revoke is cleanup, not a failure of the identity: the wanted clients are reconciled all the
	// same, the event names the clients only (the error, with the realm and the id of the client, goes to the log), and the next
	// pass tries again (M2 of lsn-security's R11).
	failed, err := r.deleteUnwantedClients(ctx, admin, s, realm, list, wanted)
	if silent := (*keycloakSilent)(nil); errors.As(err, &silent) {
		// A Keycloak that does not answer costs one timeout per pass, not one per client (S2 of lsn-security's R11 re-check): the
		// pass stops here, as before M2, which is for the statuses that Keycloak answers.
		return "", "", err
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "cannot revoke the clients that the Suite no longer has", "realm", realm)
		r.warn(s, "ClientRevokeFailed", "the clients %s that this Suite no longer has are not revoked yet: the operator log has the "+
			"error, and the next pass tries again", cappedNames(failed))
	}
	for _, d := range desired {
		want := d.client
		got, found := existing[want.ClientID]
		created := false
		switch {
		case !found:
			id, err := admin.CreateClient(ctx, realm, want)
			if err != nil {
				return "", "", err
			}
			got, created = want, true
			got.ID, got.ProtocolMappers = id, nil
		case !got.Managed():
			return lasuitev1alpha1.ReasonRealmConflict, fmt.Sprintf("client %s of realm %s was not created by the "+
				"operator, which never adopts a client: remove it in the Keycloak console", want.ClientID, realm), nil
		case got.Owner() != identity.Owner(s) && got.Owner() != keycloak.LegacyOwner:
			return lasuitev1alpha1.ReasonRealmConflict, fmt.Sprintf("client %s of realm %s belongs to the Suite %s, "+
				"which the operator leaves alone", want.ClientID, realm, ownerText(got.Owner())), nil
		case got.Owner() == keycloak.LegacyOwner, len(identity.ClientDrift(got, want)) > 0:
			// A client of the operator v0.5 is in a realm of this Suite: it becomes the Suite's.
			// A client whose settings changed outside the operator is set back on every pass,
			// so within the 3-minute recheck: the list above already holds its settings.
			if drift := identity.ClientDrift(got, want); len(drift) > 0 && got.Owner() != keycloak.LegacyOwner {
				logf.FromContext(ctx).Info("setting back client settings changed outside the operator",
					"realm", realm, "client", want.ClientID, "settings", strings.Join(drift, ", "))
			}
			want.ID = got.ID
			if err := admin.UpdateClient(ctx, realm, want); err != nil {
				return "", "", err
			}
		}
		if d.mapper != nil && !slices.ContainsFunc(got.ProtocolMappers, func(m keycloak.ProtocolMapper) bool {
			return m.Name == d.mapper.Name
		}) {
			if err := admin.AddClientMapper(ctx, realm, got.ID, *d.mapper); err != nil {
				return "", "", err
			}
		}
		if !secrets {
			continue
		}
		if err := r.writeClientSecret(ctx, admin, s, sp, realm, d, got.ID, created || deep, ca); err != nil {
			return "", "", err
		}
	}
	// Last, and only cleanup: a prune that fails is logged and reported by an event, and fails nothing. It never holds back the
	// repair of the wanted clients, IdentityReady, the apps, nor the move of the Suite to HTTPS that lets the platform close the
	// HTTP port of Keycloak (lsn-security's R11 on f97402e).
	if err := r.pruneClientSecrets(ctx, s, desired, failed); err != nil {
		logf.FromContext(ctx).Error(err, "cannot delete the Secrets of the clients that the Suite no longer has")
		if r.Recorder != nil {
			r.Recorder.Eventf(s, nil, corev1.EventTypeWarning, "ClientSecretPruneFailed", "Reconcile", pruneEventNote,
				pruneFailures(err))
		}
	}
	return "", "", nil
}

// wantedClients are the clients that the Suite wants and the set of their client IDs; an extra client that takes the ID of an app is
// ignored, with a Warning event.
func (r *SuiteReconciler) wantedClients(s *lasuitev1alpha1.Suite) ([]desiredClient, map[string]bool) {
	desired, ignored := desiredClients(s, r.EnableGrist)
	for _, id := range ignored {
		r.warn(s, "ExtraClientIgnored", "the entry %s of spec.identity.extraClients is ignored: that client ID is the one of an app of the Suite (the entry is no longer valid)", id)
	}
	wanted := map[string]bool{}
	for _, d := range desired {
		wanted[d.client.ClientID] = true
	}
	return desired, wanted
}

// leftoverOIDC tells a Secret that the team did not write, so that Grist must not take its issuer and its client for the team's own: one that the operator or one of its
// operands made (madeByTheOperator: the labels of the operator or of a Suite whatever the Suite, an owner reference to a Suite of any name, so also one that outlives a
// Suite that was made again, or the Secret of another Suite whose name ends alike) or one that is being deleted. A Secret that another controller owns (External Secrets,
// Sealed Secrets) is the team's.
func leftoverOIDC(sec *corev1.Secret) bool {
	_, labelled := sec.Labels[infra.LabelSuite] // the key, whatever its value: an empty value is a label too
	return sec.DeletionTimestamp != nil || labelled || madeByTheOperator(sec)
}

// writeClientSecret writes the connection Secret of a client, with its secret read from
// Keycloak, when refresh is set or the Secret is missing.
func (r *SuiteReconciler) writeClientSecret(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, realm string, d desiredClient, id string, refresh bool, ca []byte) error {
	desired := func(secret string) *corev1.Secret {
		return identity.OIDCSecret(s, sp, d.app, realm, d.client.ClientID, secret, ca)
	}
	if !refresh {
		// A Secret that exists is kept, unless what it says about where Keycloak is changed: the transport (the URL and the CA),
		// which is when the apps must be given the new one.
		// Only one that the Suite controls: a client Secret that someone else wrote is never kept, and one that a Suite of this
		// name released with Retain is written again from Keycloak.
		have, released, err := r.ownSecret(ctx, s, desired("").Name)
		if err != nil {
			return err
		}
		if have != nil && !released && !identity.WhereChanged(have.Data, desired("").Data) {
			return nil
		}
	}
	secret, err := admin.ClientSecret(ctx, realm, id)
	if err != nil {
		return err
	}
	return r.applyOwned(ctx, s, desired(secret))
}

// connectionOnly checks a Suite that gives its own clients, for a platform Keycloak in
// connection-only mode or for another OIDC provider: the operator calls no Admin API,
// and each enabled app that signs users in needs a Secret with clientId and clientSecret.
// The Suite does not watch the Secrets of the customer: it looks again while one is missing.
func (r *SuiteReconciler) connectionOnly(ctx context.Context, s *lasuitev1alpha1.Suite) (time.Duration, error) {
	refs := map[string]*corev1.LocalObjectReference{}
	if c := s.Spec.Identity.Clients; c != nil {
		refs[release.AppDocs], refs[release.AppDrive], refs[release.AppMessages] = c.Docs, c.Drive, c.Messages
	}
	apps := s.Spec.Apps
	enabled := map[string]bool{release.AppDocs: apps.Docs != nil && apps.Docs.Enabled, release.AppDrive: apps.Drive != nil && apps.Drive.Enabled,
		release.AppMessages: apps.Messages != nil && apps.Messages.Enabled}
	order := []string{release.AppDocs, release.AppDrive, release.AppMessages}
	if r.EnableGrist && apps.Grist != nil && apps.Grist.Enabled {
		// spec.identity.clients has no field for Grist: its connection Secret has the name that the Suite gives to it, and the team writes it (clientId, clientSecret, issuer).
		refs[release.AppGrist] = &corev1.LocalObjectReference{Name: infra.SecretName(s.Name, release.AppGrist, identity.ConnectionOIDC)}
		enabled[release.AppGrist] = true
		order = append(order, release.AppGrist)
	}
	var missing []string
	for _, app := range order {
		if !enabled[app] {
			continue
		}
		ref := refs[app]
		if ref == nil {
			missing = append(missing, "spec.identity.clients."+app)
			continue
		}
		sec := &corev1.Secret{}
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: ref.Name}, sec)
		switch {
		case apierrors.IsNotFound(err):
			missing = append(missing, "Secret "+ref.Name)
		case err != nil:
			return 0, err
		default:
			switch teamSecretRefusal(app, sec) {
			case refusedLeftover:
				// A Secret that the operator made while it managed the realm (issuer, client and secret of the realm of the platform) would be taken for
				// the team's, and the app would go on signing users in against the old realm while IdentityReady says ConnectionOnly. The name of the
				// Secret of Grist is the Suite's own, and spec.identity.clients has no field to change it (R11, lsn-security); the other apps may name
				// such a Secret in spec.identity.clients (F24). The team gives its own.
				missing = append(missing, "a Secret of your own named "+ref.Name+" for "+app+": this one was made by the operator or is being deleted (delete it, or name another, with clientId and clientSecret"+
					gristIssuer(app)+", no label lasuite.startx.fr/suite, no label app.kubernetes.io/managed-by=lsn-operator, and no owner that is a Suite or an object of the operator)")
			case refusedKeys:
				missing = append(missing, "clientId and clientSecret in Secret "+ref.Name)
			case refusedIssuer:
				missing = append(missing, "issuer in Secret "+ref.Name+" (Grist reads it)")
			}
		}
	}
	if len(missing) > 0 {
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonClientsRequired,
			"the Suite gives its own clients, and needs "+strings.Join(missing, ", "))
		return keycloakPoll, nil
	}
	where := "realm " + s.Spec.Identity.Realm
	if e := s.Spec.Identity.External; e != nil {
		where = "OIDC provider " + e.IssuerURL
	}
	setSuiteIdentity(s, metav1.ConditionTrue, lasuitev1alpha1.ReasonConnectionOnly,
		fmt.Sprintf("connection only to the %s, with the clients of the Suite; %s", where, connectionOnlyFeatures))
	return 0, nil
}

// Why connectionOnly refuses a Secret that the Suite gives for an app.
const (
	refusedLeftover = "leftover"
	refusedKeys     = "keys"
	refusedIssuer   = "issuer"
)

// teamSecretRefusal tells why a Secret that the Suite gives for app is not one that connectionOnly accepts, or "": one that the
// operator made or that is being deleted (leftoverOIDC), one without clientId or clientSecret, or, for Grist, one without issuer. The
// keep rule of the left path reads it too, so that a client is kept only for a Secret that the app may use (M6 of the R11).
func teamSecretRefusal(app string, sec *corev1.Secret) string {
	switch {
	case leftoverOIDC(sec):
		return refusedLeftover
	case len(sec.Data["clientId"]) == 0 || len(sec.Data["clientSecret"]) == 0:
		return refusedKeys
	case app == release.AppGrist && len(sec.Data["issuer"]) == 0:
		return refusedIssuer
	}
	return ""
}

// gristIssuer is what the Secret of Grist needs on top of the client, for the message of connectionOnly.
func gristIssuer(app string) string {
	if app == release.AppGrist {
		return " and issuer"
	}
	return ""
}

// mergedAttributes keeps the attributes that Keycloak and others set on a realm, with the
// operator's own on top: UpdateRealm replaces the whole attribute map.
func mergedAttributes(got, want map[string]string) map[string]string {
	out := maps.Clone(got)
	if out == nil {
		out = map[string]string{}
	}
	maps.Copy(out, want)
	return out
}

// ownRealm decides whether got, the realm that the spec of s names, is the Suite's, and marks it with the UID of the Suite when it
// carries no mark or the cluster admin gave it: it returns the realm as read again, or nil with IdentityReady set when it is not the
// Suite's. A realm of another Suite or of the operator v0.5 follows realmOwnedBy; one tagged with the Suite follows
// identity.RealmOwnership.
func (r *SuiteReconciler) ownRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, got *keycloak.Realm) (*keycloak.Realm, error) {
	name := got.Name
	if got.Owner() != identity.Owner(s) {
		why, err := r.realmOwnedBy(ctx, s, sp, name, got.Owner())
		if err != nil || why != "" {
			if why != "" {
				setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmConflict, why)
			}
			return nil, err
		}
		// A realm of the operator v0.5 that the cluster admin gave this Suite: tagged and marked with it at once.
	} else {
		switch own, mark := realmOwnership(got, s, sp, s.Status.ManagedIdentity); {
		case own == identity.Owned:
			return got, nil
		case own == identity.MarkingNotBegun:
			setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmMarkingPending, markingPendingMessage(sp, name))
			return nil, nil
		case own == identity.NotOwned && !takesReleased(s, sp, name, mark):
			setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmReleased, releasedMessage(s, sp, name, mark))
			return nil, nil
		case own == identity.NotOwned:
			logf.FromContext(ctx).Info("taking a realm that another Suite of this name kept: the cluster admin gave it", "realm",
				name, "formerSuiteUID", mark)
		}
	}
	marked, err := markRealm(ctx, admin, got, s)
	if err != nil {
		_, err = r.realmProblem(ctx, s, "cannot mark realm "+name+" with the UID of the Suite", err)
		return nil, err
	}
	return marked, nil
}

// realmOwnedBy tells why the realm of a Suite, tagged with owner, is not the Suite's.
// A realm tagged by the operator v0.5, which did not name its Suite, is the Suite's only
// when the cluster admin names it for that Suite on the platform (identity.AdoptsLegacyRealm,
// user decision F: a team cannot take another team's v0.5 realm, its users and its clients
// by naming it), and no other Suite on the same Keycloak uses a realm of that name; the next
// update writes the Suite as its owner. When several do, none takes it.
func (r *SuiteReconciler) realmOwnedBy(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realm, owner string) (string, error) {
	switch owner {
	case identity.Owner(s):
		return "", nil
	case keycloak.LegacyOwner:
		if !identity.AdoptsLegacyRealm(sp, identity.Owner(s), realm) {
			return fmt.Sprintf("realm %s was created by the operator v0.5 without the name of its Suite: the operator takes it "+
				"for this Suite only when the cluster admin names it in the annotation %s of SuitePlatform %s (%s=%s)",
				realm, identity.AnnotationAdoptLegacyRealms, sp.Name, identity.Owner(s), realm), nil
		}
		others, err := r.realmClaimants(ctx, s, sp, realm)
		if err != nil || len(others) == 0 {
			return "", err
		}
		return fmt.Sprintf("realm %s was created by the operator v0.5 without the name of its Suite, and the Suites %s "+
			"use it too: none takes it; give each Suite its own spec.identity.realm",
			realm, strings.Join(others, ", ")), nil
	default:
		return fmt.Sprintf("realm %s belongs to the Suite %s, which the operator leaves alone: %s", realm, ownerText(owner),
			anotherRealm(s)), nil
	}
}

// realmClaimants lists the other Suites, as namespace/name, that get a realm of this name
// from the same Keycloak as s.
func (r *SuiteReconciler) realmClaimants(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realm string) ([]string, error) {
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return nil, err
	}
	platforms := map[string]*lasuitev1alpha1.SuitePlatform{sp.Name: sp}
	var out []string
	for i := range suites.Items {
		x := &suites.Items[i]
		if x.UID == s.UID || !x.DeletionTimestamp.IsZero() || identity.RealmName(x) != realm {
			continue
		}
		p, ok := platforms[x.Spec.PlatformRef.Name]
		if !ok {
			p = &lasuitev1alpha1.SuitePlatform{}
			if err := r.Get(ctx, client.ObjectKey{Name: x.Spec.PlatformRef.Name}, p); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return nil, err
			}
			platforms[p.Name] = p
		}
		if identity.UsesManagedIdentity(x, p) && identity.AdminEndpoint(p) == identity.AdminEndpoint(sp) {
			out = append(out, identity.Owner(x))
		}
	}
	slices.Sort(out)
	return out, nil
}

// realmProblem reports a failed Admin API call in IdentityReady, to look at again later
// rather than at once: a Keycloak error is not a reconcile error.
// A Secret planted under the name of a client Secret is not a problem of the Admin API: it goes up, and the Suite reports it
// as SecretNotControlled.
func (r *SuiteReconciler) realmProblem(ctx context.Context, s *lasuitev1alpha1.Suite, what string, err error) (time.Duration, error) {
	var notControlled *secretNotControlledError
	if errors.As(err, &notControlled) {
		return 0, err
	}
	if text, kube, ok := maskedText(err); ok {
		// A transport error carries the URL of the Admin API, or of the API server, and the address that it dials, which the teams
		// that read this condition need not see (S10 of lsn-main's and S1 of lsn-security's reviews of 2cfb85af, S4 of
		// lsn-security's R11 on ef05e0d1). An error of the Kubernetes API ends the pass, with its backoff.
		// The logger of the pass, never the global one (M5 of lsn-main's verdict on 6270e979: the canary net records the logger of the
		// context).
		logf.FromContext(ctx).WithName("identity").Error(err, what, "suite", identity.Owner(s))
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, what+": "+text)
		if kube {
			return 0, err
		}
		return keycloakPoll, nil
	}
	setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, what+": "+err.Error())
	return keycloakPoll, nil
}

// unownedRealmMessage is the message of a realm of a Suite that carries no tag of an owner, or that Keycloak refuses to show
// (err) or shows without its attributes (got). It never asks to remove a realm that the operator cannot read, nor to widen the rights
// of the client of the operator for a state that a team may cause (S7 of lsn-main's review of a979a23f); a realm that the record
// names is the Suite's, and its users would go with it.
func unownedRealmMessage(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, name string, got *keycloak.Realm,
	err error) string {
	recorded := false
	if rec := s.Status.ManagedIdentity; rec != nil && recordsThisKeycloak(rec, sp) {
		recorded = slices.ContainsFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == name })
	}
	switch {
	case err != nil:
		return fmt.Sprintf("Keycloak refuses to show realm %s to the operator, which changes nothing in it: an admin of Keycloak "+
			"checks whose realm it is (identity.md)", name)
	case got == nil || len(got.Attributes) == 0: // Keycloak sets attributes on every realm: none, or an empty map, is a stripped view
		return fmt.Sprintf("Keycloak shows realm %s without its attributes, so its owner cannot be read; the operator changes "+
			"nothing in it: an admin of Keycloak checks whose realm it is (identity.md)", name)
	case recorded:
		return fmt.Sprintf("realm %s is in the record of this Suite and carries no tag of an owner any more: an admin of Keycloak "+
			"checks it, then puts back its attribute %s=%s (identity.md)", name, keycloak.ManagedAttribute, identity.Owner(s))
	}
	return fmt.Sprintf("realm %s exists in Keycloak and was not created by the operator, which never adopts a realm: %s", name,
		anotherRealm(s))
}

// anotherRealm is the way to another realm for a Suite: set spec.identity.realm when it is not set; when it is (it cannot change),
// delete the Suite and make it again with another one.
func anotherRealm(s *lasuitev1alpha1.Suite) string {
	if s.Spec.Identity.Realm == "" {
		return "set spec.identity.realm to another name"
	}
	return "spec.identity.realm cannot change: delete this Suite and make it again with another realm"
}

// syncRealmContent sets the user profile and the first broker login flow of a realm, and
// reads them back. It returns why the realm cannot be repaired by the operator, if so.
func syncRealmContent(ctx context.Context, admin keycloak.Admin, realm string) (string, error) {
	profile, err := admin.UserProfile(ctx, realm)
	if err != nil {
		return "", err
	}
	if !jsonContains(profile, []byte(identity.UserProfile)) {
		if err := admin.SetUserProfile(ctx, realm, []byte(identity.UserProfile)); err != nil {
			return "", err
		}
	}
	return syncFlow(ctx, admin, realm, identity.FirstBrokerLogin, identity.FirstBrokerLoginDescription,
		identity.FirstBrokerLoginSteps())
}

// syncFlow creates a top-level flow with its steps when it is missing, then sets the
// requirements and the authenticator configurations of its steps, read back. A flow whose
// steps differ from the declared ones is reported, not rebuilt.
func syncFlow(ctx context.Context, admin keycloak.Admin, realm, alias, description string,
	steps []identity.Step) (string, error) {
	flat := identity.Flatten(alias, steps)
	flows, err := admin.Flows(ctx, realm)
	if err != nil {
		return "", err
	}
	exists := false
	for _, f := range flows {
		exists = exists || (f.TopLevel && f.Alias == alias)
	}
	if !exists {
		if err := admin.CreateFlow(ctx, realm, keycloak.Flow{Alias: alias, Description: description}); err != nil {
			return "", err
		}
		for _, st := range flat {
			if st.SubFlow != "" {
				err = admin.AddSubFlow(ctx, realm, st.Parent, st.SubFlow, st.Description)
			} else {
				err = admin.AddExecution(ctx, realm, st.Parent, st.Provider)
			}
			if err != nil {
				return "", err
			}
		}
	}
	got, err := admin.Executions(ctx, realm, alias)
	if err != nil {
		return "", err
	}
	changed, why, err := orderSteps(ctx, admin, realm, alias, steps, got)
	if err != nil || why != "" {
		return why, err
	}
	if changed {
		logf.FromContext(ctx).Info("set the order of the steps of a flow", "realm", realm, "flow", alias)
		if got, err = admin.Executions(ctx, realm, alias); err != nil {
			return "", err
		}
	}
	if len(got) != len(flat) {
		return fmt.Sprintf("flow %q of realm %s has %d steps instead of %d: delete it in the console, "+
			"the operator creates it again", alias, realm, len(got), len(flat)), nil
	}
	for i, st := range flat {
		e := got[i]
		if e.Level != st.Level || e.Provider != st.Provider || e.SubFlow != st.SubFlow {
			return fmt.Sprintf("step %d of flow %q of realm %s differs from the declared one: delete the flow "+
				"in the console, the operator creates it again", i+1, alias, realm), nil
		}
		if e.Requirement != st.Requirement {
			e.Requirement = st.Requirement
			if err := admin.SetRequirement(ctx, realm, alias, e); err != nil {
				return "", err
			}
		}
		if st.Config == nil {
			continue
		}
		if why, err := syncStepConfig(ctx, admin, realm, e, *st.Config); err != nil || why != "" {
			return why, err
		}
	}
	return "", nil
}

// stepNode is a step of a flow as Keycloak lists it, with its sub-steps.
type stepNode struct {
	e    keycloak.Execution
	kids []*stepNode
}

// stepTree rebuilds the tree of the steps of a flow from the depth-first list of Keycloak.
func stepTree(list []keycloak.Execution) []*stepNode {
	var roots []*stepNode
	var stack []*stepNode
	for _, e := range list {
		n := &stepNode{e: e}
		for len(stack) > e.Level {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			roots = append(roots, n)
		} else {
			parent := stack[len(stack)-1]
			parent.kids = append(parent.kids, n)
		}
		stack = append(stack, n)
	}
	return roots
}

// stepKey names a step among its siblings: its authenticator, or its sub-flow.
func stepKey(provider, subFlow string) string { return provider + "|" + subFlow }

// orderSteps gives the siblings of each sub-flow of a flow increasing priorities in the
// declared order. Keycloak lists the steps by priority and breaks ties in no stable
// order, for instance after a restart, so steps created without a priority may come back
// swapped: the priorities make the order stable, and repair a swap. It tells whether it
// changed a priority, or why the steps do not match the declared ones (a step missing,
// added or different), which a priority cannot fix.
func orderSteps(ctx context.Context, admin keycloak.Admin, realm, alias string, steps []identity.Step,
	list []keycloak.Execution) (bool, string, error) {
	changed := false
	var walk func(decl []identity.Step, nodes []*stepNode, where string) (string, error)
	walk = func(decl []identity.Step, nodes []*stepNode, where string) (string, error) {
		if len(decl) != len(nodes) {
			return fmt.Sprintf("flow %q of realm %s has %d steps in %s instead of %d: delete it in the console, "+
				"the operator creates it again", alias, realm, len(nodes), where, len(decl)), nil
		}
		byKey := make(map[string]*stepNode, len(nodes))
		for _, n := range nodes {
			byKey[stepKey(n.e.Provider, n.e.SubFlow)] = n
		}
		for i, d := range decl {
			n, ok := byKey[stepKey(d.Provider, d.SubFlow)]
			if !ok {
				return fmt.Sprintf("flow %q of realm %s has no step %s%s in %s: delete it in the console, "+
					"the operator creates it again", alias, realm, d.Provider, d.SubFlow, where), nil
			}
			if want := (i + 1) * 10; n.e.Priority != want {
				e := n.e
				e.Priority = want
				if err := admin.SetPriority(ctx, realm, alias, e); err != nil {
					return "", err
				}
				changed = true
			}
			if d.SubFlow != "" {
				if why, err := walk(d.Steps, n.kids, "sub-flow "+d.SubFlow); err != nil || why != "" {
					return why, err
				}
			}
		}
		return "", nil
	}
	why, err := walk(steps, stepTree(list), "the flow")
	return changed, why, err
}

// syncStepConfig sets the authenticator configuration of a step and reads it back: a
// realm import leaves these configurations empty.
func syncStepConfig(ctx context.Context, admin keycloak.Admin, realm string, e keycloak.Execution,
	want keycloak.AuthenticatorConfig) (string, error) {
	id := e.ConfigID
	if id == "" {
		created, err := admin.CreateStepConfig(ctx, realm, e.ID, want)
		if err != nil {
			return "", err
		}
		id = created
	}
	got, err := admin.AuthenticatorConfig(ctx, realm, id)
	if err != nil {
		return "", err
	}
	if maps.Equal(got.Config, want.Config) {
		return "", nil
	}
	want.ID = id
	if got.Alias != "" {
		want.Alias = got.Alias
	}
	if err := admin.UpdateAuthenticatorConfig(ctx, realm, want); err != nil {
		return "", err
	}
	if got, err = admin.AuthenticatorConfig(ctx, realm, id); err != nil {
		return "", err
	}
	if !maps.Equal(got.Config, want.Config) {
		return fmt.Sprintf("the configuration %q of realm %s does not keep its settings", want.Alias, realm), nil
	}
	return "", nil
}

// jsonContains tells whether every field of want is in got with the same value. Lists of
// objects with a name are matched by name; other lists must be equal.
func jsonContains(got, want []byte) bool {
	var g, w any
	if json.Unmarshal(got, &g) != nil || json.Unmarshal(want, &w) != nil {
		return false
	}
	return jsonSubset(g, w)
}

func jsonSubset(got, want any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range w {
			if !jsonSubset(g[k], v) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok {
			return false
		}
		for _, item := range w {
			named, _ := item.(map[string]any)
			if name, ok := named["name"]; ok {
				found := false
				for _, x := range g {
					if m, _ := x.(map[string]any); m != nil && m["name"] == name && jsonSubset(m, item) {
						found = true
						break
					}
				}
				if !found {
					return false
				}
				continue
			}
			return reflect.DeepEqual(got, want)
		}
		return true
	default:
		return reflect.DeepEqual(got, want)
	}
}

// followIdentity makes an Available Suite Progressing or Degraded while the identity it
// uses is not ready.
func followIdentity(s *lasuitev1alpha1.Suite) {
	if !meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		return
	}
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil || c.Status == metav1.ConditionTrue {
		return
	}
	state := stateDegraded
	if c.Reason == lasuitev1alpha1.ReasonPlatformIdentityNotReady || c.Reason == lasuitev1alpha1.ReasonComponentNotReady {
		state = stateProgressing
	}
	setState(&s.Status.Conditions, s.Generation, state, c.Reason, c.Message)
}

func setSuiteIdentity(s *lasuitev1alpha1.Suite, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: status, ObservedGeneration: s.Generation, Reason: reason, Message: capCondition(msg)})
}

// capText cuts a value that comes from an answer (an owner, an id) to 256 bytes, on a rune boundary, before it goes into a text.
func capText(v string) string {
	v = keycloak.SafeText(v)
	if len(v) <= 256 {
		return v
	}
	cut := 256 - len("…")
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "…"
}

// ownerFormat is an owner that the operator writes: the namespace and name of a Suite, or the name of a SuitePlatform.
var ownerFormat = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?/)?[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)

// ownerText is an owner read from Keycloak, for a condition: as it is when it has the format of the owners that the operator
// writes, else a fixed text; anyone who may edit an attribute in Keycloak writes it (S7 of lsn-main's review of 374d9fdb).
func ownerText(owner string) string {
	if owner == keycloak.LegacyOwner || ownerFormat.MatchString(owner) {
		return owner
	}
	return "(an owner that is not of the format of the operator)"
}

// maxConditionMessage bounds the message of a condition that holds a text of Keycloak: far under the 32768 bytes of the API, so
// that the status write that holds it never fails on it (M2 of lsn-security's review of f684f820).
const maxConditionMessage = 4096

// capCondition cuts a message to maxConditionMessage bytes, on a rune boundary.
func capCondition(m string) string {
	return capBytes(m, maxConditionMessage) // one cut for both (lsn-main's NIT on e1b6a9a5)
}
