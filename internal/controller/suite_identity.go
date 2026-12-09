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
	"reflect"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// identityRecheck is when a Suite that uses the managed Keycloak looks at its realm again,
// so that a realm deleted or changed in the console is repaired: one read of the realm
// per Suite and pass.
const identityRecheck = 10 * time.Minute

// adminCache keeps one Admin API client per Keycloak and credentials, so that its token
// is reused across reconciles.
type adminCache struct {
	mu sync.Mutex
	m  map[string]keycloak.Admin
}

func (c *adminCache) get(key string, make func() (keycloak.Admin, error)) (keycloak.Admin, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, ok := c.m[key]; ok {
		return a, nil
	}
	a, err := make()
	if err != nil {
		return nil, err
	}
	if c.m == nil {
		c.m = map[string]keycloak.Admin{}
	}
	c.m[key] = a
	return a, nil
}

// realmAdmin returns the Admin API client of the platform's managed Keycloak, logged in
// as the operator's client, or why it cannot yet.
func (r *SuiteReconciler) realmAdmin(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (keycloak.Admin, string, error) {
	sec := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName(sp.Name)}, sec)
	switch {
	case apierrors.IsNotFound(err):
		return nil, fmt.Sprintf("the lsn-operator client of SuitePlatform %s is not bootstrapped yet", sp.Name), nil
	case err != nil:
		return nil, "", err
	}
	creds := keycloak.ClientCredentials{ClientID: string(sec.Data[keyClientID]), Secret: string(sec.Data[keyClientSecret])}
	cfg := keycloak.Config{URL: identity.AdminURL(sp)}
	newAdmin := r.NewKeycloakAdmin
	if newAdmin == nil {
		newAdmin = keycloak.New
	}
	a, err := r.admins.get(cfg.URL+"\x00"+creds.ClientID+"\x00"+creds.Secret, func() (keycloak.Admin, error) {
		return newAdmin(cfg, creds)
	})
	return a, "", err
}

// reconcileIdentity reconciles the realm of a Suite that uses the platform's managed
// Keycloak (ADR-0007, WP-0004 T9): created through the Admin API with the declared
// settings, user profile and first broker login flow, and checked on every pass. Owned
// settings changed in the console are set back; the profile and the flows are checked
// when the realm is created and when the Suite changes. A realm that exists without the
// ownership tag is never adopted. It sets IdentityReady and returns when to look again.
func (r *SuiteReconciler) reconcileIdentity(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	if !identity.UsesManagedIdentity(s, sp) {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		return 0, nil
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c == nil || c.Status != metav1.ConditionTrue {
		msg := fmt.Sprintf("the Keycloak of SuitePlatform %s is not ready", sp.Name)
		if c != nil {
			msg += ": " + c.Message
		}
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformIdentityNotReady, msg)
		return 0, nil // the platform's change reconciles its Suites
	}
	admin, why, err := r.realmAdmin(ctx, sp)
	if err != nil || why != "" {
		if why != "" {
			setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformIdentityNotReady, why)
		}
		return 0, err
	}

	name := identity.RealmName(s)
	want := identity.DesiredRealm(name)
	prev := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	deep := prev == nil || prev.Status != metav1.ConditionTrue || prev.ObservedGeneration != s.Generation
	got, err := admin.GetRealm(ctx, name)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		if err := admin.CreateRealm(ctx, want); err != nil {
			return r.realmProblem(s, "cannot create realm "+name, err)
		}
		deep = true
	case errors.Is(err, keycloak.ErrForbidden), err == nil && !got.Managed():
		setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmConflict, fmt.Sprintf(
			"realm %s exists in Keycloak and was not created by the operator, which never adopts a realm: "+
				"remove it, or set spec.identity.realm to another name", name))
		return identityRecheck, nil
	case err != nil:
		return r.realmProblem(s, "cannot read realm "+name, err)
	default:
		if drift := identity.RealmDrift(*got, want); len(drift) > 0 {
			logf.FromContext(ctx).Info("setting back realm settings changed outside the operator", "realm", name,
				"settings", strings.Join(drift, ", "))
			want.Attributes = mergedAttributes(got.Attributes, want.Attributes)
			if err := admin.UpdateRealm(ctx, want); err != nil {
				return r.realmProblem(s, "cannot update realm "+name, err)
			}
		}
	}
	if deep {
		if why, err := syncRealmContent(ctx, admin, name); err != nil || why != "" {
			if err != nil {
				return r.realmProblem(s, "cannot reconcile the content of realm "+name, err)
			}
			setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonRealmDrift, why)
			return identityRecheck, nil
		}
	}
	setSuiteIdentity(s, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("realm %s is reconciled", name))
	return identityRecheck, nil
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

// realmProblem reports a failed Admin API call in IdentityReady, to look at again later
// rather than at once: a Keycloak error is not a reconcile error.
func (r *SuiteReconciler) realmProblem(s *lasuitev1alpha1.Suite, what string, err error) (time.Duration, error) {
	setSuiteIdentity(s, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, what+": "+err.Error())
	return keycloakPoll, nil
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

// deleteRealm deletes the realm of a Suite with deletionPolicy Delete, when it carries
// the ownership tag. A missing platform, Keycloak or realm leaves nothing to delete.
func (r *SuiteReconciler) deleteRealm(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !identity.UsesManagedIdentity(s, sp) {
		return nil
	}
	admin, why, err := r.realmAdmin(ctx, sp)
	if err != nil || why != "" {
		return err
	}
	name := identity.RealmName(s)
	got, err := admin.GetRealm(ctx, name)
	switch {
	case errors.Is(err, keycloak.ErrNotFound), errors.Is(err, keycloak.ErrForbidden):
		return nil
	case err != nil:
		return err
	case !got.Managed():
		return nil
	}
	logf.FromContext(ctx).Info("deleting the realm of the Suite", "realm", name)
	return admin.DeleteRealm(ctx, name)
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
		Status: status, ObservedGeneration: s.Generation, Reason: reason, Message: msg})
}
