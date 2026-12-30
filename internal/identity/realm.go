/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The content of a Suite realm, from the realm template validated by hand in
// lsn-startx-context WP-0007 (environments/openshift/lasuite-dev/keycloak/realm/
// realm-template.yaml.tpl) and the reference read back from the lab realms
// (docs/analysis/openshift-readiness/keycloak-realm-reference.md).

// trueValue is "true" in the string maps of Keycloak.
const trueValue = "true"

// RealmName is the realm of a Suite: spec.identity.realm, or <namespace>-<name>.
func RealmName(s *lasuitev1alpha1.Suite) string {
	if s.Spec.Identity.Realm != "" {
		return s.Spec.Identity.Realm
	}
	return DefaultRealmName(s)
}

// DefaultRealmName is the realm of a Suite whose spec.identity.realm is unset: <namespace>-<name>.
func DefaultRealmName(s *lasuitev1alpha1.Suite) string {
	return s.Namespace + "-" + s.Name
}

// SignsIn tells whether a Suite has an enabled app that signs users in, or an extra
// client of its realm.
func SignsIn(s *lasuitev1alpha1.Suite) bool {
	apps := s.Spec.Apps
	return (apps.Docs != nil && apps.Docs.Enabled) || (apps.Drive != nil && apps.Drive.Enabled) ||
		(apps.Messages != nil && apps.Messages.Enabled) || (apps.Grist != nil && apps.Grist.Enabled) || len(s.Spec.Identity.ExtraClients) > 0
}

// RealmsManaged tells whether the operator manages the realms of the platform Keycloak:
// a managed Keycloak, or an external one with realmManagement Managed (ADR-0014).
func RealmsManaged(sp *lasuitev1alpha1.SuitePlatform) bool {
	kc := sp.Spec.Identity.Keycloak
	return kc.Managed || (kc.External != nil && kc.External.RealmManagement != lasuitev1alpha1.RealmManagementNone)
}

// ClientsRefused tells whether a platform refuses the client Secrets that a Suite gives: the platform manages the realms,
// so the operator creates the clients, and the Suite gives spec.identity.clients without an external OIDC provider
// (ClientsNotAllowed). reconcileIdentity refuses the Suite, and its apps wait (oidcCATrusted), on this one test.
func ClientsRefused(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) bool {
	id := s.Spec.Identity
	return id.External == nil && id.Clients != nil && RealmsManaged(sp)
}

// UsesManagedIdentity tells whether a Suite gets its realm and clients from the operator:
// the platform realms are managed, the Suite has no external OIDC provider and supplies
// no client Secrets, and an app that signs users in is enabled.
func UsesManagedIdentity(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) bool {
	id := s.Spec.Identity
	return RealmsManaged(sp) && id.External == nil && id.Clients == nil && SignsIn(s)
}

// AdminEndpoint is the URL of the platform Keycloak for the Admin API: the Service of a
// managed Keycloak, or the URL of an external one.
func AdminEndpoint(sp *lasuitev1alpha1.SuitePlatform) string {
	if e := sp.Spec.Identity.Keycloak.External; e != nil && !sp.Spec.Identity.Keycloak.Managed {
		return strings.TrimRight(e.URL, "/")
	}
	return AdminURL(sp)
}

// KeycloakKey names the Keycloak of a platform whatever its transport, for the record of the realms of a Suite: managed:<namespace>/<name>
// for the Keycloak that the operator runs, whose Admin URL changes when HTTPS is recorded, or the URL of an external one.
func KeycloakKey(sp *lasuitev1alpha1.SuitePlatform) string {
	if e := sp.Spec.Identity.Keycloak.External; e != nil && !sp.Spec.Identity.Keycloak.Managed {
		// The key goes into the status of every Suite, which people who may not read Secrets read: never a user or a password
		// that a URL stored before the pattern refused them may hold.
		key := e.URL
		if u, err := url.Parse(e.URL); err == nil && u.User != nil {
			u.User = nil
			key = u.String()
		} else if err != nil {
			key = "invalid"
		}
		key = strings.TrimRight(key, "/")
		if len(key) > maxKeycloakKey {
			// A URL stored before its length bound: the record keeps a digest of it, which still tells two URLs apart.
			sum := sha256.Sum256([]byte(key))
			key = "sha256:" + hex.EncodeToString(sum[:])
		}
		return key
	}
	return "managed:" + sp.Spec.Namespace + "/" + KeycloakName(sp.Name)
}

// maxKeycloakKey is the MaxLength of the endpoint of a record, and of the URL of an external Keycloak.
const maxKeycloakKey = 2048

// AnnotationAdoptLegacyRealms is the annotation of a SuitePlatform where the cluster admin names the realms of the operator v0.5
// (tagged without the name of their Suite) that a Suite may take, as namespace/name=realm entries separated by commas or spaces. A
// team cannot write a SuitePlatform: without this annotation, no Suite takes such a realm (user decision F, v0.12).
const AnnotationAdoptLegacyRealms = "lasuite.startx.fr/adopt-legacy-realms"

// AdoptsLegacyRealm tells whether the cluster admin named realm for the Suite owner (namespace/name) in AnnotationAdoptLegacyRealms.
func AdoptsLegacyRealm(sp *lasuitev1alpha1.SuitePlatform, owner, realm string) bool {
	want := owner + "=" + realm
	for _, entry := range strings.FieldsFunc(sp.Annotations[AnnotationAdoptLegacyRealms], func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	}) {
		if entry == want {
			return true
		}
	}
	return false
}

// Owner is the value of the ownership attribute of the realm and the clients of a Suite.
func Owner(s *lasuitev1alpha1.Suite) string { return s.Namespace + "/" + s.Name }

// DesiredRealm is the realm settings that the operator owns, tagged with their owner.
func DesiredRealm(name, owner string) keycloak.Realm {
	return keycloak.Realm{
		Name: name, DisplayName: name, Enabled: true, SSLRequired: "external",
		LoginWithEmailAllowed: true, AccessTokenLifespan: 300,
		SSOSessionIdleTimeout: 28800, SSOSessionMaxLifespan: 43200,
		Attributes: map[string]string{keycloak.ManagedAttribute: owner},
	}
}

// RealmDrift lists the owned settings of got that differ from want.
func RealmDrift(got, want keycloak.Realm) []string {
	var out []string
	check := func(name string, differs bool) {
		if differs {
			out = append(out, name)
		}
	}
	check("enabled", got.Enabled != want.Enabled)
	check("displayName", got.DisplayName != want.DisplayName)
	check("displayNameHtml", got.DisplayNameHTML != want.DisplayNameHTML)
	check("sslRequired", got.SSLRequired != want.SSLRequired)
	check("registrationAllowed", got.RegistrationAllowed != want.RegistrationAllowed)
	check("resetPasswordAllowed", got.ResetPasswordAllowed != want.ResetPasswordAllowed)
	check("rememberMe", got.RememberMe != want.RememberMe)
	check("duplicateEmailsAllowed", got.DuplicateEmailsAllowed != want.DuplicateEmailsAllowed)
	check("loginWithEmailAllowed", got.LoginWithEmailAllowed != want.LoginWithEmailAllowed)
	check("accessTokenLifespan", got.AccessTokenLifespan != want.AccessTokenLifespan)
	check("ssoSessionIdleTimeout", got.SSOSessionIdleTimeout != want.SSOSessionIdleTimeout)
	check("ssoSessionMaxLifespan", got.SSOSessionMaxLifespan != want.SSOSessionMaxLifespan)
	for k, v := range want.Attributes {
		check("attribute "+k, got.Attributes[k] != v)
	}
	return out
}

// UserProfile is the declarative user profile of a Suite realm: the default attributes,
// siret and proconnect_roles for ProConnect, and unmanagedAttributePolicy ADMIN_EDIT,
// which the Messages identity sync needs to keep its attributes on the users.
const UserProfile = `{"attributes":[` +
	`{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},` +
	`{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"required":{"roles":["user"]},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},` +
	`{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},` +
	`{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},` +
	`{"name":"siret","displayName":"SIRET","permissions":{"view":["admin","user"],"edit":["admin"]},"multivalued":false},` +
	`{"name":"proconnect_roles","displayName":"ProConnect roles","permissions":{"view":["admin","user"],"edit":["admin"]},"multivalued":true}` +
	`],"unmanagedAttributePolicy":"ADMIN_EDIT"}`

// The requirements of the steps of a flow.
const (
	required    = "REQUIRED"
	alternative = "ALTERNATIVE"
)

// Step is one step of a desired flow: an authenticator, or a sub-flow with its steps.
type Step struct {
	Provider    string
	SubFlow     string
	Description string
	Requirement string
	// Config is the authenticator configuration of the step, set and read back through
	// the Admin API: a realm import leaves it empty.
	Config *keycloak.AuthenticatorConfig
	Steps  []Step
}

// FirstBrokerLogin is the alias of the operator's copy of the first broker login flow,
// with "detect existing user". It stays unbound until an identity provider names it
// (ProConnect, v0.6), and a Keycloak upgrade cannot change it.
const FirstBrokerLogin = "lsn first broker login"

// FirstBrokerLoginDescription describes the flow.
const FirstBrokerLoginDescription = `First broker login of the Suite realm, with "detect existing user"`

// FirstBrokerLoginSteps is the content of FirstBrokerLogin.
func FirstBrokerLoginSteps() []Step {
	return []Step{
		{Provider: "idp-review-profile", Requirement: required, Config: &keycloak.AuthenticatorConfig{
			Alias: "lsn review profile", Config: map[string]string{"update.profile.on.first.login": "missing"}}},
		{SubFlow: "lsn user creation or linking", Requirement: required, Steps: []Step{
			{Provider: "idp-create-user-if-unique", Requirement: alternative, Config: &keycloak.AuthenticatorConfig{
				Alias: "lsn create unique user", Config: map[string]string{"require.password.update.after.registration": "false"}}},
			{SubFlow: "lsn handle existing account", Requirement: alternative, Steps: []Step{
				{Provider: "idp-confirm-link", Requirement: required},
				{SubFlow: "lsn account verification options", Requirement: required, Steps: []Step{
					{Provider: "idp-email-verification", Requirement: alternative},
					{SubFlow: "lsn verify existing account by re-authentication", Requirement: alternative, Steps: []Step{
						{Provider: "idp-username-password-form", Requirement: required},
					}},
				}},
			}},
		}},
	}
}

// Flatten lists the steps of the top-level flow top depth-first, with their depth, as
// Keycloak lists the executions of a flow.
func Flatten(top string, steps []Step) []FlatStep {
	var out []FlatStep
	var walk func(steps []Step, parent string, level int)
	walk = func(steps []Step, parent string, level int) {
		for _, s := range steps {
			out = append(out, FlatStep{Step: s, Parent: parent, Level: level})
			if s.SubFlow != "" {
				walk(s.Steps, s.SubFlow, level+1)
			}
		}
	}
	walk(steps, top, 0)
	return out
}

// FlatStep is a step with the flow it belongs to and its depth.
type FlatStep struct {
	Step
	Parent string
	Level  int
}
