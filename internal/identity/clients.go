/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"bytes"
	"net/url"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// Connections that the realm of a Suite gives its apps (connection Secret layout).
const (
	// ConnectionOIDC is the client of an app: issuer, internalIssuer, clientId and
	// clientSecret.
	ConnectionOIDC = "oidc"
	// ConnectionIdentitySync is the service account of the Messages identity sync: url,
	// realm, clientId and clientSecret.
	ConnectionIdentitySync = "identitySync"
)

// attrPostLogoutRedirects is the attribute of a client that lists the URIs that Keycloak may send a user to after the logout.
const attrPostLogoutRedirects = "post.logout.redirect.uris"

// IdentitySyncClientID is the service account client of the Messages identity sync.
const IdentitySyncClientID = "serviceaccount-messages"

// IdentitySyncRoles are the realm-management roles of the Messages identity sync,
// exactly (lsn-startx-context keycloak-v0.5-lab-findings.md, T1).
var IdentitySyncRoles = []string{"query-users", "manage-users", "view-users", "view-realm"}

// RealmManagementClient is the built-in client that holds the admin roles of a realm.
const RealmManagementClient = "realm-management"

// siret is the user attribute and claim of the SIRET number, for ProConnect.
const siret = "siret"

// SiretMapper copies the siret user attribute into the tokens and userinfo.
func SiretMapper() keycloak.ProtocolMapper {
	return keycloak.ProtocolMapper{Name: siret, Protocol: "openid-connect", Mapper: "oidc-usermodel-attribute-mapper",
		Config: map[string]string{
			"user.attribute": siret, "claim.name": siret, "jsonType.label": "String",
			"id.token.claim": trueValue, "access.token.claim": trueValue, "userinfo.token.claim": trueValue,
		}}
}

// Attributes of the back-channel logout of a client (OIDC Back-Channel Logout): Keycloak
// calls the URL with a logout token that holds the session, when a user signs out of any
// client of the realm (ADR-0022).
const (
	BackchannelLogoutURL             = "backchannel.logout.url"
	BackchannelLogoutSessionRequired = "backchannel.logout.session.required"
)

// BackchannelLogoutPath is the back-channel logout view of the apps (django-lasuite).
const BackchannelLogoutPath = "/api/v1.0/backchannel-logout/"

// AppClient is the client of an app that signs users in, at host, tagged with its owner:
// Keycloak signs the user out of it through its back-channel logout URL, and its
// front-channel logout is off.
func AppClient(app, displayName, host, owner string) keycloak.OIDCClient {
	base := "https://" + host
	redirects := []string{base + "/api/v1.0/callback/"}
	if app == "messages" {
		redirects = append(redirects, base+"/api/v1.0/logout-callback/")
	}
	return keycloak.OIDCClient{
		ClientID: app, Name: displayName, Enabled: true, StandardFlowEnabled: true,
		RootURL: base, BaseURL: base, RedirectURIs: redirects, WebOrigins: []string{base},
		Attributes: map[string]string{
			attrPostLogoutRedirects:          base + "/*",
			BackchannelLogoutURL:             base + BackchannelLogoutPath,
			BackchannelLogoutSessionRequired: trueValue,
			keycloak.ManagedAttribute:        owner,
		},
	}
}

// GristClient is the client of Grist, at host, tagged with its owner. Grist logs a user in through /oauth2/callback (OIDCConfig.ts of grist-core, ADR-0031) and has no back-channel logout, so none is
// set: Keycloak would call a URL that does not exist. The logout is RP-initiated, back to the host of the app. The client is confidential with the standard flow, as the others are.
func GristClient(host, owner string) keycloak.OIDCClient {
	base := "https://" + host
	return keycloak.OIDCClient{
		ClientID: "grist", Name: "Grist", Enabled: true, StandardFlowEnabled: true,
		RootURL: base, BaseURL: base, RedirectURIs: []string{base + "/oauth2/callback"}, WebOrigins: []string{base},
		Attributes: map[string]string{
			attrPostLogoutRedirects: base + "/*",
			// Grist sends a PKCE challenge, as the library that it uses does by default (ADR-0031): the client requires it, with S256.
			"pkce.code.challenge.method": "S256",
			// Declared empty so that a back-channel logout URL that someone adds in the console is seen as drift and cleared, as ExtraClient does.
			BackchannelLogoutURL:             "",
			BackchannelLogoutSessionRequired: "",
			keycloak.ManagedAttribute:        owner,
		},
	}
}

// ExtraClient is the client of an entry of spec.identity.extraClients, tagged with its
// owner: a confidential client with the standard flow, its root URL as base URL, the
// origin of the root URL as web origin, the post-logout redirect URIs (by default
// <rootUrl>/*) and, when given, the back-channel logout URL.
func ExtraClient(e lasuitev1alpha1.ExtraClient, owner string) keycloak.OIDCClient {
	root := strings.TrimRight(e.RootURL, "/")
	name := e.DisplayName
	if name == "" {
		name = e.ClientID
	}
	post := e.PostLogoutRedirectURIs
	if len(post) == 0 {
		post = []string{root + "/*"}
	}
	origin := root
	if u, err := url.Parse(root); err == nil && u.Host != "" {
		origin = u.Scheme + "://" + u.Host
	}
	// An empty back-channel URL clears the one that a removed backchannelLogoutUrl left.
	session := ""
	if e.BackchannelLogoutURL != "" {
		session = trueValue
	}
	return keycloak.OIDCClient{
		ClientID: e.ClientID, Name: name, Enabled: true, StandardFlowEnabled: true,
		RootURL: root, BaseURL: root, RedirectURIs: slices.Clone(e.RedirectURIs), WebOrigins: []string{origin},
		Attributes: map[string]string{
			attrPostLogoutRedirects:          strings.Join(post, "##"),
			BackchannelLogoutURL:             e.BackchannelLogoutURL,
			BackchannelLogoutSessionRequired: session,
			keycloak.ManagedAttribute:        owner,
		},
	}
}

// IdentitySyncClient is the service account client of the Messages identity sync, tagged
// with its owner.
func IdentitySyncClient(owner string) keycloak.OIDCClient {
	return keycloak.OIDCClient{
		ClientID: IdentitySyncClientID, Name: "Messages identity sync", Enabled: true, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: owner},
	}
}

// ClientDrift lists the owned fields of got that differ from want. Attributes that the
// operator does not declare, such as the "+" that Keycloak adds, are not drift.
func ClientDrift(got, want keycloak.OIDCClient) []string {
	var out []string
	check := func(name string, differs bool) {
		if differs {
			out = append(out, name)
		}
	}
	sorted := func(l []string) []string { return slices.Sorted(slices.Values(l)) }
	check("enabled", got.Enabled != want.Enabled)
	check("name", got.Name != want.Name)
	check("publicClient", got.Public != want.Public)
	check("standardFlowEnabled", got.StandardFlowEnabled != want.StandardFlowEnabled)
	check("serviceAccountsEnabled", got.ServiceAccountsEnabled != want.ServiceAccountsEnabled)
	check("directAccessGrantsEnabled", got.DirectAccessGrantsEnabled != want.DirectAccessGrantsEnabled)
	check("frontchannelLogout", got.FrontchannelLogout != want.FrontchannelLogout)
	check("rootUrl", got.RootURL != want.RootURL)
	check("baseUrl", got.BaseURL != want.BaseURL)
	check("redirectUris", !slices.Equal(sorted(got.RedirectURIs), sorted(want.RedirectURIs)))
	check("webOrigins", !slices.Equal(sorted(got.WebOrigins), sorted(want.WebOrigins)))
	for k, v := range want.Attributes {
		check("attribute "+k, got.Attributes[k] != v)
	}
	return out
}

// Issuer is the URL of a realm as the browser reaches it.
func Issuer(sp *lasuitev1alpha1.SuitePlatform, realm string) string {
	if !sp.Spec.Identity.Keycloak.Managed {
		return AdminEndpoint(sp) + "/realms/" + realm
	}
	return "https://" + sp.Spec.Identity.Keycloak.Hostname + "/realms/" + realm
}

// InternalIssuer is the URL of a realm as the pods reach it, through the Keycloak Service
// of a managed Keycloak; empty for an external one, which the pods reach by its URL.
func InternalIssuer(sp *lasuitev1alpha1.SuitePlatform, realm string) string {
	if !sp.Spec.Identity.Keycloak.Managed {
		return ""
	}
	return AdminURL(sp) + "/realms/" + realm
}

// OIDCSecret is the oidc connection Secret of an app, in the Suite namespace. ca, when it is not empty, is the CA bundle that the
// app trusts to reach the Keycloak that the pods call over HTTPS (the key ca.crt); the apps mount it.
func OIDCSecret(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, app, realm, clientID, secret string,
	ca []byte) *corev1.Secret {
	data := oidcData(sp, realm, clientID, secret)
	if len(ca) > 0 {
		data[infra.KeyCACert] = ca
	}
	return &corev1.Secret{
		TypeMeta:   secretType,
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: infra.SecretName(s.Name, app, ConnectionOIDC), Labels: infra.Labels(s.Name)},
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}

// WhereChanged tells whether a connection Secret says something else than the desired one about where Keycloak is and how to trust
// it: the issuer, the internal issuer, the URL and the CA. A client secret is not compared: it is the one of Keycloak.
func WhereChanged(have, desired map[string][]byte) bool {
	for _, k := range []string{"issuer", "internalIssuer", keyURL, infra.KeyCACert} {
		if !bytes.Equal(have[k], desired[k]) {
			return true
		}
	}
	return false
}

func oidcData(sp *lasuitev1alpha1.SuitePlatform, realm, clientID, secret string) map[string][]byte {
	data := map[string][]byte{
		"issuer":       []byte(Issuer(sp, realm)),
		"clientId":     []byte(clientID),
		"clientSecret": []byte(secret),
	}
	if internal := InternalIssuer(sp, realm); internal != "" {
		data["internalIssuer"] = []byte(internal)
	}
	return data
}

// IdentitySyncSecret is the identitySync connection Secret of Messages, in the Suite
// namespace: the Keycloak URL as the pods reach it, the realm and the service account.
func IdentitySyncSecret(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, realm, secret string, ca []byte) *corev1.Secret {
	data := map[string][]byte{
		keyURL:         []byte(AdminEndpoint(sp)),
		"realm":        []byte(realm),
		"clientId":     []byte(IdentitySyncClientID),
		"clientSecret": []byte(secret),
	}
	if len(ca) > 0 {
		data[infra.KeyCACert] = ca
	}
	return &corev1.Secret{
		TypeMeta: secretType,
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: infra.SecretName(s.Name, "messages", ConnectionIdentitySync),
			Labels: infra.Labels(s.Name)},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
}
