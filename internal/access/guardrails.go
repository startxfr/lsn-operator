/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package access

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// Guardrails checks a Suite, or an app, against the guardrails that its SuitePlatform sets (ADR-0028), after the
// enrolment of its namespace: the namespace, then every host (the domain of a Suite, the hostname of each app). It returns
// the first refusal, or nil.
func Guardrails(sp *lasuitev1alpha1.SuitePlatform, namespace string, namespaceLabels map[string]string,
	hosts ...string) *Refusal {
	if !NamespaceAllowed(sp.Spec.AllowedNamespaces, sp.Spec.NamespaceSelector, namespace, namespaceLabels) {
		return &Refusal{lasuitev1alpha1.ReasonNamespaceNotAllowed, fmt.Sprintf(
			"the SuitePlatform %s does not allow the namespace %s (allowedNamespaces %v, namespaceSelector %v): the cluster admin "+
				"adds it to the platform, and nothing is applied until then", sp.Name, namespace, sp.Spec.AllowedNamespaces,
			sp.Spec.NamespaceSelector)}
	}
	return DomainsRefusal(sp, hosts...)
}

// DomainsRefusal refuses the first host that the allowedDomains of the platform do not allow, or nil. An empty host is
// skipped.
func DomainsRefusal(sp *lasuitev1alpha1.SuitePlatform, hosts ...string) *Refusal {
	for _, host := range hosts {
		if host != "" && !DomainAllowed(sp.Spec.AllowedDomains, host) {
			return &Refusal{lasuitev1alpha1.ReasonDomainNotAllowed, fmt.Sprintf(
				"the SuitePlatform %s does not allow the host %s (allowedDomains %v): nothing is applied until it does or the "+
					"host changes", sp.Name, shownHost(host), sp.Spec.AllowedDomains)}
		}
	}
	return nil
}

// maxShownHost is the length of a refused host that a message quotes: the field has no length limit in the CRD, and a
// condition message has one.
const maxShownHost = 80

// shownHost is a host as a message quotes it: quoted, so that no character of it is taken for the message, and cut after
// maxShownHost bytes, with "..." after the closing quote.
func shownHost(host string) string {
	if len(host) > maxShownHost {
		return fmt.Sprintf("%q...", host[:maxShownHost])
	}
	return fmt.Sprintf("%q", host)
}

// HostnameRefusal refuses the first hostname that is not a lowercase DNS-1123 name: at most 253 characters, labels of 1 to
// 63 characters of a-z, 0-9 and -, that start and end with a letter or a digit, and no trailing dot. A hostname names a
// Route and goes, as written, into URLs: the redirect URIs and the web origin of a Keycloak client, the SDK origin of
// Drive, the Drive URL of Messages, the CORS rule that the operator expects on a bucket. Such a host never had a working
// Route, and a character such as / # @ : ? * would change what those URLs mean. It runs on every
// platform, also one that sets no allowedDomains. An empty hostname is skipped: the caller derives it or requires it.
func HostnameRefusal(hosts ...string) *Refusal {
	for _, host := range hosts {
		if host == "" || ValidHostname(host) {
			continue
		}
		return &Refusal{lasuitev1alpha1.ReasonDomainNotAllowed, fmt.Sprintf(
			"the host %s is not a valid hostname (a lowercase DNS-1123 name, at most 253 characters, labels of at most 63): "+
				"nothing is applied until it changes", shownHost(host))}
	}
	return nil
}

// ValidHostname tells whether a host is a lowercase DNS-1123 name, with labels of at most 63 characters.
func ValidHostname(host string) bool {
	if len(validation.IsDNS1123Subdomain(host)) > 0 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(validation.IsDNS1123Label(label)) > 0 {
			return false
		}
	}
	return true
}

// NamespaceAllowed tells whether a namespace is named, or carries every label of the selector. With neither set, every
// namespace is allowed: the enrolment is the only rule.
func NamespaceAllowed(names []string, selector map[string]string, namespace string, labels map[string]string) bool {
	if len(names) == 0 && len(selector) == 0 {
		return true
	}
	if slices.Contains(names, namespace) {
		return true
	}
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// DomainAllowed tells whether a domain is in the list: an entry is a domain, which matches itself only, or *.domain, which
// matches any subdomain of it and not the domain. With no entry, every domain is allowed.
func DomainAllowed(allowed []string, domain string) bool {
	if len(allowed) == 0 {
		return true
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, a := range allowed {
		a = strings.ToLower(a)
		if suffix, ok := strings.CutPrefix(a, "*."); ok {
			if strings.HasSuffix(domain, "."+suffix) && len(domain) > len(suffix)+1 {
				return true
			}
			continue
		}
		if domain == a {
			return true
		}
	}
	return false
}
