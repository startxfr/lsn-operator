/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package access

import (
	"fmt"
	"slices"
	"strings"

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
	for _, host := range hosts {
		if host != "" && !DomainAllowed(sp.Spec.AllowedDomains, host) {
			return &Refusal{lasuitev1alpha1.ReasonDomainNotAllowed, fmt.Sprintf(
				"the SuitePlatform %s does not allow the host %s (allowedDomains %v): nothing is applied until it does or the "+
					"host changes", sp.Name, host, sp.Spec.AllowedDomains)}
		}
	}
	return nil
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
