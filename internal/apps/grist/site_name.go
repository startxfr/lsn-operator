/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The site of a Grist is named after the namespace of the app (GRIST_SINGLE_ORG), and Grist treats some names in its own way. Read of the fork (not run), at the commit of the settings table:
//   - "docs" is the pseudo-organisation that merges the personal sites (HomeDBManager.mergedOrgDomain). setUpSingleOrg (stubs/app/server/server.ts) creates no site for it, and the instance
//     silently becomes a personal-site instance: every user their own site, no team site, whatever the operator pinned for personal sites.
//   - every other name goes through checkSubdomainValidity (app/common/orgNameUtils.ts) when the site is created at start: an invalid name stops the server at start (a crash loop that says
//     "Domain is not permitted"), after the database was set up.
//
// The operator refuses these names before any workload exists: a Suite in a namespace of that kind does not turn into another mode, it says why. The list is a copy of the fork, and
// hack/grist-settings.py checks it against the file of the fork (the `site` lines of hack/grist-settings-reviewed.tsv).

var (
	siteNameChars = regexp.MustCompile(`^[a-z0-9][-a-z0-9]*$`)
	// ReservedSitePrefixes are the prefixes that checkSubdomainValidity refuses.
	ReservedSitePrefixes = []string{"docs-", "o-", "doc-worker-", "_", "v1-"}
	// ReservedSiteNames are the names of BLACKLISTED_SUBDOMAINS, sorted.
	ReservedSiteNames = []string{
		"1ogin", "1ogin-dev", "1ogin-s", "admin", "api", "apple", "aws", "beta", "blog", "community", "current", "dev", "docs", "facebook", "fb", "forum", "ftp", "git",
		"google", "gristlogin", "help", "imap", "issues", "kb", "login", "login-dev", "login-s", "mail", "metrics", "microsoft", "ms", "phab", "pop", "prod", "releases",
		"smtp", "staging", "static", "store", "support", "telemetry", "test", "try", "twitter", "vpn", "w", "wiki", "wpx", "ww", "www", "wwww", "wwwww", "youtube", "yt",
	}
)

// CheckSiteName refuses a namespace that Grist would take for another mode or refuse at start. It is the rule of checkSubdomainValidity, plus "docs", which that function also refuses but which
// the entry point lets through.
func CheckSiteName(name string) error {
	if name == "docs" {
		return fmt.Errorf("the namespace is called docs, which is the personal-site mode of Grist: a Grist here would be an instance where each user has their own site and there is no team site; " +
			"use another namespace")
	}
	switch {
	case !siteNameChars.MatchString(name):
		return fmt.Errorf("the namespace %q cannot name the site of Grist: lower-case letters, digits and dashes, starting with a letter or a digit", name)
	case len(name) <= 2 || len(name) > 63:
		return fmt.Errorf("the namespace %q cannot name the site of Grist: between 3 and 63 characters", name)
	case slices.Contains(ReservedSiteNames, name):
		return fmt.Errorf("the namespace %q is a name that Grist reserves for itself and refuses for a site: use another namespace", name)
	}
	for _, prefix := range ReservedSitePrefixes {
		if strings.HasPrefix(name, prefix) {
			return fmt.Errorf("the namespace %q starts with %q, which Grist reserves: use another namespace", name, prefix)
		}
	}
	return nil
}
