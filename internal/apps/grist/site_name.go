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
//   - "docs" is the pseudo-organisation that merges the personal sites (HomeDBManager.mergedOrgDomain). setUpSingleOrg (stubs/app/server/server.ts) creates no site for it and the server starts (seen in kind),
//     but the Suite pins GRIST_PERSONAL_ORGS=false, and then getOrg on the merged org answers 404 "Personal orgs are disabled" (HomeDBManager.ts, read, not run) while no team site exists: a broken
//     instance, not a working personal-site one.
//   - the prefixes "docs-" and "o-" are read by HomeDBManager._wherePlainOrg as "the personal org of user <n>" and "the org with id <n>": a namespace such as o-1 may tie the instance to an
//     existing org (on an empty database the support user's personal org may be org 1) instead of creating a site, and a non-numeric rest gives a database error (seen in kind with docs-x).
//     Keeping these two prefixes refused is a must-keep of the rule.
//   - the names that checkSubdomainValidity (app/common/orgNameUtils.ts) refuses (reserved names, length, characters) stop the server at start when the site is created, with "Domain is not permitted"
//     (seen in kind for www) or with the length message "Domain must contain more than 2 characters" (seen for ab), after the database was set up: a crash loop.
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
		return fmt.Errorf("the namespace is called docs, which Grist reads as the pseudo-organisation of the personal sites (the personal-site mode): the Suite turns personal sites off, so a Grist here " +
			"would answer \"Personal orgs are disabled\" to every request for its site and have no team site; use another namespace")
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
