//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
)

// After a failed spec, the state of the namespaces under test goes to the test output, so
// that a red run in CI explains itself. A JustAfterEach runs right after the spec, before
// any AfterEach and before the AfterAll that an Ordered container runs when a spec fails:
// a suite-level AfterEach ran after the namespaces were gone. The dump never reads a
// Secret: the output of CI is public.
var _ = JustAfterEach(func() {
	if CurrentSpecReport().Failed() {
		dumpTestNamespaces()
	}
})

// appKinds are the kinds of the operator whose description says why an app is not
// Available.
const appKinds = "suites,docs,drives,messages,filescanners"

// dumpTestNamespaces prints, for each namespace of the e2e tests: its pods and events,
// the description of the app resources and of the pods that are not ready, and the logs
// of their containers (the previous run of a restarted one too); then the resources of
// the node.
func dumpTestNamespaces() {
	show := func(title, out string) { _, _ = fmt.Fprintf(GinkgoWriter, "== %s\n%s\n", title, out) }
	names, _ := kubectl("get", "namespaces", "-o", `jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}`)
	for _, ns := range strings.Fields(names) {
		if !strings.HasPrefix(ns, "lsn-e2e") {
			continue
		}
		out, _ := kubectl("-n", ns, "get", "pods", "-o", "wide")
		show(ns+": pods", out)
		out, _ = kubectl("-n", ns, "get", "events", "--sort-by=.lastTimestamp")
		show(ns+": events", out)
		out, _ = kubectl("-n", ns, "describe", appKinds)
		show(ns+": app resources", out)
		// The pods whose containers are not all ready, with the names of their containers.
		pods, _ := kubectl("-n", ns, "get", "pods", "-o",
			`jsonpath={range .items[*]}{.metadata.name}{" "}{range .status.containerStatuses[*]}`+
				`{.name}{"="}{.ready}{" "}{end}{"\n"}{end}`)
		for _, line := range strings.Split(pods, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.Contains(line, "=false") {
				continue
			}
			pod := fields[0]
			out, _ = kubectl("-n", ns, "describe", "pod", pod)
			show(ns+"/"+pod+": describe", out)
			for _, c := range fields[1:] {
				container, ready, _ := strings.Cut(c, "=")
				if ready != "false" {
					continue
				}
				out, _ = kubectl("-n", ns, "logs", pod, "-c", container, "--tail=200")
				show(ns+"/"+pod+"/"+container+": logs", out)
				out, _ = kubectl("-n", ns, "logs", pod, "-c", container, "--tail=200", "--previous")
				show(ns+"/"+pod+"/"+container+": logs of the previous run", out)
			}
		}
	}
	out, err := kubectl("top", "nodes")
	if err != nil {
		out, _ = kubectl("describe", "nodes")
	}
	show("node resources", out)
}
