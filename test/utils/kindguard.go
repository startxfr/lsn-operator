/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package utils

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/client-go/tools/clientcmd"
)

// The e2e tests deploy the operator, then delete every Suite and SuitePlatform of the cluster that they reach, and
// its lasuite CRDs. On 2026-12-22 a `go test ./...` compiled and ran them with no KUBECONFIG: kubectl took the
// default context of the machine, a shared lab cluster as its admin, and the cleanup deleted its lasuite CRDs and
// every object of them. Layers, each failing closed:
//  1. the files of test/e2e build only with the tag e2e, which only make test-e2e passes;
//  2. TestE2E needs the opt-in LSN_E2E=1 and an explicit KUBECONFIG that is not in ~/.kube (Target, before any
//     call);
//  3. the context of that kubeconfig is kind-<KIND_CLUSTER> on the loopback address, its server is the one that
//     kind gives for that cluster on this machine, and every node of it has a kind:// providerID (Target);
//  4. the teardown deletes only after this run deployed the CRDs and labelled them with its run label, and after
//     layer 3 again (TeardownAllowed);
//  5. make test-e2e writes the kubeconfig of its kind cluster to its own file and sets KUBECONFIG to it.

// OptInEnv is the variable that make test-e2e sets: without it, TestE2E does nothing.
const OptInEnv = "LSN_E2E"

// RunLabel is the label that a run of the e2e tests puts on the lasuite CRDs that it deployed, with the id of the
// run.
const RunLabel = "lsn-operator-e2e/run"

// LasuiteCRDs are the names of the lasuite CRDs that make deploy installs and make undeploy deletes (config/crd/bases;
// TestLasuiteCRDs keeps them in step).
var LasuiteCRDs = []string{
	"docs.lasuite.startx.fr", "drives.lasuite.startx.fr", "filescanners.lasuite.startx.fr", "grists.lasuite.startx.fr",
	"messages.lasuite.startx.fr", "suiteplatforms.lasuite.startx.fr", "suites.lasuite.startx.fr",
}

// Runner runs a command (kind or kubectl) and returns its standard output; tests inject one that records the calls.
type Runner func(name string, args ...string) (string, error)

// KindContext checks the settings and the kubeconfig file alone, with no call to any cluster or to kind: the
// opt-in, KIND_CLUSTER, one explicit KUBECONFIG outside ~/.kube, its current context kind-<cluster>, and the server
// of that context on the loopback address. It returns the server.
func KindContext(optIn, kubeconfig, cluster, home string) (string, error) {
	if optIn != "1" {
		return "", fmt.Errorf("%s is not 1: run the e2e tests with make test-e2e", OptInEnv)
	}
	if cluster == "" {
		return "", errors.New("KIND_CLUSTER is not set: run the e2e tests with make test-e2e")
	}
	if kubeconfig == "" {
		return "", errors.New("KUBECONFIG is not set: kubectl would use the default context of this machine; " +
			"run make test-e2e")
	}
	if strings.ContainsRune(kubeconfig, os.PathListSeparator) {
		return "", errors.New("KUBECONFIG names more than one file: give the kubeconfig of the kind cluster alone")
	}
	abs, err := filepath.Abs(kubeconfig)
	if err != nil {
		return "", fmt.Errorf("KUBECONFIG %s: %w", kubeconfig, err)
	}
	// The file itself, through every symbolic link: a link elsewhere to ~/.kube/config is ~/.kube/config.
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("read KUBECONFIG %s: %w", kubeconfig, err)
	}
	if home != "" {
		kubes := []string{filepath.Join(home, ".kube")}
		if r, err := filepath.EvalSymlinks(kubes[0]); err == nil && r != kubes[0] {
			kubes = append(kubes, r)
		}
		for _, kube := range kubes {
			for _, p := range []string{abs, real} {
				if p == kube || strings.HasPrefix(p, kube+string(filepath.Separator)) {
					return "", fmt.Errorf("KUBECONFIG %s is in %s, the kubeconfig of this machine: run make test-e2e, "+
						"which writes its own", kubeconfig, kube)
				}
			}
		}
	}
	cfg, err := clientcmd.LoadFromFile(real)
	if err != nil {
		return "", fmt.Errorf("read KUBECONFIG %s: %w", kubeconfig, err)
	}
	want := "kind-" + cluster
	if cfg.CurrentContext != want {
		return "", fmt.Errorf("the current context of %s is %q, not %q", kubeconfig, cfg.CurrentContext, want)
	}
	ctx, ok := cfg.Contexts[want]
	if !ok || ctx == nil {
		return "", fmt.Errorf("the kubeconfig %s has no context %q", kubeconfig, want)
	}
	if ctx.Cluster != want {
		return "", fmt.Errorf("the context %q names the cluster %q, not %q", want, ctx.Cluster, want)
	}
	c, ok := cfg.Clusters[ctx.Cluster]
	if !ok || c == nil {
		return "", fmt.Errorf("the context %q names a cluster %q that the kubeconfig does not have", want, ctx.Cluster)
	}
	u, err := url.Parse(c.Server)
	if err != nil {
		return "", fmt.Errorf("the server of the context %q cannot be read: %w", want, err)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("the server of the context %q is %s, not on the loopback address where kind publishes it",
			want, host)
	}
	return c.Server, nil
}

// KindOwns checks with kind itself (the container engine of this machine, not the cluster) that kind runs a cluster
// of that name and gives the same server for it.
func KindOwns(run Runner, cluster, server string) error {
	out, err := run("kind", "get", "kubeconfig", "--name", cluster)
	if err != nil {
		return fmt.Errorf("kind does not give the kubeconfig of a cluster %q on this machine: %w", cluster, err)
	}
	cfg, err := clientcmd.Load([]byte(out))
	if err != nil {
		return fmt.Errorf("the kubeconfig that kind gives for %q cannot be read: %w", cluster, err)
	}
	c, ok := cfg.Clusters["kind-"+cluster]
	if !ok || c == nil || c.Server != server {
		return fmt.Errorf("kind gives another server for the cluster %q than KUBECONFIG", cluster)
	}
	return nil
}

// KindNodes checks that the cluster has nodes and that each has a kind:// providerID. It is the first call to the
// cluster.
func KindNodes(run Runner, cluster string) error {
	out, err := run("kubectl", "--context", "kind-"+cluster, "get", "nodes", "-o",
		`jsonpath={range .items[*]}{.spec.providerID}{"\n"}{end}`)
	if err != nil {
		return fmt.Errorf("the nodes of the cluster cannot be read: %w", err)
	}
	ids := strings.Fields(out)
	if len(ids) == 0 {
		return errors.New("the cluster lists no node")
	}
	for _, id := range ids {
		if !strings.HasPrefix(id, "kind://") {
			return fmt.Errorf("a node of the cluster has the providerID %q, not a kind:// one", id)
		}
	}
	// A node with no providerID prints nothing: count the nodes too.
	names, err := run("kubectl", "--context", "kind-"+cluster, "get", "nodes", "-o",
		`jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}`)
	if err != nil {
		return fmt.Errorf("the nodes of the cluster cannot be read: %w", err)
	}
	if n := len(strings.Fields(names)); n != len(ids) {
		return fmt.Errorf("%d nodes of the cluster, %d with a kind:// providerID", n, len(ids))
	}
	return nil
}

// Target runs layers 2 and 3 in order: the settings and the file first, then kind, then the cluster. Nothing is
// called while an earlier check refuses.
func Target(getenv func(string) string, home string, run Runner) error {
	cluster := getenv("KIND_CLUSTER")
	server, err := KindContext(getenv(OptInEnv), getenv("KUBECONFIG"), cluster, home)
	if err != nil {
		return err
	}
	if err := KindOwns(run, cluster, server); err != nil {
		return err
	}
	return KindNodes(run, cluster)
}

// TeardownAllowed tells whether the teardown of the e2e tests may delete: only when this run deployed the CRDs
// (runID, set after a successful deploy and the label of the CRDs), the target is checked again, and every lasuite
// CRD of the cluster carries the run label of this run. The checks run in that order, and any error refuses.
func TeardownAllowed(runID string, target func() error, crdRuns func() ([]string, error)) error {
	if runID == "" {
		return errors.New("this run did not deploy the operator")
	}
	if err := target(); err != nil {
		return err
	}
	runs, err := crdRuns()
	if err != nil {
		return fmt.Errorf("the lasuite CRDs cannot be read: %w", err)
	}
	if len(runs) == 0 {
		return errors.New("the cluster has no lasuite CRD")
	}
	for _, r := range runs {
		if r != runID {
			return fmt.Errorf("a lasuite CRD carries the run %q, not %q", r, runID)
		}
	}
	return nil
}
