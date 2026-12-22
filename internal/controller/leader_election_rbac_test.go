/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"os"
	"regexp"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"
)

// leaderElectionRole reads the Role of the leader election, and the lock that cmd/main.go names.
func leaderElectionRole(t interface{ Fatal(...any) }) (rbacv1.Role, string) {
	data, err := os.ReadFile("../../config/rbac/leader_election_role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var role rbacv1.Role
	if err := yaml.Unmarshal(data, &role); err != nil {
		t.Fatal(err)
	}
	main, err := os.ReadFile("../../cmd/main.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`LeaderElectionID:\s*"([^"]+)"`).FindAllSubmatch(main, -1)
	if len(m) != 1 {
		t.Fatal("cmd/main.go must name one LeaderElectionID")
	}
	return role, string(m[0][1])
}

// TestLeaderElectionRole checks the Role of the leader election (F19 of lsn-security, v0.11.3). OLM promotes it to a
// ClusterRole when the operator watches all namespaces, so it must grant nothing beyond the lock: create on Leases (which
// cannot overwrite one), get, update and patch on the lock only, and events; no ConfigMap, no list, watch or delete.
func TestLeaderElectionRole(t *testing.T) {
	role, id := leaderElectionRole(t)
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"create"}},
		{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, ResourceNames: []string{id},
			Verbs: []string{"get", "update", "patch"}},
		{APIGroups: []string{""}, Resources: []string{"events"}, Verbs: []string{"create", "patch"}},
	}
	if !slices.EqualFunc(role.Rules, want, func(a, b rbacv1.PolicyRule) bool {
		return slices.Equal(a.APIGroups, b.APIGroups) && slices.Equal(a.Resources, b.Resources) &&
			slices.Equal(a.ResourceNames, b.ResourceNames) && slices.Equal(a.Verbs, b.Verbs) && len(a.NonResourceURLs) == 0
	}) {
		t.Errorf("rules = %+v, want %+v", role.Rules, want)
	}
}

var _ = Describe("Leader election Role", func() {
	ctx := context.Background()

	It("lets the manager take and renew its lock, and nothing else (F19, v0.11.3)", func() {
		role, id := leaderElectionRole(GinkgoT())
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lsn-le-rbac"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ns) })
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "controller-manager"}}
		Expect(k8sClient.Create(ctx, sa)).To(Succeed())
		role.Namespace = ns.Name
		Expect(k8sClient.Create(ctx, &role)).To(Succeed())
		Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "leader-election-rolebinding"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: ns.Name, Name: sa.Name}},
		})).To(Succeed())
		// A Lease of another name, which the Role must not reach.
		other := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "someone-else"}}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())

		asSA := rest.CopyConfig(cfg)
		asSA.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + ns.Name + ":" + sa.Name}

		By("taking the lock, and renewing it, as the manager does with the rights of the Role alone")
		leaseDuration, renewDeadline, retryPeriod := 3*time.Second, 2*time.Second, 200*time.Millisecond
		mgr, err := ctrl.NewManager(asSA, ctrl.Options{
			Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
			LeaderElection: true, LeaderElectionID: id, LeaderElectionNamespace: ns.Name,
			LeaseDuration: &leaseDuration, RenewDeadline: &renewDeadline, RetryPeriod: &retryPeriod,
		})
		Expect(err).NotTo(HaveOccurred())
		mgrCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { defer GinkgoRecover(); done <- mgr.Start(mgrCtx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(done, 10*time.Second).Should(Receive())
		})
		Eventually(mgr.Elected(), 15*time.Second).Should(BeClosed())
		lease := &coordinationv1.Lease{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns.Name, Name: id}, lease)).To(Succeed())
		first := lease.Spec.RenewTime.DeepCopy()
		Eventually(func() bool {
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns.Name, Name: id}, lease)).To(Succeed())
			return lease.Spec.RenewTime.After(first.Time)
		}, 10*time.Second, retryPeriod).Should(BeTrue(), "the manager renews its lock")
		Consistently(done, 2*leaseDuration, retryPeriod).ShouldNot(Receive(), "the manager keeps its lock")
		// The event of the election: a write that the Role refuses is only logged, so the rule for events is proven here.
		Eventually(func() bool {
			list := &corev1.EventList{}
			Expect(k8sClient.List(ctx, list, client.InNamespace(ns.Name))).To(Succeed())
			return slices.ContainsFunc(list.Items, func(e corev1.Event) bool {
				return e.Reason == "LeaderElection" && e.InvolvedObject.Name == id
			})
		}, 10*time.Second, retryPeriod).Should(BeTrue(), "the manager records its election, with the rights of the Role")

		By("refusing what the Role no longer gives")
		c, err := client.New(asSA, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		forbidden := func(err error) {
			GinkgoHelper()
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "%v", err)
		}
		forbidden(c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "lock"}}))
		forbidden(c.Get(ctx, client.ObjectKeyFromObject(other), &coordinationv1.Lease{}))
		forbidden(c.List(ctx, &coordinationv1.LeaseList{}, client.InNamespace(ns.Name)))
		forbidden(c.Delete(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: id}}))
		forbidden(c.Delete(ctx, other))
		taken := other.DeepCopy()
		holder := "intruder"
		taken.Spec.HolderIdentity = &holder
		forbidden(c.Update(ctx, taken))
		err = c.Create(ctx, &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "someone-else"}})
		Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "a create never overwrites a Lease: %v", err)
	})
})
