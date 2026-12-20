/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristTheFormerCheckPassesThePodsOfTheRenderBefore (review B0 of lsn-security on 399d8b1, built on the test of reviewer B): during a rollout the Deployment and the StatefulSet as the cluster holds
// them already carry the new render, and the Pods of the render before still run. The current check finds the old Pods (as controlled objects, nothing else); the former check passes them, each in
// full, and its other findings are about the workloads only, which the reconciler judges with the current check (rollingOut reads only the objects of the former check).
func TestGristTheFormerCheckPassesThePodsOfTheRenderBefore(t *testing.T) {
	for name, change := range map[string]func(p *Params){
		"image digest":     func(p *Params) { p.Image = strings.Replace(p.Image, p.Image[len(p.Image)-4:], "9999", 1) },
		"connections hash": func(p *Params) { p.ConnectionsHash = "feedbeef" },
		"admin email":      func(p *Params) { p.AdminEmail = "other.admin@example.org" },
	} {
		p1, p2 := testParams(false), testParams(false)
		change(&p2)
		objs1, objs2 := objects(renderGrist(t, p1, nil)), objects(renderGrist(t, p2, nil))
		oldPods := podsOf(t, copyObjects(objs1))
		facts := factsFor(oldPods)
		live := append(copyObjects(objs2), oldPods...)
		cur := LiveFindings(live, liveEffect(p2, objs2), facts)
		former := LiveFindings(live, liveEffect(p1, objs1), facts)
		if len(cur.Other) != 0 || len(cur.Objects) != len(oldPods) {
			t.Errorf("%s: the current check: other %v, %d of %d old Pods found", name, cur.Other, len(cur.Objects), len(oldPods))
		}
		if len(former.Objects) != 0 {
			t.Errorf("%s: the former check refuses a Pod of the render before: %v", name, former.Objects)
		}
		for _, o := range former.Other {
			if !strings.HasPrefix(o, "Deployment/") && !strings.HasPrefix(o, "StatefulSet/") {
				t.Errorf("%s: a finding of the former check is not about a workload: %s", name, o)
			}
		}
		// A Pod changed by another writer during the rollout equals neither render: both checks find it.
		bad := podsOf(t, copyObjects(objs1))
		ann := bad[0].GetAnnotations()
		ann["k8s.v1.cni.cncf.io/networks"] = "evil"
		bad[0].SetAnnotations(ann)
		if f := LiveFindings(append(copyObjects(objs2), bad...), liveEffect(p1, objs1), factsFor(bad)); len(f.Objects) == 0 {
			t.Errorf("%s: the former check passes a Pod that another writer changed", name)
		}
	}
}
