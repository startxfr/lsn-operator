/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristAContainerWithNoImageIsNeverGrist (review S-C of lsn-security): with an empty image in the Params, Effect lists an empty image as the image of Grist, and a container with no image field counted as one:
// the check saw a Grist and found nothing to say. An empty image is never an image of Grist, nor of a helper, and a container that has none is a refusal.
func TestGristAContainerWithNoImageIsNeverGrist(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		for _, image := range []string{communityImage, ""} {
			p := testParams(openshift)
			res := renderGrist(t, p, nil)
			p.Image = image // the Params that the effect is built from, not those of the render
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				objs := copyObjects(objects(res))
				spec, write := podOf(t, objs, kind)
				delete(firstContainer(spec), "image")
				write(spec)
				got := strings.Join(EffectViolations(objs, Effect(p)), "\n")
				if !strings.Contains(got, "the container has no image") {
					t.Errorf("openshift %v, image %q, %s: a container with no image is accepted: %s", openshift, image, kind, got)
				}
			}
			// every container of the app with no image, the check saw no Grist at all
			objs := copyObjects(objects(res))
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				spec, write := podOf(t, objs, kind)
				delete(firstContainer(spec), "image")
				write(spec)
			}
			if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "no container with the image of Grist") {
				t.Errorf("openshift %v, image %q: containers with no image count as Grist: %s", openshift, image, got)
			}
		}
	}
	if (EffectParams{Images: []string{""}}).isGristImage("") {
		t.Error("an empty image is an image of Grist")
	}
}
