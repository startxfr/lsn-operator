/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"fmt"
	"path"
	"slices"

	"helm.sh/helm/v4/pkg/chart/common"
	"k8s.io/client-go/discovery"
)

// Capabilities reads the Kubernetes version and the served API versions from discovery,
// as Helm does for .Capabilities. A group that fails discovery is left out instead of
// failing the render, as in Helm.
func Capabilities(dc discovery.DiscoveryInterface) (*common.Capabilities, error) {
	info, err := dc.ServerVersion()
	if err != nil {
		return nil, fmt.Errorf("read the Kubernetes version: %w", err)
	}
	kv, err := common.ParseKubeVersion(info.GitVersion)
	if err != nil {
		return nil, fmt.Errorf("parse the Kubernetes version %q: %w", info.GitVersion, err)
	}
	groups, resources, err := dc.ServerGroupsAndResources()
	if err != nil && !discovery.IsGroupDiscoveryFailedError(err) {
		return nil, fmt.Errorf("read the served API versions: %w", err)
	}
	set := map[string]bool{}
	for _, g := range groups {
		for _, gv := range g.Versions {
			set[gv.GroupVersion] = true
		}
	}
	for _, list := range resources {
		for _, r := range list.APIResources {
			set[path.Join(list.GroupVersion, r.Kind)] = true
		}
	}
	versions := make(common.VersionSet, 0, len(set))
	for v := range set {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	return &common.Capabilities{
		KubeVersion: *kv,
		APIVersions: versions,
		HelmVersion: common.DefaultCapabilities.HelmVersion,
	}, nil
}
