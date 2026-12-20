/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"reflect"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// laggingCache serves to every Get of an object it holds a copy of that copy, taken before the pass, as an informer cache that lags
// the API server would; every other call goes to the client (the G1 finding of the v0.11.0-rc.1 gate and the audit of lsn-security).
type laggingCache struct {
	client.Client
	stale []client.Object
}

func (c laggingCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	for _, s := range c.stale {
		if s.GetName() == key.Name && s.GetNamespace() == key.Namespace && sameKind(s, obj) {
			reflect.ValueOf(obj).Elem().Set(reflect.ValueOf(s.DeepCopyObject()).Elem())
			return nil
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// sameKind tells whether two objects are of one kind: by group and kind for unstructured objects, by type for typed ones.
func sameKind(a, b client.Object) bool {
	ua, aUnstructured := a.(*unstructured.Unstructured)
	ub, bUnstructured := b.(*unstructured.Unstructured)
	if aUnstructured != bUnstructured {
		return false
	}
	if aUnstructured {
		return ua.GroupVersionKind().GroupKind() == ub.GroupVersionKind().GroupKind()
	}
	return reflect.TypeOf(a) == reflect.TypeOf(b)
}
