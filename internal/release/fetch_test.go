/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"context"
	"errors"
	"testing"
)

func TestRefusePlainHTTP(t *testing.T) {
	calls := 0
	fetch := RefusePlainHTTP(func(context.Context, Source, string) (*Resolved, error) {
		calls++
		return &Resolved{}, nil
	})
	if _, err := fetch(context.Background(), Source{Repository: "oci://registry.local/suite", PlainHTTP: true}, "2027.1.0"); !errors.Is(err, ErrPlainHTTP) {
		t.Errorf("plainHTTP: err = %v, want ErrPlainHTTP", err)
	}
	if calls != 0 {
		t.Errorf("the registry was reached %d times for a plainHTTP source", calls)
	}
	if _, err := fetch(context.Background(), Source{Repository: "oci://registry.local/suite"}, "2027.1.0"); err != nil || calls != 1 {
		t.Errorf("TLS source: err = %v, calls = %d", err, calls)
	}
}
