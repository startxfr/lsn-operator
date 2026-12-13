/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// TestFetchTimeout checks that a registry that never answers does not hold a reconcile for ever.
func TestFetchTimeout(t *testing.T) {
	defer func(d time.Duration) { FetchTimeout = d }(FetchTimeout)
	FetchTimeout = 200 * time.Millisecond
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	src := Source{Repository: "oci://" + strings.TrimPrefix(srv.URL, "http://") + "/suite", PlainHTTP: true}
	for name, fetch := range map[string]func(context.Context, Source, string) (*Resolved, error){
		"Fetch": Fetch, "Fetcher.Fetch": (&Fetcher{Mode: SignatureOff}).Fetch,
	} {
		start := time.Now()
		if _, err := fetch(context.Background(), src, "2027.1.0"); err == nil || time.Since(start) > 5*time.Second {
			t.Errorf("%s: err %v after %v: a registry that hangs must give up", name, err, time.Since(start))
		}
	}
}
