/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenSearchPing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "messages" || p != "right" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"version":{"number":"2.19.2"}}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	if err := OpenSearchPing(ctx, srv.URL, "messages", "right"); err != nil {
		t.Fatal(err)
	}
	err := OpenSearchPing(ctx, srv.URL, "messages", "wrong-secret")
	if err == nil || !strings.Contains(err.Error(), "refuses the user messages (HTTP 401)") ||
		strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("refused: %v", err)
	}
	if err := OpenSearchPing(ctx, "https://127.0.0.1:1", "messages", "s3cret"); err == nil ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestOpenSearchURL(t *testing.T) {
	got, err := OpenSearchURL(OpenSearchServiceURL("lasuite-prod", "prod-opensearch"), "acme.docs", "p@ss/w")
	if err != nil || got != "https://acme.docs:p%40ss%2Fw@prod-opensearch.lasuite-prod.svc:9200" {
		t.Errorf("%q, %v", got, err)
	}
	if OpenSearchIndexPrefix("acme", "a-b") == OpenSearchIndexPrefix("acme-a", "b") {
		t.Error("prefixes of two Suites collide")
	}
}
