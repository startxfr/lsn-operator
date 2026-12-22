//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// downloads keeps what the tests downloaded, by URL: several tests install the same
// operators, and each download from GitHub may be refused (403 or 429) on a busy runner.
var downloads sync.Map

// download fetches url once per test run, retrying a refusal or a server error, and checks
// its SHA-256.
func download(url, sum string) []byte {
	GinkgoHelper()
	if data, ok := downloads.Load(url); ok {
		return data.([]byte)
	}
	var data []byte
	var last error
	for attempt := 1; attempt <= 5; attempt++ {
		data, last = get(url)
		if last == nil {
			break
		}
		_, _ = fmt.Fprintf(GinkgoWriter, "download %s, attempt %d: %v\n", url, attempt, last)
		time.Sleep(time.Duration(attempt) * 10 * time.Second)
	}
	Expect(last).NotTo(HaveOccurred(), url)
	got := sha256.Sum256(data)
	Expect(hex.EncodeToString(got[:])).To(Equal(sum), "the content of %s changed", url)
	downloads.Store(url, data)
	return data
}

func get(url string) ([]byte, error) {
	resp, err := http.Get(url) //nolint:noctx // a test download
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}
