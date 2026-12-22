//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// testCertificate returns a test CA and a certificate for hosts signed by it, with its
// key, in PEM.
func testCertificate(hosts ...string) (caPEM, certPEM, keyPEM []byte) {
	GinkgoHelper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lsn-operator e2e CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: hosts[0]},
		DNSNames: hosts, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
	Expect(err).NotTo(HaveOccurred())
	keyDER, err := x509.MarshalECPrivateKey(key)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// corefile is the Corefile of the cluster before rewriteDNS, which restoreDNS puts back.
var corefile string

// rewriteDNS makes the cluster DNS answer for each name with the address of target, as a
// public DNS name would resolve to the router, and restarts CoreDNS.
func rewriteDNS(target string, names ...string) {
	GinkgoHelper()
	current, err := kubectl("-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	Expect(err).NotTo(HaveOccurred())
	if corefile == "" {
		corefile = current
	}
	Expect(current).To(ContainSubstring(".:53 {"))
	// answer auto gives the answer the asked name, which some resolvers check.
	rules := ""
	for _, name := range names {
		rules += "\n    rewrite name exact " + name + " " + target + " answer auto"
	}
	rewritten := strings.Replace(current, ".:53 {", ".:53 {"+rules, 1)
	setCorefile(rewritten)
}

// restoreDNS puts back the Corefile that rewriteDNS changed.
func restoreDNS() {
	if corefile == "" {
		return
	}
	setCorefile(corefile)
	corefile = ""
}

func setCorefile(content string) {
	GinkgoHelper()
	patch, err := json.Marshal(map[string]any{"data": map[string]string{"Corefile": content}})
	Expect(err).NotTo(HaveOccurred())
	path := filepath.Join(GinkgoT().TempDir(), "corefile.json")
	Expect(os.WriteFile(path, patch, 0o600)).To(Succeed())
	_, err = kubectl("-n", "kube-system", "patch", "configmap", "coredns", "--type=merge", "--patch-file="+path)
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("-n", "kube-system", "rollout", "restart", "deployment/coredns")
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("-n", "kube-system", "rollout", "status", "deployment/coredns", "--timeout=3m")
	Expect(err).NotTo(HaveOccurred())
}
