/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7"
)

// TestAFailureIsOneOfFourTexts checks N8: whatever the network said, a team reads one of four fixed texts, and never a host, an
// address or a port.
func TestAFailureIsOneOfFourTexts(t *testing.T) {
	secretHost := "10.1.2.3:6379"
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"a deadline":                                 {context.DeadlineExceeded, S3FailureTimeout},
		"a timeout of the dial":                      {&net.OpError{Op: "dial", Net: "tcp", Err: timeoutError{}}, S3FailureTimeout},
		"a refused connection":                       {fmt.Errorf("dial tcp %s: connect: connection refused", secretHost), S3FailureUnreachable},
		"a name that is unknown":                     {&net.DNSError{Err: "no such host", Name: "db.internal.example", IsNotFound: true}, S3FailureUnreachable},
		"an address that is not called":              {errors.New("the address is not one that the operator calls"), S3FailureUnreachable},
		"an unknown authority":                       {&url.Error{Op: "Head", URL: "https://" + secretHost, Err: x509.UnknownAuthorityError{}}, S3FailureTLS},
		"a name that the certificate does not carry": {x509.HostnameError{Host: secretHost, Certificate: &x509.Certificate{}}, S3FailureTLS},
		"a certificate that does not verify":         {&tls.CertificateVerificationError{Err: errors.New("x509: certificate has expired")}, S3FailureTLS},
		"a key that is refused":                      {minio.ErrorResponse{Code: "AccessDenied", Message: "Access Denied (" + secretHost + ")"}, S3FailureRefused},
		"a signature that is refused":                {minio.ErrorResponse{Code: "SignatureDoesNotMatch"}, S3FailureRefused},
	} {
		got := S3FailureClass(tc.err)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		for _, leak := range []string{"10.1", "6379", "internal.example", "tcp", "dial"} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: the text %q holds %q", name, got, leak)
			}
		}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
