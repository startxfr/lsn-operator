/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// What a team can make the operator say, keep and ask when it points the external object storage at a server of its own.
var _ = Describe("The external object storage of a Suite, against a server that a team writes", func() {
	ctx := context.Background()

	// logs collects what the operator logs, one line each.
	var logBuffer lockedBuffer
	withLog := func() context.Context {
		logBuffer.Reset()
		return logf.IntoContext(ctx, zap.New(zap.WriteTo(&logBuffer), zap.UseDevMode(false)))
	}
	logLines := func() []string { return strings.Split(strings.TrimSpace(logBuffer.String()), "\n") }

	// setup is a platform that lists the given services, or none, and a Suite that uses an external object storage.
	setup := func(name string, listed []string, edit func(*lasuitev1alpha1.Suite)) client.ObjectKey {
		GinkgoHelper()
		s3 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"}}
		if err := k8sClient.Create(ctx, s3); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		sp := newSuitePlatform(name)
		sp.Spec.AllowedS3Endpoints = listed
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		_, err := (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
			Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())

		s := newSuite(name)
		s.Spec.PlatformRef.Name = name
		s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme",
			Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "acme-oidc"},
				Drive: &corev1.LocalObjectReference{Name: "acme-oidc"}, Messages: &corev1.LocalObjectReference{Name: "acme-oidc"}}}
		oidc := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-oidc"},
			StringData: map[string]string{"clientId": "acme", "clientSecret": "acme-secret"}}
		if err := k8sClient.Create(ctx, oidc); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		if edit != nil {
			edit(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)
			if controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, s)
			}
			_ = k8sClient.Delete(ctx, s)
		})
		return client.ObjectKeyFromObject(s)
	}
	run := func(c context.Context, r *SuiteReconciler, key client.ObjectKey) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		_, err := r.Reconcile(c, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}
	infraMessage := func(s *lasuitev1alpha1.Suite) string {
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c).NotTo(BeNil())
		return c.Message
	}
	editSuite := func(key client.ObjectKey, edit func(*lasuitev1alpha1.Suite)) {
		GinkgoHelper()
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		edit(s)
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
	}

	It("gives a team one text when the platform lists no service, and the four classes when it does (N8, decision of the user)", func() {
		key := setup("sto-open", nil, nil)
		down := suiteReconciler(allProviders)
		calls := 0
		var answer error
		missing := false
		down.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls++
			return infra.S3Bucket{Exists: !missing && answer == nil}, answer
		}
		for name, tc := range map[string]struct {
			err     error
			missing bool
		}{
			"a connection that is refused": {errors.New("Head \"https://s3.example.com/acme-docs\": dial tcp 10.1.2.3:6379: connect: connection refused"), false},
			"a timeout":                    {context.DeadlineExceeded, false},
			"a bucket that is not there":   {nil, true},
		} {
			resetBucketChecks()
			answer, missing = tc.err, tc.missing
			s := run(ctx, down, key)
			msg := infraMessage(s)
			Expect(msg).To(ContainSubstring("objectStorage: cannot read bucket acme-docs: "+infra.S3FailureOpen), name)
			for _, leak := range []string{"10.1.2.3", "6379", "dial tcp", "refused", "s3.example.com", "does not exist", "time"} {
				Expect(msg).NotTo(ContainSubstring(leak), name)
			}
		}

		By("with a list, the endpoint that is listed gets the four classes")
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "sto-open"}, sp)).To(Succeed())
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com"}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		resetBucketChecks()
		answer, missing = errors.New("dial tcp 10.1.2.3:6379: connect: connection refused"), false
		msg := infraMessage(run(ctx, down, key))
		Expect(msg).To(ContainSubstring("objectStorage: cannot read bucket acme-docs: " + infra.S3FailureUnreachable))
		Expect(msg).NotTo(ContainSubstring("10.1.2.3"))
		resetBucketChecks()
		answer = context.DeadlineExceeded
		Expect(infraMessage(run(ctx, down, key))).To(ContainSubstring(infra.S3FailureTimeout))
		resetBucketChecks()
		answer, missing = nil, true
		Expect(infraMessage(run(ctx, down, key))).To(ContainSubstring("bucket acme-docs does not exist"))
		Expect(calls).To(BeNumerically(">", 0))
	})

	It("refuses AWS when the platform lists services without it, and calls it once it is listed (decision of the user)", func() {
		key := setup("sto-aws", []string{"https://s3.example.com"}, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components[0].External.Endpoint = "https://s3.eu-west-3.amazonaws.com"
		})
		calls := 0
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls++
			return infra.S3Bucket{Exists: true}, nil
		}
		Expect(infraMessage(run(ctx, r, key))).To(ContainSubstring("not one that the platform allows"))
		Expect(calls).To(BeZero(), "AWS is not called when the list does not name it")
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "sto-aws"}, sp)).To(Succeed())
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com", "https://s3.amazonaws.com"}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		Expect(infraMessage(run(ctx, r, key))).NotTo(ContainSubstring("not one that the platform allows"))
		Expect(calls).To(BeNumerically(">", 0), "listed with the global host, it covers the regional one")
	})

	It("never reads, asks or logs what a team writes when it is too long, or holds credentials (SF2, SF3 of lsn-security)", func() {
		key := setup("sto-big", nil, nil)
		calls := 0
		var asked []string
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, _ infra.S3Target, bucket string, _ bool) (infra.S3Bucket, error) {
			calls++
			asked = append(asked, bucket)
			return infra.S3Bucket{Exists: true}, nil
		}
		logged := withLog()
		editSuite(key, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components[0].External.Settings["bucket.docs"] = strings.Repeat("b", 40000)
		})
		s := run(logged, r, key)
		msg := infraMessage(s)
		Expect(len(msg)).To(BeNumerically("<", 1024), "a condition that holds a name of 40 000 characters would make every status update fail")
		Expect(msg).To(ContainSubstring("bucket.docs is too long"))

		By("a bucket in upper case is refused before any call, without its name (O1, nit N2 of lsn-security)")
		editSuite(key, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components[0].External.Settings["bucket.docs"] = "Acme-Docs"
		})
		resetBucketChecks()
		msg = infraMessage(run(logged, r, key))
		Expect(msg).To(ContainSubstring("settings bucket.docs must be written in lower case"))
		Expect(msg).NotTo(ContainSubstring("Acme-Docs"))
		Expect(asked).NotTo(ContainElement(Equal("Acme-Docs")), "a bucket in upper case is not asked of the service")
		Expect(asked).NotTo(ContainElement(Equal("acme-docs")), "nor in lower case")
		callsBefore := calls

		editSuite(key, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components[0].External.Settings["bucket.docs"] = "acme-docs"
			s.Spec.Components[0].External.Endpoint = "https://KEY:SECRETPASS@s3.example.com"
		})
		resetBucketChecks()
		s = run(logged, r, key)
		msg = infraMessage(s)
		Expect(msg).To(ContainSubstring("must not hold a user name or a password"))
		Expect(msg).NotTo(ContainSubstring("SECRETPASS"))
		Expect(calls).To(Equal(callsBefore+0), "an endpoint with credentials is not called")
		Expect(logBuffer.String()).NotTo(ContainSubstring("SECRETPASS"))

		By("the API refuses an endpoint of more than 2048 characters")
		s.Spec.Components[0].External.Endpoint = "https://" + strings.Repeat("a", 2048)
		err := k8sClient.Update(ctx, s)
		Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%v", err)
	})

	It("keeps a verdict of a fixed size whatever the server sends, and logs it cut short (the CORS cache, SF1 of lsn-security)", func() {
		key := setup("sto-cors", nil, func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Drive.Hostname = "files.acme.example.com" })
		huge := strings.Repeat("x", 1<<20)
		rules := make([]infra.CORSRule, 0, 2000)
		for range 2000 {
			rules = append(rules, infra.CORSRule{AllowedOrigins: []string{strings.Repeat("o", 64)}, AllowedMethods: []string{"GET"}})
		}
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, _ infra.S3Target, bucket string, cors bool) (infra.S3Bucket, error) {
			switch {
			case bucket == "acme-messages":
				return infra.S3Bucket{}, errors.New(huge)
			case cors && bucket == "acme-drive":
				return infra.S3Bucket{Exists: true, CORS: rules}, nil
			case cors:
				return infra.S3Bucket{Exists: true, CORSError: errors.New(huge)}, nil
			}
			return infra.S3Bucket{Exists: true}, nil
		}
		logged := withLog()
		s := run(logged, r, key)
		Expect(len(infraMessage(s))).To(BeNumerically("<", 2048))
		Expect(infraMessage(s)).To(And(ContainSubstring("acme-messages"), ContainSubstring("CORS")))

		checkedStorage.mu.Lock()
		defer checkedStorage.mu.Unlock()
		Expect(checkedStorage.byKey).NotTo(BeEmpty())
		for _, a := range checkedStorage.byKey {
			Expect(len(fmt.Sprintf("%+v", a.value))).To(BeNumerically("<", 128), "an entry of the cache is a verdict, never an error or rules")
		}
		Expect(int(reflect.TypeOf(storedBucket{}).Size())).To(BeNumerically("<=", 8))
		Expect(logLines()).NotTo(BeEmpty())
		for _, line := range logLines() {
			Expect(len(line)).To(BeNumerically("<", 4096), "what a server of a team wrote is cut short in the log")
		}
	})

	It("keeps the condition of a Suite that works when its Secret is written to, and does not ask again (SF2 of lsn-security)", func() {
		key := setup("sto-rewrite", []string{"https://s3.example.com"}, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Drive.Hostname = "files.acme.example.com"
		})
		calls := 0
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, _ infra.S3Target, _ string, cors bool) (infra.S3Bucket, error) {
			calls++
			if cors {
				return infra.S3Bucket{Exists: true, CORS: []infra.CORSRule{{AllowedOrigins: []string{"https://files.acme.example.com",
					"https://messages.acme.example.com"}, AllowedMethods: []string{"PUT"}}}}, nil
			}
			return infra.S3Bucket{Exists: true}, nil
		}
		// The rest of the infrastructure of the fixture is not ready: what is looked at is the object storage.
		s := run(ctx, r, key)
		Expect(infraMessage(s)).NotTo(ContainSubstring("objectStorage"))
		asked := calls
		Expect(asked).To(BeNumerically(">", 0))

		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "acme-s3"}, secret)).To(Succeed())
		secret.Labels = map[string]string{"touched": "by-a-tool"}
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		s = run(ctx, r, key)
		msg := infraMessage(s)
		Expect(msg).NotTo(ContainSubstring("objectStorage"), "a write to the Secret does not take a Suite that works out of Available: "+msg)
		Expect(calls).To(Equal(asked), "the service is not asked again within the floor, whatever the Secret")
	})

	It("asks again when what the service says can differ: the browser upload, the origin, the signature, never one verdict for another (N2, N3 of the review)", func() {
		key := setup("sto-key", nil, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Drive.Hostname = "files.acme.example.com"
			// One bucket for an app that does not upload from the browser, and one that does.
			s.Spec.Components[0].External.Settings["bucket.docs"] = "shared"
			s.Spec.Components[0].External.Settings["bucket.drive"] = "shared"
		})
		type call struct {
			bucket string
			cors   bool
			sig    string
		}
		var calls []call
		allowed := "https://files.acme.example.com"
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, t infra.S3Target, bucket string, cors bool) (infra.S3Bucket, error) {
			calls = append(calls, call{bucket, cors, t.SignatureVersion})
			b := infra.S3Bucket{Exists: true}
			if cors {
				b.CORS = []infra.CORSRule{{AllowedOrigins: []string{allowed, "https://messages.acme.example.com"}, AllowedMethods: []string{"PUT"}}}
			}
			return b, nil
		}
		s := run(ctx, r, key)
		Expect(calls).To(ContainElement(call{"shared", true, ""}), "the bucket of the browser upload is read for its CORS rules, though the same bucket was read without them")
		Expect(calls).To(ContainElement(call{"shared", false, ""}))
		Expect(infraMessage(s)).NotTo(ContainSubstring("CORS"))

		By("the origin of the app is part of the question: another hostname is asked, not served the verdict of the first")
		before := len(calls)
		editSuite(key, func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Drive.Hostname = "other.acme.example.com" })
		s = run(ctx, r, key)
		Expect(len(calls)).To(BeNumerically(">", before))
		Expect(infraMessage(s)).To(ContainSubstring("has no CORS rule allowing PUT from https://other.acme.example.com"))

		By("the signature version is part of it too")
		before = len(calls)
		editSuite(key, func(s *lasuitev1alpha1.Suite) { s.Spec.Components[0].External.Settings["signatureVersion"] = "s3v2" })
		run(ctx, r, key)
		Expect(calls[before:]).To(ContainElement(call{"shared", false, "s3v2"}))
	})

	It("puts the turns of a team at its S3 service under the backoff of its namespace, and not what the platform wrote (E1 of lsn-security)", func() {
		key := setup("sto-bo", nil, nil)
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{}, errors.New("AccessDenied")
		}
		run(ctx, r, key)
		// The Secret of the fixture holds the access key ID AKIA, and the endpoint is the one of the Suite.
		teams := bucketKey(testNamespace, "s3", normalTarget(infra.EndpointLabel("https://s3.example.com")+"/AKIA/acme-docs"))
		Expect(externalBackoffWait(teams)).To(BeNumerically(">", 0), "a failure of the service of a team starts the wait of its target")

		By("what the platform wrote is not put off")
		platformKey := setup("sto-bo2", nil, func(s *lasuitev1alpha1.Suite) { s.Spec.Components = nil })
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-sto-bo2", Name: "plat-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA-PLATFORM", "AWS_SECRET_ACCESS_KEY": "plat-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "sto-bo2"}, sp)).To(Succeed())
		sp.Spec.Components = append(sp.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentObjectStorage,
			External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://s3.example.com", CredentialsSecretRef: corev1.LocalObjectReference{Name: "plat-s3"},
				Settings: map[string]string{"bucket.docs": "p-docs", "bucket.drive": "p-drive", "bucket.messages": "p-messages"}}})
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		run(ctx, r, platformKey)
		defaults := bucketKey(testNamespace, "s3", normalTarget(infra.EndpointLabel("https://s3.example.com")+"/AKIA-PLATFORM/p-docs"))
		Expect(externalBackoffWait(defaults)).To(BeZero(), "the credentials of the platform are the admin's: no wait")
	})

	It("applies the names that a team may use to its S3 service when the platform lists none, and leaves the choice to the admin when it does (S6 of lsn-security)", func() {
		endpoint := func(e string) func(*lasuitev1alpha1.Suite) {
			return func(s *lasuitev1alpha1.Suite) { s.Spec.Components[0].External.Endpoint = e }
		}
		asked := 0
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asked++
			return infra.S3Bucket{Exists: true}, nil
		}
		refused := "a name that a team may not use here"

		By("no list, a service of another namespace: refused, and no request is made")
		key := setup("sto-n1", nil, endpoint("http://minio.other-team.svc:9000"))
		s := run(ctx, r, key)
		Expect(infraMessage(s)).To(ContainSubstring(refused))
		Expect(infraMessage(s)).To(ContainSubstring("allowedS3Endpoints"))
		Expect(asked).To(BeZero())

		By("no list, a name with no domain: refused")
		key = setup("sto-n2", nil, endpoint("http://minio:9000"))
		Expect(infraMessage(run(ctx, r, key))).To(ContainSubstring(refused))
		Expect(asked).To(BeZero())

		By("no list, a service of its own namespace, or a name with a domain: allowed")
		key = setup("sto-n3", nil, endpoint("http://minio."+testNamespace+".svc:9000"))
		Expect(infraMessage(run(ctx, r, key))).NotTo(ContainSubstring(refused))
		Expect(asked).To(BeNumerically(">", 0))

		By("a list that names the service of another namespace: allowed, as the admin chose")
		asked = 0
		key = setup("sto-n4", []string{"http://minio.other-team.svc:9000"}, endpoint("http://minio.other-team.svc:9000"))
		Expect(infraMessage(run(ctx, r, key))).NotTo(ContainSubstring(refused))
		Expect(asked).To(BeNumerically(">", 0), "with a list, the names are the admin's")

		By("a list that does not name it: refused by the list, as before")
		asked = 0
		key = setup("sto-n5", []string{"https://s3.example.com"}, endpoint("http://minio.other-team.svc:9000"))
		Expect(infraMessage(run(ctx, r, key))).To(ContainSubstring("allowedS3Endpoints"))
		Expect(asked).To(BeZero())
	})

	It("says that a bucket that waits for its failures failed, and writes no Secret for it; a wait for the budget is a pending check (MF1 and S1 of lsn-security)", func() {
		resetBucketChecks()
		DeferCleanup(resetBucketChecks)
		denied := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{}, errors.New("AccessDenied")
		}
		condition := func(s *lasuitev1alpha1.Suite) *metav1.Condition {
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
			Expect(c).NotTo(BeNil())
			return c
		}
		secretOf := func(s *lasuitev1alpha1.Suite) error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: infra.SecretName(s.Name, "docs", infra.ConnectionObjectStorage)},
				&corev1.Secret{})
		}

		By("no list: a bucket that failed reads the text of any failure, with no time, and is not Ready")
		key := setup("sto-w1", nil, nil)
		r := suiteReconciler(allProviders)
		r.S3Inspect = denied
		run(ctx, r, key)
		checkedStorage.forget() // the floor of the answers is over; the wait of the failures is not
		s := run(ctx, r, key)
		c := condition(s)
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonComponentCheckFailed))
		Expect(c.Message).To(ContainSubstring("cannot read bucket acme-docs: " + infra.S3FailureOpen))
		Expect(c.Message).NotTo(ContainSubstring("next check at"), "with no list a failure and a missing bucket read the same, and no time")
		Expect(secretOf(s)).NotTo(Succeed(), "a bucket that waits has no connection Secret")

		By("a pass that waits for a key is asked again when the wait is over, and not after the growing delay of the cuts")
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(res.RequeueAfter).To(Equal(infraWaitDelay), "a wait is no cut: a wait counted as one gives five seconds, and growing")

		By("a list: it says that the last check failed, and when it is asked again")
		resetBucketChecks()
		key = setup("sto-w2", []string{"https://s3.example.com"}, nil)
		run(ctx, r, key)
		checkedStorage.forget()
		s = run(ctx, r, key)
		c = condition(s)
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonComponentCheckFailed))
		Expect(c.Message).To(ContainSubstring("cannot read bucket acme-docs: the last check failed; next check at"))
		Expect(secretOf(s)).NotTo(Succeed())

		By("the budget of the namespace is spent, with no list: the one text of any failure, and no time (a wait is told apart from a missing bucket by nothing)")
		resetBucketChecks()
		for i := range namespaceFailures {
			k := fmt.Sprintf("spent-%d", i)
			externalBackoff.begin(k, testNamespace)
			externalBackoff.finish(k, testNamespace, callFailed)
		}
		key = setup("sto-w3", nil, nil)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			Fail("the service was asked with the budget spent")
			return infra.S3Bucket{}, nil
		}
		s = run(ctx, r, key)
		c = condition(s)
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonComponentCheckFailed))
		Expect(c.Message).To(ContainSubstring("cannot read bucket acme-docs: " + infra.S3FailureOpen))
		Expect(c.Message).NotTo(ContainSubstring("next check at"))
		Expect(secretOf(s)).NotTo(Succeed())

		By("with a list, the same budget is a pending check, with the time, and no Secret either")
		key = setup("sto-w4", []string{"https://s3.example.com"}, nil)
		s = run(ctx, r, key)
		c = condition(s)
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonComponentNotReady))
		Expect(c.Message).To(ContainSubstring("is not asked again before this time; next check at"))
		Expect(secretOf(s)).NotTo(Succeed())
	})

	It("defers the buckets of a namespace that has used its probing time, writes no Secret, and leaves a running Suite as it is (lsn-main)", func() {
		resetBucketChecks()
		DeferCleanup(resetBucketChecks)
		key := setup("sto-pt", nil, nil)
		r := suiteReconciler(allProviders)
		var asked atomic.Int32
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asked.Add(1)
			return infra.S3Bucket{Exists: true}, nil
		}
		s := run(ctx, r, key)
		secretName := infra.SecretName(s.Name, "docs", infra.ConnectionObjectStorage)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: secretName}, &corev1.Secret{})).To(Succeed())
		first := asked.Load()

		externalBackoff.begin("burn", testNamespace)
		externalBackoff.finishFor("burn", testNamespace, callOK, 2*probeBudget)
		checkedStorage.forget() // the floor of the answers is over; the time of the namespace is not
		s = run(ctx, r, key)
		Expect(asked.Load()).To(Equal(first), "a namespace that used its time is not asked for")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: secretName}, &corev1.Secret{})).To(Succeed(),
			"the connection Secret of a running Suite is kept")
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("cannot read bucket acme-docs: "+infra.S3FailureOpen), "with no list, one text for any wait")
	})

	It("reads the same text for a failure, a bucket that is not there and a bucket that waits, whatever the length of its name (MF2 of lsn-security)", func() {
		resetBucketChecks()
		DeferCleanup(resetBucketChecks)
		long := strings.Repeat("l", 100)
		key := setup("sto-ln", nil, func(s *lasuitev1alpha1.Suite) { s.Spec.Components[0].External.Settings["bucket.docs"] = long })
		r := suiteReconciler(allProviders)
		line := func(s *lasuitev1alpha1.Suite) string {
			for _, part := range strings.Split(infraMessage(s), "; ") {
				if strings.Contains(part, "bucket l") {
					return part
				}
			}
			return ""
		}
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{}, errors.New("AccessDenied")
		}
		failed := line(run(ctx, r, key))
		checkedStorage.forget()
		waiting := line(run(ctx, r, key)) // the key waits for its failure now
		resetBucketChecks()
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{}, nil
		}
		missing := line(run(ctx, r, key))
		Expect(failed).NotTo(BeEmpty())
		Expect(waiting).To(Equal(failed), "a bucket that waits for its failure is told as the failure was")
		Expect(missing).To(Equal(failed), "and a bucket that is not there reads the same, in the length of its name too")
	})

	It("counts the answers for the storage of the platform against the Suite that asks, and not against the platform (I5 of lsn-security)", func() {
		key := setup("sto-plat", nil, func(s *lasuitev1alpha1.Suite) { s.Spec.Components = nil })
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-sto-plat", Name: "plat-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "plat-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "sto-plat"}, sp)).To(Succeed())
		sp.Spec.Components = append(sp.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentObjectStorage,
			External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://s3.example.com", CredentialsSecretRef: corev1.LocalObjectReference{Name: "plat-s3"},
				Settings: map[string]string{"bucket.docs": "p-docs", "bucket.drive": "p-drive", "bucket.messages": "p-messages"}}})
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: true, CORS: []infra.CORSRule{{AllowedOrigins: []string{"*"}, AllowedMethods: []string{"PUT"}}}}, nil
		}
		run(ctx, r, key)
		checkedStorage.mu.Lock()
		_, ours := checkedStorage.byNS[testNamespace]
		_, platformNS := checkedStorage.byNS["lasuite-sto-plat"]
		checkedStorage.mu.Unlock()
		Expect(ours).To(BeTrue(), "the answers of a Suite are counted for its namespace")
		Expect(platformNS).To(BeFalse(), "a team that edits its hostname would push out the answers of the other teams of the platform")
	})

	It("stops asking when the pass has used its time, and says that the rest is pending, never a failure (the tarpit, decision of lsn-main)", func() {
		key := setup("sto-slow", nil, func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Drive.Hostname = "files.acme.example.com" })
		needNoRoom(GinkgoT())
		previous := probePassBudget
		probePassBudget = 50 * time.Millisecond
		DeferCleanup(func() { probePassBudget = previous })
		var calls atomic.Int32
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
			calls.Add(1)
			time.Sleep(80 * time.Millisecond)
			return infra.S3Bucket{}, errors.New("i/o timeout")
		}
		s := run(ctx, r, key)
		Expect(calls.Load()).To(BeNumerically("<", 3), "the pass stopped asking once it had used its time")
		msg := infraMessage(s)
		Expect(msg).To(ContainSubstring("is read again in a moment"), "what was not asked is pending")
		Expect(msg).NotTo(ContainSubstring("cannot read bucket"), "a question that was cut by the time of the pass is no answer")
		first := calls.Load()
		s = run(ctx, r, key)
		Expect(calls.Load()).To(BeNumerically(">", first), "the next pass asks what was left")
		_ = s
	})
})

// lockedBuffer is a buffer that the workers of the operator can write to together.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
