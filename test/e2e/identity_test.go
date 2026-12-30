//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The managed identity e2e test (WP-0004 T12).
const (
	identityNamespace         = "lsn-e2e-identity"
	identityPlatformNamespace = "lsn-e2e-identity-platform"
)

// The community Keycloak operator of the e2e test, its manifests checked by digest, and its
// images pinned by digest: 26.8.4, a release with the fix of CVE-2026-127227 (the first
// community release with it is 26.8.3; no 26.6.x or 26.7.x has it). The SNO lab runs the Red
// Hat build of Keycloak 26.6.10, which has it.
const keycloakOperatorRelease = "26.8.4"

// keycloakOperatorSource is the commit of keycloak-k8s-resources that the manifests are fetched
// from, never its tag: upstream moved the tag 26.8.4 on 2026-12-22 to a rebuild (commit 5c694d2,
// "Automatic update to 26.8.4"), which changed kubernetes.yml (build timestamp, same source
// commit) and broke the SHA-256 check of CI. A commit cannot move; a new release is a new commit
// here, with its SHA-256 read again.
const keycloakOperatorSource = "5c694d2ae51b8939a5d4d49b244572b2d535233d"

// curlImage runs the checks in the cluster.
const curlImage = "quay.io/startx_lsn/e2e/curl:8.23.0" +
	"@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

// keycloakOperatorManifests lists the SHA-256 and the name of each manifest.
var keycloakOperatorManifests = []struct{ sha256, name string }{
	{"20c51247cb6cbc6158098caabeaf6b429dc8c016e35829f5ddd9c468b7582667", "keycloaks.k8s.keycloak.org-v1.yml"},
	{"8d552e1864d78117a07e535479ddb36e16a42b2695726c875f44828e1323edd4", "keycloakrealmimports.k8s.keycloak.org-v1.yml"},
	// From 26.8 the operator also watches the OIDC and SAML clients, and stops when their CRDs are missing.
	{"15d9199822d1918438bd1d093eee3ec8406e7f9d0837c4527fd6da99c63b058a", "keycloakoidcclients.k8s.keycloak.org-v1.yml"},
	{"7c69d146f610f3c40acf4466518e89615b6fce7ee2a03d75cd93b7a9a7bf259e", "keycloaksamlclients.k8s.keycloak.org-v1.yml"},
	{"834e60d803fa863b6579809ec0b910e8a4e47046d1cb78c801f97e7115a9294c", "kubernetes.yml"},
}

// keycloakImages are the digests of the 26.8.4 images built on 2026-12-21, which the e2e test has
// run since v0.11.0. The rebuild of 2026-12-22 moved the tags to new digests with the same
// org.opencontainers.image.revision (26018f2a); these two are untagged now and may be
// garbage-collected by quay.io, and the pull then fails closed. The ways out: a mirror to
// quay.io/startx_lsn/e2e, or a move to the rebuilds after the same revision check.
var keycloakImages = map[string]string{
	"quay.io/keycloak/keycloak-operator:26.8.4": "sha256:17d3de5aec1e6620717fd9db55c73bc61b8650a8c8586f53de2bfecb9ff95df6",
	"quay.io/keycloak/keycloak:26.8.4":          "sha256:787cf57bff6f1b363a17e15bb87e08b9807159c67c22dc643cf794b740157504",
}

// keycloakOperatorManifest downloads the manifests of the community Keycloak operator,
// checks them, installs the operator in namespace (it watches its own namespace), pins its
// images by digest, and returns the path of the result.
func keycloakOperatorManifest(namespace string) string {
	GinkgoHelper()
	docs := make([]string, 0, len(keycloakOperatorManifests))
	for _, m := range keycloakOperatorManifests {
		url := "https://raw.githubusercontent.com/keycloak/keycloak-k8s-resources/" + keycloakOperatorSource +
			"/kubernetes/" + m.name
		docs = append(docs, string(download(url, m.sha256)))
	}
	all := strings.Join(docs, "\n---\n")
	// The commit is the release that the images name.
	Expect(all).To(ContainSubstring("app.kubernetes.io/version: " + keycloakOperatorRelease + "\n"))
	// The ClusterRoleBinding names the ServiceAccount in the namespace "keycloak".
	Expect(strings.Count(all, "namespace: keycloak\n")).To(Equal(1))
	all = strings.ReplaceAll(all, "namespace: keycloak\n", "namespace: "+namespace+"\n")
	for image, digest := range keycloakImages {
		Expect(all).To(ContainSubstring(image + "\n"))
		all = strings.ReplaceAll(all, image+"\n", image+"@"+digest+"\n")
	}
	dir, err := os.MkdirTemp("", "lsn-e2e-keycloak-")
	Expect(err).NotTo(HaveOccurred())
	path := filepath.Join(dir, "keycloak-operator.yaml")
	Expect(os.WriteFile(path, []byte(all), 0o600)).To(Succeed())
	return path
}

// A SuitePlatform runs a managed Keycloak on a managed CloudNativePG database, with the
// community Keycloak operator; a Suite gets its realm and the client of Docs; a test user
// signs in; a client deleted in the console comes back with a new secret, which rolls the
// Docs pods (the done criterion of WP-0004).
var _ = Describe("A managed Keycloak gives a Suite its realm and the clients of its apps", Ordered, func() {
	const interval = 5 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "identity"))
	s3, _ := filepath.Abs(filepath.Join("testdata", "s3.yaml"))
	ns := func(args ...string) []string { return append(args, "-n", identityNamespace) }
	pns := func(args ...string) []string { return append(args, "-n", identityPlatformNamespace) }
	platform := []string{"suiteplatform", "e2e-identity"}
	suite := ns("suite", "idp")
	var cnpg, keycloakOperator string
	jobs := 0

	// checks runs checks.sh in the platform namespace with mode, and returns its log.
	checks := func(mode string) string {
		GinkgoHelper()
		jobs++
		name := fmt.Sprintf("identity-checks-%d", jobs)
		job := fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: checks
          image: %s
          command: [sh, /checks/checks.sh]
          env:
            - {name: MODE, value: %s}
            - {name: CLIENT, value: second}
            - {name: KC, value: "http://e2e-identity-keycloak-service.%s.svc:8080"}
            - {name: REALM, value: %s-idp}
            - name: OP_ID
              valueFrom: {secretKeyRef: {name: e2e-identity-keycloak-operator-client, key: clientId}}
            - name: OP_SECRET
              valueFrom: {secretKeyRef: {name: e2e-identity-keycloak-operator-client, key: clientSecret}}
            - {name: DOCS_ID, valueFrom: {secretKeyRef: {name: e2e-docs-client, key: clientId}}}
            - {name: DOCS_SECRET, valueFrom: {secretKeyRef: {name: e2e-docs-client, key: clientSecret}}}
          volumeMounts: [{name: checks, mountPath: /checks}]
      volumes: [{name: checks, configMap: {name: identity-checks}}]
`, name, curlImage, mode, identityPlatformNamespace, identityNamespace)
		path := filepath.Join(GinkgoT().TempDir(), name+".yaml")
		Expect(os.WriteFile(path, []byte(job), 0o600)).To(Succeed())
		_, err := kubectl(pns("apply", "-f", path)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.status.succeeded}{.status.failed}", pns("job", name)...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())
		logs, _ := kubectl(pns("logs", "job/"+name)...)
		_, _ = fmt.Fprintf(GinkgoWriter, "%s:\n%s\n", name, logs)
		return logs
	}

	// copyDocsClient copies the Docs client of the Suite to the platform namespace, for the
	// checks; it returns its secret.
	copyDocsClient := func() string {
		GinkgoHelper()
		data := map[string]string{}
		for _, k := range []string{"clientId", "clientSecret"} {
			v, err := jsonpath("{.data."+k+"}", ns("secret", "idp-docs-oidc")...)()
			Expect(err).NotTo(HaveOccurred())
			b, err := base64.StdEncoding.DecodeString(v)
			Expect(err).NotTo(HaveOccurred())
			data[k] = string(b)
		}
		_, _ = kubectl(pns("delete", "secret", "e2e-docs-client", "--ignore-not-found")...)
		_, err := kubectl(pns("create", "secret", "generic", "e2e-docs-client",
			"--from-literal=clientId="+data["clientId"], "--from-literal=clientSecret="+data["clientSecret"])...)
		Expect(err).NotTo(HaveOccurred())
		return data["clientSecret"]
	}

	backendHash := jsonpath(`{.spec.template.metadata.annotations.lasuite\.startx\.fr/connections-hash}`,
		ns("deployment", "docs-backend")...)

	BeforeAll(func() {
		tenantNamespace(identityNamespace, "e2e-identity")
		platformNamespace(identityPlatformNamespace)
		_, err := kubectl("create", "namespace", identityMailNamespace)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			for _, obj := range [][]string{platform, suite, ns("docs", "docs")} {
				out, _ := kubectl(append([]string{"get"}, append(obj, "-o", "yaml")...)...)
				_, _ = fmt.Fprintf(GinkgoWriter, "%v:\n%s\n", obj, out)
			}
			out, _ := kubectl(pns("get", "keycloak,clusters.postgresql.cnpg.io,pods", "-o", "wide")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "platform namespace:\n%s\n", out)
			out, _ = kubectl(pns("logs", "deployment/keycloak-operator", "--tail=50")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Keycloak operator:\n%s\n", out)
			// The back-channel logout: what Keycloak sent, and what Docs answered.
			out, _ = kubectl(pns("logs", "statefulset/e2e-identity-keycloak", "--tail=80")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Keycloak:\n%s\n", out)
			out, _ = kubectl(ns("logs", "deployment/docs-backend", "--tail=80")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Docs backend:\n%s\n", out)
			for _, app := range []string{"drive", "messages"} {
				out, _ = kubectl(ns("logs", "deployment/"+app+"-backend", "--tail=60")...)
				_, _ = fmt.Fprintf(GinkgoWriter, "%s backend:\n%s\n", app, out)
			}
			for _, d := range []string{"messages-pymta", "messages-mpa", "messages-worker-default"} {
				out, _ = kubectl(ns("logs", "deployment/"+d, "--tail=60")...)
				_, _ = fmt.Fprintf(GinkgoWriter, "%s:\n%s\n", d, out)
			}
			out, _ = kubectl("-n", identityMailNamespace, "logs", "deployment/smtp-sink", "--tail=30")
			_, _ = fmt.Fprintf(GinkgoWriter, "SMTP sink:\n%s\n", out)
			out, _ = kubectl(ns("logs", "deployment/apps-tls", "--tail=60")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "TLS proxy of the apps:\n%s\n", out)
		}
	})

	AfterAll(func() {
		restoreDNS()
		_, _ = kubectl(ns("delete", "docs", "docs", "--ignore-not-found", "--timeout=2m")...)
		_, _ = kubectl(ns("delete", "suite", "idp", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-identity", "--ignore-not-found", "--timeout=3m")
		_, _ = kubectl("delete", "namespace", identityNamespace, identityPlatformNamespace, identityMailNamespace,
			"--ignore-not-found", "--timeout=5m")
		if keycloakOperator != "" {
			_, _ = kubectl("delete", "-f", keycloakOperator, "--ignore-not-found", "--timeout=2m")
			_ = os.RemoveAll(filepath.Dir(keycloakOperator))
		}
		// As the Docs test: the other tests expect CloudNativePG absent.
		if cnpg != "" {
			_, _ = kubectl("delete", "-f", cnpg, "--ignore-not-found", "--timeout=5m")
			_ = os.RemoveAll(filepath.Dir(cnpg))
		}
	})

	It("installs CloudNativePG and the community Keycloak operator in the platform namespace", func() {
		cnpg = cnpgManifest()
		_, err := kubectl("apply", "--server-side", "-f", cnpg)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("rollout", "status", "deployment/cnpg-controller-manager", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
		keycloakOperator = keycloakOperatorManifest(identityPlatformNamespace)
		_, err = kubectl(pns("apply", "--server-side", "-f", keycloakOperator)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(pns("rollout", "status", "deployment/keycloak-operator", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())
	})

	It("runs Keycloak on its database and bootstraps its own client", func() {
		_, err := kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("IdentityReady", platform...)).
			WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).Should(Equal("True/Reconciled"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="IdentityReady")].message}`, platform...)()).
			To(ContainSubstring("the lsn-operator client works"))
		Expect(condition("Available", platform...)()).To(Equal("True/Reconciled"))
	})

	It("gives the Suite its realm and the client of Docs", func() {
		_, err := kubectl(ns("apply", "-f", s3)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("create", "secret", "generic", "e2e-s3",
			"--from-literal=AWS_ACCESS_KEY_ID=docs", "--from-literal=AWS_SECRET_ACCESS_KEY=docs-e2e-password")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("wait", "--for=condition=complete", "job/s3-bucket", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("IdentityReady", suite...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Eventually(condition("InfrastructureReady", suite...)).WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		issuer, err := jsonpath("{.data.issuer}", ns("secret", "idp-docs-oidc")...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(base64.StdEncoding.DecodeString(issuer)).
			To(BeEquivalentTo("https://auth.e2e.test/realms/" + identityNamespace + "-idp"))
	})

	It("creates Docs, Drive and Messages on the Secrets of the Suite, their OIDC clients included", func() {
		// kind has no LoadBalancer: give the inbound SMTP Service of Messages the address
		// that a LoadBalancer would, or Messages waits for it.
		Eventually(func() error {
			_, err := kubectl(ns("patch", "service", "messages-pymta", "--subresource=status", "--type=merge",
				"-p", `{"status":{"loadBalancer":{"ingress":[{"hostname":"mx.e2e.test"}]}}}`)...)
			return err
		}).WithTimeout(20 * time.Minute).WithPolling(10 * time.Second).Should(Succeed())
		for _, app := range [][]string{{"docs", "docs"}, {"drive", "drive"}, {"messages", "messages"},
			{"filescanner", "filescanner"}} {
			Eventually(condition("Available", ns(app...)...)).WithTimeout(20*time.Minute).WithPolling(10*time.Second).
				Should(Equal("True/Reconciled"), app[0])
		}
		// Docs and Drive switch to the file scanner once it is Available (ADR-0018), then
		// roll and become Available again.
		for _, app := range []string{"docs", "drive"} {
			Eventually(jsonpath("{.spec.connections.apps.name}", ns(app, app)...)).WithTimeout(3*time.Minute).
				WithPolling(interval).Should(Equal("idp-"+app+"-apps"), app)
			Eventually(func() (string, error) {
				gen, err := jsonpath("{.metadata.generation}", ns(app, app)...)()
				if err != nil {
					return "", err
				}
				observed, err := jsonpath("{.status.observedGeneration}", ns(app, app)...)()
				if err != nil || observed != gen {
					return "generation " + gen + " not observed yet", err
				}
				return condition("Available", ns(app, app)...)()
			}).WithTimeout(10*time.Minute).WithPolling(10*time.Second).Should(Equal("True/Reconciled"), app)
		}
		Eventually(condition("Available", suite...)).WithTimeout(2 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		// Messages gets the URL of the Drive of its Suite.
		Expect(jsonpath("{.spec.connections.apps.name}", ns("messages", "messages")...)()).To(Equal("idp-messages-apps"))
		// Drive serves the picker that Messages opens, and answers the origin of Messages.
		sdkEnv := `{.spec.template.spec.containers[0].env[?(@.name=="%s")].value}`
		Expect(jsonpath(fmt.Sprintf(sdkEnv, "SDK_ENABLED"), ns("deployment", "drive-backend")...)()).To(Equal("true"))
		Expect(jsonpath(fmt.Sprintf(sdkEnv, "SDK_CORS_ALLOWED_ORIGINS"), ns("deployment", "drive-backend")...)()).
			To(Equal("https://messages.e2e.test"))
		Expect(backendHash()).NotTo(BeEmpty())
		// The address of the inbound SMTP, for the MX records (WP-0011).
		Expect(jsonpath("{.status.inbound.address}", ns("messages", "messages")...)()).To(Equal("mx.e2e.test"))
		Expect(jsonpath("{.spec.externalTrafficPolicy}", ns("service", "messages-pymta")...)()).To(Equal("Local"))
		// The scanner keeps its PodDisruptionBudgets on plain Kubernetes (ADR-0020).
		for _, pdb := range []string{"filescanner-app", "filescanner-worker"} {
			Expect(jsonpath("{.spec.minAvailable}", ns("poddisruptionbudget", pdb)...)()).To(Equal("1"), pdb)
		}
	})

	It("receives mail through pymta and rspamd, and sends mail through the relay (WP-0011)", func() {
		mns := func(args ...string) []string { return append(args, "-n", identityMailNamespace) }
		// The sink and the client run in the image of the Messages backend: nothing more to pull.
		image, err := jsonpath("{.spec.template.spec.containers[0].image}", ns("deployment", "messages-backend")...)()
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(mns("create", "configmap", "smtp-e2e",
			"--from-file=smtp.py="+filepath.Join(filepath.Dir(testdata), "mail", "smtp.py"))...)
		Expect(err).NotTo(HaveOccurred())
		pod := func(command string) string {
			return fmt.Sprintf(`      restartPolicy: %%s
      securityContext: {runAsNonRoot: true, runAsUser: 1001, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: smtp
          image: %s
          command: [%s]
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
          resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {memory: 128Mi}}
          volumeMounts: [{name: smtp, mountPath: /mail}]
      volumes: [{name: smtp, configMap: {name: smtp-e2e}}]
`, image, command)
		}
		apply := func(name, manifest string) {
			GinkgoHelper()
			path := filepath.Join(GinkgoT().TempDir(), name+".yaml")
			Expect(os.WriteFile(path, []byte(manifest), 0o600)).To(Succeed())
			_, err := kubectl(mns("apply", "-f", path)...)
			Expect(err).NotTo(HaveOccurred())
		}
		apply("smtp-sink", `apiVersion: apps/v1
kind: Deployment
metadata: {name: smtp-sink}
spec:
  selector: {matchLabels: {app: smtp-sink}}
  template:
    metadata: {labels: {app: smtp-sink}}
    spec:
`+fmt.Sprintf(pod(`python, -u, /mail/smtp.py, sink, "2525"`), "Always")+`---
apiVersion: v1
kind: Service
metadata: {name: smtp-sink}
spec:
  selector: {app: smtp-sink}
  ports: [{port: 2525, targetPort: 2525}]
`)
		_, err = kubectl(mns("rollout", "status", "deployment/smtp-sink", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())

		By("creating the mailbox e2e@mail.e2e.test")
		shell := func(code string) (string, error) {
			// The namespace goes before "--": ns() appends it, which would hand it to python.
			return kubectl("-n", identityNamespace, "exec", "deployment/messages-backend", "--",
				"python", "manage.py", "shell", "-c", code)
		}
		out, err := shell("from core import models\n" +
			"d, _ = models.MailDomain.objects.get_or_create(name='mail.e2e.test')\n" +
			"models.Mailbox.objects.get_or_create(local_part='e2e', domain=d)\nprint('MAILBOX OK')")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("MAILBOX OK"))

		By("sending a message from outside to the ClusterIP of pymta, as a mail server of the Internet")
		stamp := time.Now().UTC().Format("150405")
		inbound, messageID := "e2e inbound "+stamp, "lsn-e2e-inbound-"+stamp
		apply("smtp-client", `apiVersion: batch/v1
kind: Job
metadata: {name: smtp-client}
spec:
  backoffLimit: 2
  template:
    spec:
`+fmt.Sprintf(pod(fmt.Sprintf(`python, -u, /mail/smtp.py, send, messages-pymta.%s.svc, "25", `+
			`sender@outside.e2e.test, e2e@mail.e2e.test, %q, "<%s@outside.e2e.test>"`,
			identityNamespace, inbound, messageID)), "Never"))
		_, err = kubectl(mns("wait", "--for=condition=complete", "job/smtp-client", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())
		out, _ = kubectl(mns("logs", "job/smtp-client")...)
		Expect(out).To(ContainSubstring("SENT refused={}"))

		By("finding it in the mailbox, after the spam filter")
		Eventually(func() (string, error) {
			return shell(fmt.Sprintf("from core import models\n"+
				"print('COUNT', models.Message.objects.filter(subject=%q).count())", inbound))
		}).WithTimeout(5 * time.Minute).WithPolling(10 * time.Second).Should(ContainSubstring("COUNT 1"))
		Eventually(func() (string, error) { return kubectl(ns("logs", "deployment/messages-mpa", "--tail=500")...) }).
			WithTimeout(time.Minute).WithPolling(interval).Should(ContainSubstring(messageID))

		By("sending a message out through the relay, which has no credentials in the e2e")
		outbound := "e2e outbound " + time.Now().UTC().Format("150405")
		out, err = kubectl("-n", identityNamespace, "exec", "deployment/messages-backend", "--",
			// From an address without a mailbox: send_mail of Messages 0.10.0 fails on a
			// mailbox that has no contact, as the one made above.
			"python", "manage.py", "send_mail", "--to", "someone@outside.e2e.test", "--from", "noreply@mail.e2e.test",
			"--subject", outbound, "--body", "Outbound mail of the lsn-operator e2e test.")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func() (string, error) { return kubectl(mns("logs", "deployment/smtp-sink")...) }).
			WithTimeout(2 * time.Minute).WithPolling(interval).
			// The relay of the test has no credentials (testdata/identity/suite.yaml): no AUTH.
			Should(ContainSubstring("RECEIVED auth= from=noreply@mail.e2e.test " +
				"to=someone@outside.e2e.test subject=" + outbound))
	})

	It("runs the Docs and Drive re-scans from CronJobs made from their backends (ADR-0020)", func() {
		// The release declares malware-rescan on Docs and Drive, which use the scanner: each
		// CronJob runs the command of its fork in the image of its backend.
		for _, app := range []struct{ name, command string }{
			{"docs", "rescan_unknown_attachments"},
			{"drive", "rescan_suspicious_items"},
		} {
			By("checking the CronJob of " + app.name)
			cronjob := ns("cronjob", app.name+"-malware-rescan")
			Eventually(jsonpath("{.spec.schedule}", cronjob...)).WithTimeout(2*time.Minute).WithPolling(interval).
				Should(Equal("*/20 * * * *"), app.name)
			backendImage, err := jsonpath("{.spec.template.spec.containers[0].image}",
				ns("deployment", app.name+"-backend")...)()
			Expect(err).NotTo(HaveOccurred())
			pod := "{.spec.jobTemplate.spec.template.spec.containers[0]"
			Expect(jsonpath(pod+".image}", cronjob...)()).To(Equal(backendImage), app.name)
			Expect(jsonpath(pod+".command}", cronjob...)()).
				To(Equal(`["python","manage.py","`+app.command+`"]`), app.name)

			By("running a Job made from the CronJob of " + app.name + " with --dry-run")
			job := app.name + "-rescan-dry-run"
			out, err := kubectl(ns("create", "job", job, "--from=cronjob/"+app.name+"-malware-rescan",
				"--dry-run=client", "-o", "json")...)
			Expect(err).NotTo(HaveOccurred())
			var manifest map[string]any
			Expect(json.Unmarshal([]byte(out), &manifest)).To(Succeed())
			spec := manifest["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
			container := spec["containers"].([]any)[0].(map[string]any)
			container["command"] = append(container["command"].([]any), "--dry-run")
			data, err := json.Marshal(manifest)
			Expect(err).NotTo(HaveOccurred())
			path := filepath.Join(GinkgoT().TempDir(), job+".json")
			Expect(os.WriteFile(path, data, 0o600)).To(Succeed())
			_, err = kubectl(ns("apply", "-f", path)...)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { _, _ = kubectl(ns("delete", "job", job, "--ignore-not-found")...) })
			_, err = kubectl(ns("wait", "--for=condition=complete", "job/"+job, "--timeout=5m")...)
			Expect(err).NotTo(HaveOccurred(), app.name)
			logs, err := kubectl(ns("logs", "job/"+job)...)
			Expect(err).NotTo(HaveOccurred())
			Expect(logs).To(ContainSubstring("to analyse again"), app.name)
		}
	})

	It("signs a test user in, and authenticates the Docs client with its Secret", func() {
		_, err := kubectl(pns("create", "configmap", "identity-checks",
			"--from-file=checks.sh="+filepath.Join(testdata, "checks.sh"))...)
		Expect(err).NotTo(HaveOccurred())
		copyDocsClient()
		logs := checks("login")
		Expect(logs).To(ContainSubstring("OK sign-in of the test user"))
		Expect(logs).To(ContainSubstring("OK the Docs client authenticates with its connection Secret"))
		Expect(logs).To(ContainSubstring("ALL CHECKS PASSED"))
	})

	It("creates a client deleted in the console again, with a new secret that rolls the Docs pods", func() {
		oldSecret := copyDocsClient()
		oldHash, err := backendHash()
		Expect(err).NotTo(HaveOccurred())
		Expect(checks("delete-docs-client")).To(ContainSubstring("OK the Docs client is deleted"))
		// The Suite looks at its realm every 10 minutes; a change of the Suite brings it now.
		poke := "e2e.lasuite.startx.fr/poke=" + time.Now().Format(time.RFC3339Nano)
		_, err = kubectl(ns("annotate", "suite", "idp", "--overwrite", poke)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() (string, error) {
			v, err := jsonpath("{.data.clientSecret}", ns("secret", "idp-docs-oidc")...)()
			b, _ := base64.StdEncoding.DecodeString(v)
			return string(b), err
		}).WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(Equal(oldSecret))
		Expect(copyDocsClient()).NotTo(Equal(oldSecret))
		Expect(checks("login")).To(ContainSubstring("OK the Docs client authenticates with its connection Secret"))
		Eventually(backendHash).WithTimeout(10 * time.Minute).WithPolling(interval).ShouldNot(Equal(oldHash))
		_, err = kubectl(ns("rollout", "status", "deployment/docs-backend", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
	})

	It("trusts the certificates of the apps at their public hosts, behind a TLS proxy", func() {
		By("issuing a certificate for the hosts of the apps from a test CA")
		caCert, cert, key := testCertificate(appsHosts...)
		dir := GinkgoT().TempDir()
		for name, data := range map[string][]byte{"ca.crt": caCert, "tls.crt": cert, "tls.key": key} {
			Expect(os.WriteFile(filepath.Join(dir, name), data, 0o600)).To(Succeed())
		}
		_, err := kubectl(ns("create", "secret", "tls", "apps-tls", "--cert="+filepath.Join(dir, "tls.crt"),
			"--key="+filepath.Join(dir, "tls.key"))...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(pns("create", "secret", "generic", "e2e-apps-ca",
			"--from-file=ca.crt="+filepath.Join(dir, "ca.crt"))...)
		Expect(err).NotTo(HaveOccurred())

		By("terminating TLS for the hosts of the apps in front of their backends, as the router would")
		path := filepath.Join(dir, "proxy.yaml")
		Expect(os.WriteFile(path, []byte(fmt.Sprintf(appsTLSProxy, proxyImage, identityNamespace)), 0o600)).To(Succeed())
		_, err = kubectl(ns("apply", "-f", path)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("rollout", "status", "deployment/apps-tls", "--timeout=3m")...)
		Expect(err).NotTo(HaveOccurred())
		rewriteDNS("apps-tls."+identityNamespace+".svc.cluster.local", appsHosts...)

		By("giving the CA to the platform, which restarts Keycloak with it")
		// The waits below look at the state of the StatefulSet, which still says "rolled out" until the
		// Keycloak operator has noticed the change: a check that runs then reaches a Keycloak that is
		// about to restart. So the restart itself is waited for first: the pod gets another UID.
		oldPod, err := jsonpath("{.metadata.uid}", pns("pod", "e2e-identity-keycloak-0")...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(oldPod).NotTo(BeEmpty())
		_, err = kubectl("patch", "suiteplatform", "e2e-identity", "--type=merge",
			"-p", `{"spec":{"network":{"tls":{"trustedCASecretRef":{"name":"e2e-apps-ca"}}}}}`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.spec.truststores.ingress.secret.name}", pns("keycloak", "e2e-identity-keycloak")...)).
			WithTimeout(2 * time.Minute).WithPolling(interval).Should(Equal("e2e-identity-keycloak-ingress-trust"))
		Eventually(jsonpath("{.metadata.uid}", pns("pod", "e2e-identity-keycloak-0")...)).
			WithTimeout(5*time.Minute).WithPolling(interval).Should(And(Not(BeEmpty()), Not(Equal(oldPod))),
			"Keycloak restarts with the CA of the apps")
		// The Keycloak operator rolls its StatefulSet with a partition: kubectl then says
		// "partitioned roll out complete" rather than "rolling update complete".
		Eventually(func() (string, error) {
			out, err := kubectl(pns("rollout", "status", "statefulset/e2e-identity-keycloak", "--timeout=10s")...)
			return out, err
		}).WithTimeout(10 * time.Minute).WithPolling(10 * time.Second).Should(ContainSubstring("complete"))
		Eventually(jsonpath(`{.status.conditions[?(@.type=="Ready")].status}`, pns("keycloak", "e2e-identity-keycloak")...)).
			WithTimeout(5 * time.Minute).WithPolling(interval).Should(Equal("True"))
		Eventually(condition("IdentityReady", platform...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		// After the restart, the steps keep the priorities that the operator gave them.
		Expect(checks("flow-order")).To(ContainSubstring("OK the steps of the flow are listed"))
	})

	It("signs in once for two clients of the realm, and signs out of both through the back-channel", func() {
		By("adding a second client to the realm with extraClients")
		_, err := kubectl(ns("patch", "suite", "idp", "--type=merge", "-p",
			`{"spec":{"identity":{"extraClients":[{"clientId":"second","rootUrl":"https://second.e2e.test",`+
				`"redirectUris":["https://second.e2e.test/callback"]}]}}}`)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.data.clientId}", ns("secret", "idp-second-oidc")...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())

		eicarFile := filepath.Join(GinkgoT().TempDir(), "eicar.txt")
		// The SHA-256 of the 68-byte EICAR file, as published by EICAR.
		Expect(fmt.Sprintf("%x", sha256.Sum256([]byte(eicar())))).
			To(Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"))
		Expect(os.WriteFile(eicarFile, []byte(eicar()), 0o600)).To(Succeed())
		_, err = kubectl(ns("create", "configmap", "identity-sso",
			"--from-file=sso.sh="+filepath.Join(testdata, "sso.sh"), "--from-file=eicar.txt="+eicarFile)...)
		Expect(err).NotTo(HaveOccurred())
		path := filepath.Join(GinkgoT().TempDir(), "sso.yaml")
		job := fmt.Sprintf(ssoJob, curlImage, identityPlatformNamespace, identityNamespace)
		Expect(os.WriteFile(path, []byte(job), 0o600)).To(Succeed())
		_, err = kubectl(ns("apply", "-f", path)...)
		Expect(err).NotTo(HaveOccurred())
		primary, err := kubectl(ns("get", "pod", "-l", "cnpg.io/cluster=idp-postgresql,cnpg.io/instanceRole=primary",
			"-o", "jsonpath={.items[0].metadata.name}")...)
		Expect(err).NotTo(HaveOccurred())
		// The database of Docs, from its connection Secret (dbname is not secret).
		dbname, err := jsonpath("{.data.dbname}", ns("secret", "idp-docs-database")...)()
		Expect(err).NotTo(HaveOccurred())
		decoded, err := base64.StdEncoding.DecodeString(dbname)
		Expect(err).NotTo(HaveOccurred())
		docsDB := string(decoded)
		engine, _ := kubectl("-n", identityNamespace, "exec", "deployment/docs-backend", "--", "printenv", "SESSION_ENGINE")
		_, _ = fmt.Fprintf(GinkgoWriter, "C5: Docs database %q, SESSION_ENGINE %q\n", docsDB, strings.TrimSpace(engine))
		sessionSQL := func(column, hash string) string {
			GinkgoHelper()
			// The namespace goes before "--": after it, every argument is the command's.
			out, err := kubectl("-n", identityNamespace, "exec", primary, "-c", "postgres", "--", "psql", "-d", docsDB,
				"-tAc", "select "+column+" from django_session where encode(sha256(convert_to(session_key, 'UTF8')), 'hex') = '"+
					hash+"'")
			Expect(err).NotTo(HaveOccurred())
			return strings.TrimSpace(out)
		}
		sessionHash := func(logs string) string {
			for _, line := range strings.Split(logs, "\n") {
				if h, ok := strings.CutPrefix(line, "SESSION "); ok {
					return strings.TrimSpace(h)
				}
			}
			return ""
		}

		By("reading the Docs session while the user is signed in (WP-0013 C5)")
		Eventually(func() (string, error) { return kubectl(ns("logs", "job/identity-sso")...) }).
			WithTimeout(3 * time.Minute).WithPolling(interval).Should(ContainSubstring("SIGNED-IN"))
		logs, _ := kubectl(ns("logs", "job/identity-sso")...)
		hash := sessionHash(logs)
		Expect(hash).To(HaveLen(64))
		// C5 is recorded, not required: a session that the query cannot find is logged.
		if data := sessionSQL("session_data", hash); data != "" {
			if sid, err := sessionOIDCSid(data); err != nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "C5: the Docs session cannot be decoded: %v\n", err)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "C5: oidc_sid in the Docs session: %s\n", sid)
			}
		} else {
			total, _ := kubectl("-n", identityNamespace, "exec", primary, "-c", "postgres", "--", "psql", "-d", docsDB,
				"-tAc", "select current_database() || ': ' || count(*) from django_session")
			_, _ = fmt.Fprintf(GinkgoWriter, "C5: the Docs session is not in django_session (%s rows there)\n",
				strings.TrimSpace(total))
		}
		pod, err := kubectl(ns("get", "pod", "-l", "job-name=identity-sso", "-o", "jsonpath={.items[0].metadata.name}")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", identityNamespace, "exec", pod, "--", "touch", "/tmp/continue")
		Expect(err).NotTo(HaveOccurred())

		Eventually(jsonpath("{.status.succeeded}{.status.failed}", ns("job", "identity-sso")...)).
			WithTimeout(5 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())
		logs, _ = kubectl(ns("logs", "job/identity-sso")...)
		_, _ = fmt.Fprintf(GinkgoWriter, "identity-sso:\n%s\n", logs)
		for _, app := range []string{"drive", "messages"} {
			Expect(logs).To(ContainSubstring("OK silent sign-in to " + app))
		}
		Expect(logs).To(ContainSubstring("OK Drive upload (item ready)"))
		Expect(logs).To(ContainSubstring("OK Drive upload of EICAR (item suspicious)"))
		Expect(logs).To(ContainSubstring("OK Docs attachment (ready)"))
		Expect(logs).To(ContainSubstring("OK Docs attachment of EICAR (removed from the document)"))
		Expect(logs).To(ContainSubstring("OK silent sign-in to second"))
		Expect(logs).To(ContainSubstring("OK logout at Keycloak"))
		Expect(logs).To(ContainSubstring("ALL CHECKS PASSED"))

		By("finding the back-channel logout calls of Keycloak at the public hosts of the apps")
		for _, host := range appsHosts {
			var answer string
			Eventually(func() string {
				out, _ := kubectl(ns("logs", "deployment/apps-tls", "--tail=300")...)
				answer = backchannelAnswer(out, host)
				return answer
			}).WithTimeout(time.Minute).WithPolling(interval).ShouldNot(BeEmpty(), host)
			_, _ = fmt.Fprintf(GinkgoWriter, "%s answered the back-channel logout of Keycloak with HTTP %s\n", host, answer)
			Expect(answer).To(HavePrefix("2"), "%s refused the back-channel logout", host)
		}
		for _, app := range []string{"docs", "drive", "messages"} {
			Expect(logs).To(ContainSubstring("OK " + app + " signed out by the back-channel logout"))
		}

		By("finding no row of that session in the Docs database")
		Expect(sessionSQL("count(*)", hash)).To(Equal("0"))
		// C5 is recorded: django-lasuite keeps the sid of the token-endpoint response, so
		// oidc_sid is empty and the logout ends every session of the user in Docs (a known
		// limitation of v0.6, WP-0013 C5). The test does not require other sessions to stay.
		backend, _ := kubectl(ns("logs", "deployment/docs-backend", "--tail=500")...)
		_, _ = fmt.Fprintf(GinkgoWriter, "C5: Docs logged out with a sid in the token: %t\n", logoutTokenHasSid(backend))
	})

	It("creates an extra client again when it is deleted in Keycloak, and deletes it when it is removed", func() {
		old, err := jsonpath("{.data.clientSecret}", ns("secret", "idp-second-oidc")...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(checks("delete-client")).To(ContainSubstring("OK the client second is deleted"))
		poke := "e2e.lasuite.startx.fr/poke=" + time.Now().Format(time.RFC3339Nano)
		_, err = kubectl(ns("annotate", "suite", "idp", "--overwrite", poke)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.data.clientSecret}", ns("secret", "idp-second-oidc")...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(Equal(old))

		_, err = kubectl(ns("patch", "suite", "idp", "--type=json",
			"-p", `[{"op":"remove","path":"/spec/identity/extraClients"}]`)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() bool {
			_, err := kubectl(ns("get", "secret", "idp-second-oidc")...)
			return err != nil && strings.Contains(err.Error(), "NotFound")
		}).WithTimeout(3 * time.Minute).WithPolling(interval).Should(BeTrue())
		Expect(checks("client-absent")).To(ContainSubstring("OK the client second is not in the realm"))
	})

	It("never sets back a client setting that nobody changed", func() {
		// The 3-minute recheck compares the settings of the managed clients with Keycloak
		// (WP-0005 S5): a setting that Keycloak stores in another form would be set back on
		// every pass. No spec of this container changes a managed client in Keycloak.
		out, err := kubectl("-n", operatorNamespace, "logs", "deployment/lsn-operator-controller-manager")
		Expect(err).NotTo(HaveOccurred())
		var lines []string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "setting back client settings changed outside the operator") {
				lines = append(lines, line)
			}
		}
		Expect(lines).To(BeEmpty())
	})

	It("fences the Suite namespace with its NetworkPolicies (ADR-0019)", func() {
		By("starting probe pods in another namespace and in the Suite namespace")
		_, err := kubectl("create", "namespace", identityProbeNamespace)
		Expect(err).NotTo(HaveOccurred())
		// probe-yhub carries the labels that the media proxy rule lets in (instance docs,
		// component yhub), without app.kubernetes.io/name: no Service of Docs selects it.
		for _, p := range [][]string{
			{identityProbeNamespace, "probe", "app=lsn-probe"},
			{identityNamespace, "probe", "app=lsn-probe"},
			{identityNamespace, "probe-yhub", "app.kubernetes.io/instance=docs,app.kubernetes.io/component=yhub"},
		} {
			_, err = kubectl("-n", p[0], "run", p[1], "--image="+curlImage, "-l", p[2], "--command", "--", "sleep", "3600")
			Expect(err).NotTo(HaveOccurred())
			_, err = kubectl("-n", p[0], "wait", "--for=condition=Ready", "pod/"+p[1], "--timeout=3m")
			Expect(err).NotTo(HaveOccurred())
		}
		DeferCleanup(func() {
			_, _ = kubectl(ns("delete", "pod", "probe", "probe-yhub", "--ignore-not-found", "--wait=false")...)
			_, _ = kubectl("delete", "namespace", identityProbeNamespace, "--ignore-not-found", "--wait=false")
		})

		// reach tells whether a pod opens a TCP connection to host:port. A port closed by a
		// policy drops its packets: curl times out (exit code 28) before it connects
		// (time_connect 0), and reach answers "closed". A connection made, whatever follows
		// (an answer, a protocol error, a reset, or a reply that never comes), is "open".
		// A probe that did not run, or a host that does not resolve (exit code 6), answers
		// "", which fails the row whatever it expects.
		reach := func(namespace, pod, host string, port int) func() string {
			return func() string {
				out, _ := kubectl("-n", namespace, "exec", pod, "--", "sh", "-c", fmt.Sprintf(
					"curl -s -o /dev/null -w 'connect=%%{time_connect} ' --connect-timeout 3 -m 5 http://%s:%d/; "+
						"echo \"exit=$?\"", host, port))
				_, connect, _ := strings.Cut(out, "connect=")
				connect, _, _ = strings.Cut(connect, " ")
				_, code, ok := strings.Cut(out, "exit=")
				switch code = strings.TrimSpace(code); {
				case !ok || code == "" || code == "6":
					return ""
				case code == "28" && strings.Trim(connect, "0.") == "":
					return "closed"
				}
				return "open"
			}
		}
		suiteHost := func(svc string) string { return svc + "." + identityNamespace + ".svc" }
		for _, row := range []struct {
			what           string
			namespace, pod string
			host           string
			port           int
			want           string
		}{
			{"another namespace to PostgreSQL", identityProbeNamespace, "probe",
				suiteHost("idp-postgresql-rw"), 5432, "closed"},
			{"another namespace to Valkey", identityProbeNamespace, "probe",
				suiteHost("idp-valkey-cache"), 6379, "closed"},
			{"another namespace to the media proxy internal port", identityProbeNamespace, "probe",
				suiteHost("docs-media-proxy"), 8081, "closed"},
			{"another namespace to the Docs backend, as the router (every namespace on kind)", identityProbeNamespace, "probe",
				suiteHost("docs-backend"), 80, "open"},
			{"the Suite namespace to PostgreSQL", identityNamespace, "probe", "idp-postgresql-rw", 5432, "open"},
			{"the Suite namespace to the media proxy internal port", identityNamespace, "probe",
				"docs-media-proxy", 8081, "closed"},
			{"a yhub pod of Docs to the media proxy internal port", identityNamespace, "probe-yhub",
				"docs-media-proxy", 8081, "open"},
			{"another namespace to the inbound SMTP, as a mail server of the Internet", identityProbeNamespace, "probe",
				suiteHost("messages-pymta"), 25, "open"},
			{"the Suite namespace to the Valkey of the spam filter", identityNamespace, "probe",
				"messages-mpa-valkey", 6379, "closed"},
		} {
			By(fmt.Sprintf("%s:%d %s: %s", row.host, row.port, row.want, row.what))
			Eventually(reach(row.namespace, row.pod, row.host, row.port)).WithTimeout(time.Minute).
				WithPolling(interval).Should(Equal(row.want), row.what)
		}

		By("refusing the media proxy internal port to the Docs backend itself")
		// The namespace goes before "--": ns() appends it, which would hand it to python.
		out, _ := kubectl("-n", identityNamespace, "exec", "deployment/docs-backend", "--", "python", "-c",
			"import socket\ntry:\n socket.create_connection(('docs-media-proxy', 8081), 3)\n print('open')\n"+
				"except OSError as e:\n print('closed', e)")
		Expect(out).To(HavePrefix("closed"), out)
	})

	It("never restarts Keycloak when a Suite joins the platform", func() {
		// The HTTP peers of Keycloak follow the Suites of the platform (ADR-0019), through
		// the Keycloak resource: a change of its networkPolicy must not roll Keycloak.
		podUID := jsonpath("{.metadata.uid}/{.status.containerStatuses[0].restartCount}",
			pns("pod", "e2e-identity-keycloak-0")...)
		before, err := podUID()
		Expect(err).NotTo(HaveOccurred())
		Expect(before).NotTo(BeEmpty())

		tenantNamespace(identitySecondNamespace, "e2e-identity")
		DeferCleanup(func() {
			_, _ = kubectl("-n", identitySecondNamespace, "delete", "suite", "second", "--ignore-not-found", "--timeout=3m")
			_, _ = kubectl("delete", "namespace", identitySecondNamespace, "--ignore-not-found", "--wait=false")
		})
		second := filepath.Join(GinkgoT().TempDir(), "second.yaml")
		Expect(os.WriteFile(second, []byte(`apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata: {name: second}
spec:
  platformRef: {name: e2e-identity}
  version: "2027.1.0-alpha.11"
  domain: second.e2e.test
  deletionPolicy: Delete
`), 0o600)).To(Succeed())
		_, err = kubectl("-n", identitySecondNamespace, "apply", "-f", second)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.spec.networkPolicy.http}", pns("keycloak", "e2e-identity-keycloak")...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).Should(ContainSubstring(identitySecondNamespace))
		Consistently(podUID).WithTimeout(90 * time.Second).WithPolling(10 * time.Second).Should(Equal(before))
		Expect(condition("IdentityReady", platform...)()).To(Equal("True/Reconciled"))
	})

	// D4 of decision I (lsn-security's condition on its design review, S7 of the reviews of round 1): the
	// operator writes a realm as a whole map. The tag of the Suite and an attribute that it does not know
	// survive a drift repair, then a takeover by a Suite made again under the name, given the realm by the
	// entry of the cluster admin, whose UID the operator writes. The last spec of the container: it deletes
	// the Suite and makes it again.
	It("D4: the tag and an unknown attribute of the realm survive a drift repair, a takeover and its mark", func() {
		realm := identityNamespace + "-idp"
		attributes := func(uid string) string {
			return fmt.Sprintf("ATTR managed=%s/idp uid=%s unknown=kept registrationAllowed=false", identityNamespace, uid)
		}
		poke := func() {
			GinkgoHelper()
			_, err := kubectl(ns("annotate", "suite", "idp", "--overwrite",
				"e2e.lasuite.startx.fr/poke="+time.Now().Format(time.RFC3339Nano))...)
			Expect(err).NotTo(HaveOccurred())
		}
		uid, err := jsonpath("{.metadata.uid}", suite...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(checks("realm-d4-edit")).To(ContainSubstring("OK the realm has an unknown attribute and a drifted setting"))
		poke()
		Eventually(func() string { return checks("realm-attributes") }).WithTimeout(5*time.Minute).
			WithPolling(20*time.Second).Should(ContainSubstring(attributes(uid)), "after the drift repair")

		// The Suite goes with Retain and comes again: another UID, refused on its kept realm until the entry is there.
		_, err = kubectl(ns("patch", "suite", "idp", "--type=merge", "-p", `{"spec":{"deletionPolicy":"Retain"}}`)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("delete", "suite", "idp", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("IdentityReady", suite...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("False/RealmReleased"))
		again, err := jsonpath("{.metadata.uid}", suite...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(again).NotTo(Equal(uid))
		entry := fmt.Sprintf("%s/idp=%s@%s", identityNamespace, realm, uid)
		Expect(jsonpath(`{.status.conditions[?(@.type=="IdentityReady")].message}`, suite...)()).To(ContainSubstring(entry))
		Expect(checks("realm-attributes")).To(ContainSubstring(attributes(uid)), "untouched while refused")
		_, err = kubectl("annotate", "suiteplatform", "e2e-identity", "--overwrite",
			"lasuite.startx.fr/adopt-released-realms="+entry)
		Expect(err).NotTo(HaveOccurred())
		poke()
		Eventually(condition("IdentityReady", suite...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(HavePrefix("True/"))
		Expect(checks("realm-attributes")).To(ContainSubstring(attributes(again)), "taken, marked with the new UID")
		// The entry goes once the realm is taken, as identity.md says (B7 of lsn-security's reviewer B on 7150abd4).
		_, err = kubectl("annotate", "suiteplatform", "e2e-identity", "lasuite.startx.fr/adopt-released-realms-")
		Expect(err).NotTo(HaveOccurred())
		Expect(jsonpath(`{.metadata.annotations.lasuite\.startx\.fr/adopt-released-realms}`, platform...)()).To(BeEmpty())
		// The realm is the Suite's now: without the entry, it stays ready (N11 of lsn-security's round 3).
		poke()
		Consistently(condition("IdentityReady", suite...)).WithTimeout(90 * time.Second).WithPolling(15 * time.Second).
			Should(HavePrefix("True/"))
		Expect(checks("realm-attributes")).To(ContainSubstring(attributes(again)), "still marked with the new UID")
	})
})

// The namespaces of the policy probes and of the second Suite of the identity e2e test.
const (
	identityProbeNamespace  = "lsn-e2e-identity-probe"
	identityMailNamespace   = "lsn-e2e-identity-mail"
	identitySecondNamespace = "lsn-e2e-identity-second"
)

// proxyImage terminates TLS for Docs in the e2e test: the media proxy image of the suite
// release.
const proxyImage = "quay.io/startx_lsn/e2e/nginx-unprivileged:1.29.8-alpine" +
	"@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6"

// appsHosts are the public hosts of the apps of the Suite idp, behind the TLS proxy.
var appsHosts = []string{"docs.e2e.test", "drive.e2e.test", "messages.e2e.test"}

// appsTLSProxy stands for the router in front of the apps: TLS for their public hosts
// with the certificate of the test CA, to the backend Service of each app, with its Host.
// Its log names the host of each request, so that the test tells which app answered.
const appsTLSProxy = `apiVersion: v1
kind: ConfigMap
metadata: {name: apps-tls}
data:
  default.conf: |
    log_format withhost '$host "$request" $status "$http_user_agent"';
    access_log /dev/stdout withhost;
    server {
      listen 8443 ssl;
      server_name docs.e2e.test;
      ssl_certificate /tls/tls.crt;
      ssl_certificate_key /tls/tls.key;
      location / {
        proxy_pass http://docs-backend.%[2]s.svc.cluster.local:80;
        proxy_set_header Host docs.e2e.test;
        proxy_set_header X-Forwarded-Proto https;
      }
    }
    server {
      listen 8443 ssl;
      server_name drive.e2e.test;
      ssl_certificate /tls/tls.crt;
      ssl_certificate_key /tls/tls.key;
      location / {
        proxy_pass http://drive-backend.%[2]s.svc.cluster.local:80;
        proxy_set_header Host drive.e2e.test;
        proxy_set_header X-Forwarded-Proto https;
      }
    }
    server {
      listen 8443 ssl;
      server_name messages.e2e.test;
      ssl_certificate /tls/tls.crt;
      ssl_certificate_key /tls/tls.key;
      location / {
        proxy_pass http://messages-backend.%[2]s.svc.cluster.local:80;
        proxy_set_header Host messages.e2e.test;
        proxy_set_header X-Forwarded-Proto https;
      }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: apps-tls}
spec:
  selector: {matchLabels: {app: apps-tls}}
  template:
    metadata: {labels: {app: apps-tls}}
    spec:
      containers:
        - name: nginx
          image: %[1]s
          ports: [{containerPort: 8443}]
          volumeMounts:
            - {name: conf, mountPath: /etc/nginx/conf.d}
            - {name: tls, mountPath: /tls}
      volumes:
        - {name: conf, configMap: {name: apps-tls}}
        - {name: tls, secret: {secretName: apps-tls}}
---
apiVersion: v1
kind: Service
metadata: {name: apps-tls}
spec:
  selector: {app: apps-tls}
  ports: [{port: 443, targetPort: 8443}]
---
# The proxy stands for the router, which the NetworkPolicies of the Suite (ADR-0019) let
# in from its own namespace: Keycloak calls the back-channel logout through it.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: apps-tls-from-anywhere}
spec:
  podSelector: {matchLabels: {app: apps-tls}}
  policyTypes: [Ingress]
  ingress: [{}]
`

// eicarReversed is the EICAR antivirus test file, reversed: the repository never holds it
// as such, which antivirus scanners on developer machines and in CI would report.
const eicarReversed = `*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X`

// eicar returns the EICAR test file, built at run time.
func eicar() string {
	r := []rune(eicarReversed)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// ssoJob runs sso.sh in the Suite namespace.
const ssoJob = `apiVersion: batch/v1
kind: Job
metadata: {name: identity-sso}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: sso
          image: %[1]s
          command: [sh, /sso/sso.sh]
          env:
            - {name: KC, value: "http://e2e-identity-keycloak-service.%[2]s.svc:8080"}
            - {name: REALM, value: %[3]s-idp}
            - {name: DOCS_HOST, value: docs.e2e.test}
            - {name: DOCS_NAME, value: docs}
            - {name: KC_USER, value: e2e}
            - {name: KC_PASSWORD, value: e2e-password}
            - {name: SECOND_ID, valueFrom: {secretKeyRef: {name: idp-second-oidc, key: clientId}}}
            - {name: SECOND_SECRET, valueFrom: {secretKeyRef: {name: idp-second-oidc, key: clientSecret}}}
          volumeMounts: [{name: sso, mountPath: /sso}]
      volumes: [{name: sso, configMap: {name: identity-sso}}]
`

// backchannelAnswer returns the HTTP status that the TLS proxy logged for the back-channel
// logout call of Keycloak to host, or "" if there is none yet.
func backchannelAnswer(proxyLogs, host string) string {
	for _, line := range strings.Split(proxyLogs, "\n") {
		if !strings.Contains(line, "Apache-HttpClient") {
			continue
		}
		if _, rest, ok := strings.Cut(line, host+` "POST /api/v1.0/backchannel-logout/ HTTP/1.1" `); ok {
			status, _, _ := strings.Cut(rest, " ")
			return status
		}
	}
	return ""
}

// logoutTokenHasSid tells whether the Docs backend logs show a logout token with a sid,
// on success ("Back-channel logout successful") or failure ("Logout failed"). The sid
// itself is not printed.
func logoutTokenHasSid(backendLogs string) bool {
	for _, line := range strings.Split(backendLogs, "\n") {
		if !strings.Contains(line, "Back-channel logout successful") && !strings.Contains(line, "Logout failed") {
			continue
		}
		if _, rest, ok := strings.Cut(line, "sid="); ok {
			sid, _, _ := strings.Cut(rest, " ")
			sid = strings.TrimRight(sid, ",")
			if sid != "" && sid != "None" {
				return true
			}
		}
	}
	return false
}

// sessionOIDCSid tells what the data of a Django session, as stored in django_session,
// holds at the key oidc_sid: "absent", "null" (or empty), or "set"; the sid itself is
// not returned (WP-0013 C5). The data is signed, not encrypted: the payload before the
// first colon is URL-safe base64, of zlib-compressed JSON when it starts with a dot.
func sessionOIDCSid(data string) (string, error) {
	payload, _, _ := strings.Cut(data, ":")
	compressed := strings.HasPrefix(payload, ".")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(payload, "."))
	if err != nil {
		return "", err
	}
	if compressed {
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		if raw, err = io.ReadAll(r); err != nil {
			return "", err
		}
	}
	var session map[string]any
	if err := json.Unmarshal(raw, &session); err != nil {
		return "", err
	}
	sid, ok := session["oidc_sid"]
	switch {
	case !ok:
		return "absent", nil
	case sid == nil || sid == "":
		return "null", nil
	}
	return "set", nil
}
