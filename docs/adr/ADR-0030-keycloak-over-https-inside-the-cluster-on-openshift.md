# ADR-0030: Keycloak over HTTPS inside the cluster on OpenShift

- Status: proposed (reviewed by lsn-security on 2026-12-13, with the conditions written in; the points marked "open" need the lab)
- Date: 2026-12-13
- Deciders: lsn-security (review), lsn-main, the user (the rule on ProConnect, 2026-12-13)
- Related: [ADR-0025](ADR-0025-transport-security-and-identity-hardening.md) (point 1),
  [ADR-0019](ADR-0019-networkpolicies-of-a-suite.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (D1-os, D1-k8s),
  [WP-0008](../wp/WP-0008-proconnect.md)

## Context and problem

ADR-0025 decided that Keycloak is reached over HTTPS inside the cluster. Today it is not: the Keycloak resource has
`httpEnabled: true`, the Route terminates TLS at the router (`edge`), and the operator and the apps reach the Service on
`http://<platform>-keycloak-service.<ns>.svc:8080`. Tokens, client secrets and the passwords of the Admin API cross the
cluster network in clear text, and any pod that can reach the Service can send forged `X-Forwarded-*` headers, because
Keycloak trusts them from every address.

This ADR is the OpenShift half (user decision of 2026-12-13: it stays in `v0.11`). The Kubernetes half (a certificate from
the platform issuer) is in `v0.12`, and uses the same settings.

## Considered options

1. **Keep HTTP, rely on the encrypted cluster network (IPsec).** Not enough alone: it does not stop a pod from talking to
   Keycloak, and it cannot be checked by the operator.
2. **HTTPS with the OpenShift service-serving certificate on a Service that the operator owns.** The router re-encrypts to it,
   the operator and the apps trust the service CA.
3. **HTTPS with a certificate from cert-manager on OpenShift too.** One mechanism on both platforms, but it adds a dependency
   that OpenShift does not need, and a CA that the operator would have to distribute.

For how the apps trust the CA, three sub-options:

- **a.** Replace the CA bundle of the apps (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`) by a bundle that holds the system roots
  and the service CA, assembled by the operator.
- **b.** Give a path to `OIDC_VERIFY_SSL`. Rejected: Docs and Drive declare it as a boolean, and the
  setting of the library (`django-lasuite`) passes it to `requests`, but the apps parse it before.
- **c.** Let the apps reach the public URL for their server-side calls, through the router. No new CA, but it is a hairpin
  through the router and it needs the router CA in the apps, which is the same problem.

## Decision

Chosen option 2, and sub-option a.

1. **A Service of our own for the certificate.** The operator creates `<platform>-keycloak-serving`, selecting exactly the labels
   of the pods of the Keycloak resource (its instance and app labels; a test shows that it selects nothing else), with the annotation `service.beta.openshift.io/serving-cert-secret-name: <platform>-keycloak-serving`
   and the port `https` 8443. The Service that the Keycloak operator writes (`<platform>-keycloak-service`) is left as it
   is: the annotation is on an object that we own, so that no behaviour of the Keycloak operator is relied on. The certificate
   is valid for `<platform>-keycloak-serving.<ns>.svc` and `.svc.cluster.local`, which is what the clients use. The Secret of the
   certificate stays in the platform namespace, which belongs to the cluster admin (ADR-0028). The name is `-serving`, not `-tls`: `<platform>-keycloak-tls` is already the Secret of the Ingress certificate on
   Kubernetes (D1-k8s uses the same Service there).
2. **Keycloak.** `http.tlsSecret` is the Secret of the certificate and `httpEnabled` is off. The resource is applied only
   once the Secret exists (the operator reports `waiting for the certificate of the Service` until then). A hash of the
   certificate goes in the environment of the resource (`LSN_TLS_HASH`, the pattern of `LSN_DATABASE_HASH`), because Keycloak
   reads it at start and the service CA rotates its certificates.
3. **The router.** The Route is `reencrypt` to the Service `<platform>-keycloak-serving`, port `https`, with
   `destinationCACertificate` taken from the key `service-ca.crt` of the ConfigMap `openshift-service-ca.crt`, which
   OpenShift writes in every namespace. A change of that CA re-applies the Route. The Route carries the annotation
   `haproxy.router.openshift.io/set-forwarded-headers: replace`: the default of the router (append) keeps an
   `X-Forwarded-For` that the client sent, in first place, so the client address could be forged even through the router.
4. **Forwarded headers (lsn-security, review of 2026-12-13).** Trusting the cluster CIDR, when the router runs in pods, makes
   every pod a trusted proxy again, so the trust list is not what protects the URLs:
   - the hostname is fixed in Keycloak: `hostname` is the full public URL and `hostname-strict` is on, with
     `backchannelDynamic` for the internal calls, so that a forwarded `Host` or `Proto` never changes the issuer or the URLs.
     The trusted list then only decides the client address, which feeds the brute-force detection and the audit logs;
   - `proxy-headers` is `xforwarded` only;
   - `proxy-trusted-addresses` is the list read from the cluster: the cluster network, and the machine network of the installation
     (the `install-config` of `kube-system`) or else the subnets of the nodes (a /24 or a /64 each), so that a node that comes or goes
     changes nothing and does not restart Keycloak. Never a range of fewer than 8 bits, never more than 32 ranges (the admin then
     names them), with the field `identity.keycloak.trustedProxies` to override it.
5. **The operator and the issuer.** The token issuer stays the public URL: the hostname is fixed (point 4), so a token issued
   before the switch and one issued after verify alike, and the apps keep the same `issuer`. Only the back-channel, the calls that
   the operator and the apps make to Keycloak itself, uses the `.svc` URL. `AdminURL` is `https://<platform>-keycloak-serving.<ns>.svc:8443`, and `keycloak.Config.CA` is the service CA
   (the field exists). The internal issuer of the apps is built on the same URL.
6. **The apps.** The operator writes one CA bundle ConfigMap per `Suite` namespace (only public certificates: a ConfigMap is
   enough), reconciled so that an edit is overwritten: the trusted CA bundle that OpenShift injects in a ConfigMap labelled
   `config.openshift.io/inject-trusted-cabundle=true` (the system roots and the cluster proxy CA), the service CA, and the
   ca.crt of `network.tls.trustedCASecretRef`. It is mounted in the app pods with `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`,
   through the extra volumes and environment of the chart components. The roots stay in the bundle so that S3 and the other
   HTTPS endpoints still verify.
   - The service CA validates only names under `.svc`: adding it to the trust of the apps widens nothing beyond the Services of
     the cluster itself, and the verification of the host name stays on.
   - The operator itself trusts only the service CA (`keycloak.Config` with `OnlyCA`), not the system roots, to reach Keycloak.
   - The service CA of the apps is read in the namespace of the platform, which the cluster admin owns, never in the namespace of the
     Suite; the bundle that OpenShift injects is in the Suite namespace and its trust is that of whoever edits ConfigMaps there.
   - The variables `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, and the mount of the bundle, are written by the operator in the
     values that it owns, never in the values that a user or a team may set (`suiteValues`): the allowlist of ADR-0029 cannot drop
     them (the lesson of the Drive SDK values). A test renders a release that restricts the values, and the bundle is still
     mounted.
   - The reads of the operator that this needs are added to its manager role, and to nothing else: `get` on
     `networks.config.openshift.io`, and `get`, `list` and `watch` on `nodes`, for the trusted addresses of point 4. They are
     listed in [ADR-0028](ADR-0028-access-model-rbac-enrolment-and-delegation.md). The tenant role gains nothing.
7. **Switch in two steps, and no way back.** The URLs of the operator and of the apps move to HTTPS only when Keycloak answers
   over HTTPS (`IdentityReady` knows it from a successful login on the new URL), never before: during the upgrade of an existing
   installation Keycloak restarts, and the apps keep working on the old URL until then. The platform records the transport
   it uses in its status (a field of the status of the `SuitePlatform`, `http` or `https`, to be named in the code).
   - **No downgrade, ever** (lsn-security). Once `https` is recorded, a TLS failure is an error that is reported, never a
     fallback to HTTP. The transport moves from `http` to `https` only, unless a person changes the field by hand.
   - Test: the certificate is broken after the switch. The operator reports it, keeps HTTPS and never uses HTTP.
   - **Order (independent review):** HTTPS is recorded only when the router has admitted the Route, and the HTTP port is closed
     only when every Suite that signs in through this Keycloak says in its status (`status.identityTransport`) that its oidc
     Secrets hold the URL and the CA of HTTPS: until then the apps keep working on HTTP, and a Suite that waits for OpenShift to
     inject the CA bundle looks again in 10 seconds. The record cannot go back: a CEL rule forbids it, a platform that is not
     detected as OpenShift any more is not put back behind a router that ends TLS, and a status that was lost is found again from
     a Keycloak resource that already has `httpEnabled: false`.
8. **ProConnect needs a Keycloak that is reached over HTTPS** (the rule of the user, 2026-12-13): the real ProConnect
   identity provider is not added to the realm of a managed Keycloak whose transport is `http` or not known. The condition says
   why. The fake identity provider of the e2e tests is not concerned. An external Keycloak is the customer's.
9. **Off OpenShift.** Nothing changes in `v0.11`: the Kubernetes path keeps HTTP behind the ingress, and says so (a Warning
   condition `KeycloakOverHTTP`, whose text names D1-k8s). D1-k8s uses the same Service and settings, with a cert-manager
   `Certificate` for the Service instead of the annotation.

### Open points

- **The trusted addresses.** The router can run on the host network of the nodes (then it comes from node IPs) or in pods
  (the cluster network). The operator can read `network.config.openshift.io/cluster` (cluster and service networks) and the
  node addresses, but a wrong list makes Keycloak ignore the headers and build `http://` URLs. Proposal: the CIDRs of the
  cluster network and of the nodes, read by the operator, with a field `identity.keycloak.trustedProxies` to override. To be
  checked on the lab, with both router modes.
- **The injected bundle.** It exists only when the Cluster Network Operator is present, which is always the case on
  OpenShift, but it must be checked that it holds the system roots on a cluster with a proxy.
- **NetworkPolicy (ADR-0019).** 8443 is open from the router namespace, the operator namespace and the enrolled `Suite`
  namespaces only; the management port only from monitoring (the probes of the kubelet need no rule); 8080 is closed. Checked
  with the policy that the Keycloak operator writes.
- **Probes and plain HTTP.** With `httpEnabled` off the Keycloak operator probes the management port over HTTPS; this is its
  default, to be seen in the lab. No plain-HTTP listener may be left, management included: the e2e and the gate on the SNO
  probe plain HTTP on 8080 and on the management port and expect a refusal.

## Consequences

- Good: tokens and the client secret of the Admin API are encrypted inside the cluster; only the router can set the
  forwarded headers; ProConnect cannot be connected on a clear-text Keycloak.
- Good: no new dependency on OpenShift; the certificate rotates by itself.
- Bad: the apps get a CA bundle that the operator assembles, and the pods restart when it changes.
- Bad: the existing installations see Keycloak restart once at the upgrade (a short outage of the logins, the apps keep
  their sessions).
- Bad: it cannot be tested on kind. The gate is a run on an OpenShift cluster, split in two (lsn-main, 2026-12-13):
  - **On the shared SNO of the lab:** the upgrade of an installation, a new installation, the rotation of the leaf certificate
    (delete the Secret `<platform>-keycloak-serving`: Keycloak restarts through the hash, the Route and the apps follow), the router
    in the mode that the SNO has (host network, it is believed) and in the other if the cluster offers it, and the probes of plain
    HTTP on 8080 and on the management port.
  - **Not on the SNO:** the rotation of the service CA itself. On OpenShift it rotates the signing key of **every**
    service-serving certificate of the cluster and disturbs the platform for a while (the `destinationCACertificate` of the Route
    and the bundle of the apps must both follow it). It is tested on a throwaway cluster (the next one of lsn-socle), with the
    go of the user.
- Follow-up: the code (a task of WP-0013 D1-os), D1-k8s in `v0.12`, an entry in the user guide (`identity.md`) and in the
  upgrade notes, and the release gate on the SNO.
