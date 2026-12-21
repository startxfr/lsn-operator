# ADR-0030: Keycloak over HTTPS inside the cluster on OpenShift

- Status: proposed (reviewed by lsn-security and by the independent review of 2026-12-13, with the conditions written in; the points marked "open" need the lab)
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
  setting of the library (`django-lasuite`) passes it to `requests`, but the apps parse it before. That the verification stays on relies
  on [ADR-0029](ADR-0029-allowlist-of-user-values-in-the-suite-release.md): a release with the list of values refuses any user key that
  carries `env` or `tls`; a release without the list limits nothing (a residual that it already had). **No published release carries
  the list yet**: `2027.1.0-alpha.1` to `alpha.12` have no `allowedValues`, so today a team can turn the verification off through the
  values of the app. That is the decision of the user of 2026-12-13, and D1-os relies on it for the guarantee that it cannot.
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
2. **Keycloak.** `http.tlsSecret` is the Secret of the certificate and `httpEnabled` is off. Before HTTPS is recorded, the
   resource goes on as it was while OpenShift makes the certificate, so that the other settings of the platform are not frozen
   (the operator reports `waiting for the certificate of the Service`, and the resource gets the certificate when the Secret and the
   CA are there). Once HTTPS is recorded, nothing is applied without them: the platform waits. A hash of the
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
     `backchannelDynamic` for the internal calls, so that a forwarded `Host` or `Proto` does not change the issuer or the public URLs (the URLs that Keycloak
     builds for its own back-channel calls follow the request, which is what `backchannelDynamic` means).
     The trusted list then only decides the client address, which feeds the brute-force detection and the audit logs;
   - `proxy-headers` is `xforwarded` only;
   - `proxy-trusted-addresses` is the list of the addresses of the routers, read from the cluster (review of D1-os, S1 and S2).
     The operator reads `ingresscontroller/default` of `openshift-ingress-operator`: when its publishing strategy is `HostNetwork`, the
     routers come from the nodes, and only the machine network of the installation (the `install-config` of `kube-system`) or else the
     subnets of the nodes (a /24 or a /64 each, so that a node that comes or goes changes nothing and does not restart Keycloak) are
     trusted; the cluster network, which is also the network of the pods of every tenant, is not. When the routers run in pods, the
     cluster network is trusted too, since that is where they come from, **and a pod of a tenant can then send a client address that
     Keycloak believes: the client address in its logs and its brute-force detection is not proof against a pod of the cluster.** The
     condition `IdentityReady` says so in a note. The URLs do not depend on it. A range of fewer than 8 bits is never used, from any
     source (the cluster network included), and never more than 32 ranges. **It fails closed:** when the cluster does not say (the
     ingress controller cannot be read, or no address is found, or there are more than 32 ranges), Keycloak is given `127.0.0.1/32`
     alone, since a Keycloak that is given nothing trusts every address; only the client address is lost, and the note says to set
     `identity.keycloak.trustedProxies`, which overrides the list and is validated by the API as a CIDR of 8 bits or more
     (`isCIDR(self) && cidr(self).prefixLength() >= 8`, IPv4 and IPv6). The `default` ingress controller is the one that serves the
     Route; a cluster that serves it with a router shard of its own must set `trustedProxies`.
5. **The operator and the issuer.** The token issuer stays the public URL: the hostname is fixed (point 4), so a token issued
   before the switch and one issued after verify alike, and the apps keep the same `issuer`. Only the back-channel, the calls that
   the operator and the apps make to Keycloak itself, uses the `.svc` URL. `AdminURL` is `https://<platform>-keycloak-serving.<ns>.svc:8443`, and `keycloak.Config.CA` is the service CA
   (the field exists). The internal issuer of the apps is built on the same URL.
6. **The apps.** The operator writes one CA bundle in the oidc connection Secret of each app (the key `ca.crt`), made from the
   trusted CA bundle that OpenShift injects into a ConfigMap labelled `config.openshift.io/inject-trusted-cabundle=true` (the
   system roots and the cluster proxy CA), the service CA, and the ca.crt of `network.tls.trustedCASecretRef`. The apps mount it
   with `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, through the extra volumes and environment of the chart components. The roots stay
   in the bundle so that S3 and the other HTTPS endpoints still verify.
   - The service CA issues only for names of Services (`.svc` and `.svc.cluster.local`), and a namespace can get a certificate for its own
     Services: adding it to the trust of the apps widens nothing beyond the Services of the cluster itself, and the verification of the
     host name stays on.
   - The operator itself trusts only the service CA (`keycloak.Config` with `OnlyCA`), not the system roots, to reach Keycloak; an
     `OnlyCA` with no CA is an error, and the cache of the clients of the Admin API tells the two apart.
   - **Everything that the apps trust is read in the namespace of the platform, which the cluster admin owns, never in a namespace of
     a Suite** (review of D1-os, S3): the ConfigMap `lsn-trusted-ca`, which OpenShift fills, is made by the operator in the namespace
     of the platform, with its label, and the service CA is the ConfigMap `openshift-service-ca.crt` of that namespace. In a
     namespace of a Suite, whoever can edit ConfigMaps could add a CA, which would reach `ca.crt` and the trust of the apps. The
     injected bundle is the same one for the whole cluster.
     **A limit to this, accepted by the user on 2026-12-22 (reported by lsn-main), for `v0.11.1`:** the bundle is computed from the
     platform namespace, but it reaches the pods through the oidc Secret of each app, in the namespace of the Suite, which the pods
     mount. An app renders the CA only when the `ca.crt` is, byte for byte, that bundle, with the issuers of the platform, and waits
     otherwise; but a writer that can update Secrets in the namespace of a Suite can change what the running pods trust until the
     Suite writes the bundle back. That writer is already trusted with every Secret of the namespace (ADR-0022, ADR-0028). The
     closure, a CA read from an object that the namespace cannot write (a ClusterTrustBundle, or the CA in the pod spec), is planned
     for `v0.12` (WP-0012).
   - The variables `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, and the mount of the bundle, are written by the operator in the
     values that it owns, never in the values that a user or a team may set (`suiteValues`): the allowlist of ADR-0029 cannot drop
     them (the lesson of the Drive SDK values). A test renders a release that restricts the values, and the bundle is still
     mounted.
   - The reads of the operator that this needs are added to its manager role, and to nothing else: `get` on
     `networks.config.openshift.io` (named `cluster`), `get` on `ingresscontrollers.operator.openshift.io` (named `default`, for
     point 4), and `list` on `nodes` (read through the API reader, 500 at most, never watched: a cache would start an informer on every Node). They are listed in
     [ADR-0028](ADR-0028-access-model-rbac-enrolment-and-delegation.md). The tenant role gains nothing.
7. **Switch in two steps, and no way back.** The URLs of the operator and of the apps move to HTTPS only when Keycloak answers
   over HTTPS (`IdentityReady` knows it from a successful login on the new URL) **and the Route answers for the public hostname
   through the router** (review of D1-os, S4): the operator asks `https://<hostname>/realms/master/.well-known/openid-configuration`,
   trusting the system roots and the CA of the router that it already reads for the apps, and expects the issuer of Keycloak. An
   admitted Route proves nothing on an upgrade, where the Route of v0.10 is already admitted. The operator pod has no egress
   restriction (a test of the manifests checks it), so the call through the router, which is a hairpin, is allowed. Never before:
   during the upgrade of an existing installation Keycloak restarts, and the apps keep working on the old URL until then. The platform
   records the transport it uses in its status (`status.identityTransport`).
   - **Three values, forward only.** `https` (Keycloak answers over HTTPS and the apps move; its HTTP port is still open), then
     `httpsOnly` (the HTTP port is closed, for good). A CEL rule forbids `httpsOnly` going to anything else and `https` going to
     `http`, and another, at the level of the status, forbids the field being removed: a transition rule on the field alone does not
     run when it is removed. The operator itself never goes back: a platform that is not detected as OpenShift any more is not put
     back behind a router that ends TLS, and a status that was lost (an object restored without it) is found again, and only when the API
     holds no transport: as `httpsOnly` from a Keycloak resource that has `httpEnabled: false`, the certificate of the Service of this
     platform, and the annotation `lasuite.startx.fr/http-closed-by` with the name of the platform, which the apply that closes the port sets
     (an annotation is kept by a restore that makes the resource again, as the managed fields are not; a resource that a person closed
     by hand has none); and as `https` from a Suite of the platform whose status says `https`, on every platform (off OpenShift the platform
     then waits on HTTPS, it never goes back to HTTP). The Route must then answer again before HTTP is closed (the condition
     `KeycloakRouteAnswers`, which a restore that strips the status loses with the rest, and which a restore that brings the status back
     brings back too: only the cluster admin and the operator write `suiteplatforms/status`): a closure that was found again from the
     annotation needs no new proof, it was made after one. A closure that the operator made is never reopened, whatever status the API
     gives: what runs counts, and the operator reads the live Keycloak resource whenever the API does not say `httpsOnly`. **The field cannot be lowered or removed by any write of the
     `SuitePlatform`**, the cluster admin included, whatever the patch (a root rule of the `SuitePlatform` sees the whole status); whoever
     can change the CRD itself (the cluster admin, an OLM downgrade) can lift the rule. The break-glass for a broken certificate
     (`identity.md`) never edits it. **Trusted inputs.** The evidence can be forged by whoever can write Keycloak resources in the namespace
     of the platform (an annotation, or a server-side apply under the name of the field manager of the operator): they are trusted with the
     resource itself, and it is deliberate. **The residual** (review of lsn-security, SF5 and SF-E): the object can be deleted and made
     again. The platform has a finalizer, which keeps it while Suites exist, so this needs no Suite left, or the finalizer removed by hand,
     which the editor role may do. The Keycloak that it owned is then removed by garbage collection, and a new platform starts with HTTP open
     and no status; a create cannot carry a status. That is a new installation, not a way back, but a platform that is made again under the
     same name is a way to reopen HTTP, and the operator does not prevent it.
     **The other residuals of a restore** (review of lsn-security, rounds 3 and 4), none of which reopens the HTTP port of a Keycloak
     that was closed:
     - A restore that strips the status of the platform **and** of its Suites while the probe of the Route fails: the Suites have no
       status and write the HTTP URL again, without the CA, until HTTPS is proven again (the platform finds `https` again from the Suites
       that say it, and `httpsOnly` from the Keycloak resource that it closed, but a Suite that has lost its own status has nothing to
       hold). A Suite could use its own oidc Secret as evidence; it is not done in `v0.11`. The HTTP port is not closed during that time.
     - **A status lost while HTTP is still open**, the platform not detected as OpenShift (`spec.platform`), and no Suite that says
       `https`: the operator applies Keycloak without the certificate again, and its Admin client goes to the HTTP URL. This needs two
       acts of the cluster admin at once; it is the exposure that `v0.11` starts from while the HTTP port is open, not a downgrade of what
       was reached. Do not restore a platform without its status while it is not detected as OpenShift. Evidence that survives it (a
       second annotation, put on the Keycloak resource by the apply that follows a recorded `https`; the certificate is not evidence,
       since the operator sets it while it only tries HTTPS) is an item of WP-0013.
     - **A switch to an external Keycloak** (`spec.identity.keycloak.managed: false`): the Suites follow the URL of the external Keycloak,
       which may be HTTP, and the `ca.crt` of the oidc Secrets is dropped; a Suite that says `https` no longer waits for a transport that
       a platform that is not managed does not record. It is an act of the cluster admin.
     - **A Suite that is made while the platform records `https`** (review swarm, C4 and S-7): its status, with `IdentityReady`, is written at
       the end of its first pass, and a Suite that has none counts as new and blocks nothing. If its first pass wrote oidc Secrets with the HTTP
       URL before the platform recorded `https`, and the platform closes the port before the pass ends, its apps get a closed port until its next
       pass rewrites the Secrets (the platform wakes it) and they roll. A short outage, no credential in clear, nothing reopened. A "pending"
       marker persisted before the first Secret is an item of WP-0013 for `v0.12`.
     - **The proof of the Route is the proof of our Route, not of the host.** The operator reads the Route of the platform back (re-encrypt,
       the CA that it applied, admitted for the host) before it believes the probe, so a Route of another namespace that claimed the host cannot
       forge it. With `routeAdmission.namespaceOwnership: InterNamespaceAllowed`, a Route of a tenant for the same host and a more specific path
       can still answer the probe path while ours is admitted: availability only, in the class of the host claims that existed before this
       change (WP-0013).
     - **`KeycloakOverHTTP` measures the pods.** It goes only when the `Ready` condition of the Keycloak resource is the one of its current
       generation (`observedGeneration`), not when the apply that closes the port was accepted, **and** when the StatefulSet that the
       Keycloak operator runs for it, owned by that resource (its UID: RHBK does not set the controller flag, read on the lab), has
       rolled out pods with HTTP off (`KC_HTTP_ENABLED` is `false` in its
       template, its status of its generation, every replica updated, ready and available, one revision). On the `v0.11.0-rc.1` gate the
       condition went 20 to 30 s early: the probable cause, consistent with the watcher log and not verified, is a `Ready` that the
       Keycloak operator reported for the new generation before its StatefulSet rolled. A `Ready` that names no generation, a
       StatefulSet that cannot be read, that the resource does not own or that another object controls: the condition stays, and
       says why. It relies on RHBK giving `http-enabled` as `KC_HTTP_ENABLED` to the Keycloak container.
     - **"Never reopened" is true of this operator.** A downgrade of the operator binary to `v0.10` applies `httpEnabled: true` again.
     - A restore that brings the Keycloak resource back **with its old `ownerReference`** (a UID that no longer exists): the apply of the
       operator is refused, the platform is in error and waits (fail closed), and the garbage collector may delete the resource first.
       Strip the `ownerReferences` of the resources when you restore, or restore the `SuitePlatform` first.
     - A `SuitePlatform` that is deleted with its status lost, while Suites that run on HTTPS are left: the Suites do not delete their
       realm while the platform does not say that HTTPS is recorded (a Warning event says so), and the platform waits for its Suites.
       Neither moves until a finalizer is removed by hand: do not delete a `SuitePlatform` to repair it (`identity.md`).
   - **No downgrade, ever** (lsn-security). Once `https` is recorded, a TLS failure is an error that is reported, never a
     fallback to HTTP. Test: the certificate is broken after the switch. The operator reports it, keeps HTTPS and never uses HTTP.
   - **The closure is recorded once, then nothing is recomputed** (review of D1-os, M1). Before it, only the Suites that may still
     use the HTTP URL keep the port open: a Suite whose status says `http`, and a Suite whose status says nothing about the
     transport while it has the condition `IdentityReady`, since an operator before v0.11 reconciled it and its oidc Secrets hold the
     HTTP URL. A Suite that has no `IdentityReady` yet is new and writes HTTPS from its first pass: it blocks nothing. A Suite of v0.11
     has `IdentityReady` before it has a transport only until the first pass that reaches Keycloak ends, so it blocks, at worst, for
     that time, and only before the closure. When no Suite blocks, the operator **writes `httpsOnly` in the status, confirms that the
     write was made, and only then applies the Keycloak resource without HTTP**; if the write fails, Keycloak is left as it is. After
     that nothing blocks and nothing reopens: a Suite that comes later, or one that never reports, changes nothing.
   - **A Suite that does not move blocks the closure with no time limit**, which is safer than breaking its apps. It is visible: the
     condition `HTTPCloseBlocked` (a warning, `IdentityReady` stays `True`) names the Suites, five at most and then "and N more",
     and the user guide says what to do (fix the Suite, or delete it). There is no force switch in v0.11.
     **This is a residual, and it is cross-tenant** (review of lsn-security, S5): a tenant that keeps one app of its Suite from being
     `Available` (a value that does not roll out, a pod that it keeps failing) keeps the HTTP port of the Keycloak of the whole platform
     open, with `KeycloakOverHTTP`, and would hold the real ProConnect provider back for everyone. Deleting the Suite unblocks; withdrawing
     its enrolment does not. **Decided by the user on 2026-12-18 (reported by lsn-main): this is a documented residual of `v0.11`, with no
     override.** Who can hold it: any team that has a Suite on this platform. What it costs: the HTTP port of Keycloak stays open, the
     condition `KeycloakOverHTTP` stays, and the real ProConnect provider is not connected (point 8). What the admin does: the condition
     `HTTPCloseBlocked` names the Suite; the admin deletes it, or has the team fix it. An override that the cluster admin writes in the
     `SuitePlatform` is the first item of `v0.12` (WP-0013): it names the Suites exactly (`namespace/name`, a bounded list, no pattern),
     is recorded in the status and is one-way, shows as an event and a condition, and gives the excluded Suite a condition that says that
     its HTTP URL will stop working; a test must show that a team cannot set or clear it.
   - **A Suite says `https` only when its apps run with the Secret that holds the URL and the CA** (review of D1-os, M2), not when
     the Secrets are written: every enabled app that signs in is `Available` (its Deployments and StatefulSets are rolled out with all
     their pods of the new revision, available, and no old pod left), observed at its generation, and its status
     `oidcSecretVersion`, the version of the oidc Secret that its last render read, is the version that the Suite wrote. An app that
     does not exist yet runs nothing that holds the old URL. A write to the Secret that changes no data (a label, a GitOps tool) moves
     the version and rolls no pod, since the hash of the connections is of the data, and the app records the new version at its next
     pass, so that the gate cannot stay stuck. Once a Suite says `https` it does not go back. The apps that the operator cannot see
     (a hand-installed app that uses a client of `extraClients`) are not in the gate: they must be moved before the closure.
   - A Suite that waits for OpenShift to inject the CA bundle keeps its clients in step and looks again in 10 seconds, and leaves its
     Secrets as they are.
8. **ProConnect needs a Keycloak that is reached over HTTPS only** (the rule of the user, 2026-12-13): the real ProConnect
   identity provider is not added to the realm of a managed Keycloak whose transport is not `httpsOnly`, that is, whose HTTP port is
   still open or whose transport is not known. The condition `KeycloakOverHTTP` stays until the port is closed, and says why. The fake identity provider of the e2e tests is not concerned. An external Keycloak is the customer's.
9. **Off OpenShift.** Nothing changes in `v0.11`: the Kubernetes path keeps HTTP behind the ingress, and says so (a Warning
   condition `KeycloakOverHTTP`, whose text names D1-k8s). D1-k8s uses the same Service and settings, with a cert-manager
   `Certificate` for the Service instead of the annotation.

### Open points

- **The trusted addresses.** Decided in point 4. To be checked on the lab, with both router modes: the addresses that the operator
  reads must be those that the router uses, and the management port must serve only HTTPS once `httpEnabled` is off.
- **The injected bundle.** It exists only when the Cluster Network Operator is present, which is always the case on
  OpenShift, but it must be checked that it holds the system roots on a cluster with a proxy.
- **NetworkPolicy (ADR-0019).** 8443 is open from the router namespace, the operator namespace and the enrolled `Suite`
  namespaces only; the management port only from `openshift-monitoring` and `openshift-user-workload-monitoring` (the service monitor of the Red Hat build of Keycloak is enabled by default, and the probes of the kubelet need no rule); 8080 is closed. Checked
  with the policy that the Keycloak operator writes.
- **Probes and plain HTTP.** With `httpEnabled` off the Keycloak operator probes the management port over HTTPS; this is its
  default, to be seen in the lab. No plain-HTTP listener may be left, management included: the e2e and the gate on the SNO
  probe plain HTTP on 8080 and on the management port and expect a refusal.

## Consequences

- Good: tokens and the client secret of the Admin API are encrypted inside the cluster; Keycloak believes the forwarded client
  address only from the routers (on the host network, the nodes only; with routers in pods the pod network is trusted too, and a pod
  of the cluster can forge `X-Forwarded-For`: the client address in the logs is not proof against it, the URLs and the issuer do not
  depend on it); ProConnect cannot be connected on a clear-text Keycloak.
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
- Bad: a Suite that does not move keeps the HTTP port open, with no time limit, until it is fixed or deleted (`HTTPCloseBlocked`).
- Break-glass, if the certificate is broken after the switch: the user guide ([identity](../user-guide/identity.md)) says what to do. HTTP never
  comes back.
- Follow-up: the code (a task of WP-0013 D1-os), D1-k8s in `v0.12`, an entry in the user guide (`identity.md`) and in the
  upgrade notes, and the release gate on the SNO.
