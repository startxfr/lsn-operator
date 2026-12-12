# WP-0011: v0.9: Messages mail and scanner resilience

- Status: in progress
- Owner: Christophe Larue
- Created: 2026-12-11 · Updated: 2026-12-12
- Target: `v0.9` (Fri 2027-01-22), shipped in `v0.10.0-rc.1` and then `v0.10`, lsn-startx-context
  [WP-0010](https://github.com/startxfr/lsn-startx-context/blob/main/docs/wp/WP-0010-release-roadmap.md)
- Related: [WP-0005](WP-0005-wave-1-apps.md) (done; these tasks come from it),
  [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md),
  [ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md),
  lsn-startx-context WP-0006 (chart Messages; two tasks come from it) and ADR-0025 (Docs keeps
  a file without a verdict)

## Objective

A `Suite` receives and sends the mail of Messages (inbound through the platform
LoadBalancer, outbound through a relay), and its file scanner survives an outage without
losing or blocking files for good.

## Scope

- In: Messages inbound (`pymta`, `mpa`) and outbound mail, the LoadBalancer and its check, the
  relay, `technicalDomain`; the scanner availability and the re-scans of ADR-0020; their
  e2e on kind and the `v0.9` gate on the SNO.
- Out: an upstream change of django-lasuite (ADR-0020, ADR-0022 of lsn-startx-context); the
  ClamAV volume (operator [WP-0010](WP-0010-hardening-before-v1.md), `v0.12`).

## Tasks

### Messages mail

- [x] `v0.9` (moved from `v0.7`: `pymta` is off until inbound mail): Messages: restart `pymta` when its TLS certificate is renewed. The chart
      does it with a `lookup` of the certificate Secret, which is empty when the operator
      renders the chart without cluster access; the operator must set the rollout
      annotation itself (a hash of the Secret) or rely on a reloader. Reported by
      lsn-assist on 2026-12-09.
      (moved from WP-0005, 2026-12-11)      In `devel`: `543e1c1` (the operator hashes `tls.crt` of the `pymta.tls.existingSecret` Secret, puts the hash on the pods and watches the Secret; envtest `messages_inbound_test.go`).

- [x] `v0.9`: Messages: LoadBalancer Service from the platform settings, `externalTrafficPolicy: Local`, relay Secret, `config.technicalDomain`.
      With the NetworkPolicies of [ADR-0019](../adr/ADR-0019-networkpolicies-of-a-suite.md),
      a LoadBalancer Service is not behind a Route, so the default deny drops the inbound
      SMTP: add a `<suite>-loadbalancer-<service>` policy that lets every source in on the
      ports of the LoadBalancer Services of the Suite (lsn-main, 2026-12-10).
      (moved from WP-0005, 2026-12-11)      In `devel`: `543e1c1`, then the narrower policy of the security fixes `814f1a6`, `999cef2`, `c6cf9fe`, `54e40ec` (only the inbound SMTP Service of the `Suite`, selecting `pymta`, the port the chart names); relay with a TLS check by default `6a98f3a`.

- [x] `v0.9` (moved from [WP-0003](WP-0003-infrastructure-components.md) on 2026-12-10):
      the LoadBalancer check, with the LoadBalancer Service of Messages, the only one that
      needs it, by the address that the Service gets, which is the only reliable signal
      (no API tells that a cluster has a LoadBalancer implementation).
      (moved from WP-0005, 2026-12-11)      In `devel`: `543e1c1` (`status.inbound.address`; `Progressing` until the Service has an address, never `Degraded`).

- [x] e2e on kind of Messages mail, the kind half of the end-to-end test of
      lsn-startx-context WP-0006: outbound mail and rspamd (`mpa`), with inbound mail.
      Not in the `v0.7` S6 e2e, which covers the Messages sign-in only: `pymta` and `mpa`
      are off until `v0.9` (lsn-operator, 2026-12-10).
      Merged with the WP-0006 task "End-to-end test on kind and on SNO. Target: the kind half
      (outbound mail, rspamd) in `v0.9`, with inbound mail (moved from `v0.7` on 2026-12-10:
      the `v0.7` e2e covers the Messages sign-in only, `pymta` and `mpa` are off until
      `v0.9`)". Its criteria: SNO, the four done criteria of WP-0006 are shown; kind, login,
      inbound mail, search and imports are shown, and outbound mail and rspamd too. The lab
      user needs a mailbox to get past "No access" (made by hand); the chart does not create
      one.
      (moved from WP-0005 and lsn-startx-context WP-0006, 2026-12-11)      In `devel`: `579e04b`, green in the CI e2e (inbound through `pymta` and `rspamd` to a mailbox, outbound through a relay with credentials). The SNO half is the next task and the gate.

- [ ] Inbound mail on the real port 25 from outside (proven on port 8025 only). Target:
      `v0.9` (moved from `v0.8`, replan of 2026-12-10), with the platform LoadBalancer for
      inbound mail.
      (moved from lsn-startx-context WP-0006, 2026-12-11)

### Scanner resilience (ADR-0020)

- [x] `v0.9`: scanner availability ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)):
      the PodDisruptionBudgets of the scanner API and worker on, two worker replicas by
      default, and the ClamAV replicas as a size setting of the `FileScanner` (default 1);
      the ClamAV Deployment never recreated.
      (moved from WP-0005, 2026-12-11)      In `devel`: `d9664ff`, `9efe24c` (ADR-0020).

- [x] `v0.9`: a documented re-scan of the Drive items left `SUSPICIOUS` by a scanner outage
      (error 9100 or 5000), as a Job if it stays simple ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)).
      (moved from WP-0005, 2026-12-11)      In `devel`: `1e688c5` (a CronJob every 20 minutes), `9ed6053` (user guide), e2e `01f05cd` on `2027.1.0-alpha.11`.

- [x] `v0.9`: run `rescan_unknown_attachments` every 15 to 30 minutes, as a CronJob of the Docs
      chart (lsn-docs fork) or a Job of the operator, with the Drive re-scan next to it
      ([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)).
      (moved from WP-0005, 2026-12-11)      In `devel`: `c2fab9a` (the operator runs it every 20 minutes, ADR-0020), release `d444d06`, e2e `993109a` on `2027.1.0-alpha.10`.

- [x] `v0.9`: the user guide (file scanning) says what a user sees after a scanner outage:
      Docs shows "Analyzing the file" until the re-scan, and Drive items stay suspicious until
      theirs.
      (moved from WP-0005, 2026-12-11)      In `devel`: `9ed6053` (`docs/user-guide/file-scanning.md`).


### Gate

- [ ] `v0.9` gate: a scanner outage test (the F7 of the `v0.8` gate, never run): stop the
      scanner through the `Suite` values (the operator reverts a manual scale), once shorter
      and once longer than the retries (about 2.5 min), and check that a Drive item ends ready
      or suspicious then ready after the re-scan, and that a Docs attachment is kept
      ("Analyzing the file") then ready after `rescan_unknown_attachments`. Not proven on a
      cluster yet: the Docs patch has only its own tests (lsn-assist, 2026-12-11).
      (moved from WP-0005, 2026-12-11)

## Decisions

- The `v0.9` scope ships in `v0.10` (user decision, 2026-12-12): `v0.9.0-rc.1` is the only `v0.9` tag and there
  is no `v0.9.0`, since `main` had moved on with the work of [WP-0007](WP-0007-suite-upgrades.md). The lab gate
  of `v0.9` runs once, on `v0.10.0-rc.1`, with the items of `v0.10`.
- Outbound relay of the lab: Amazon SES, confirmed by the user 2026-12-11. The operator stays
  generic (host, port, a Secret with `username` and `password`). The user's endpoint is an SES
  Mail Manager ingress point (AUTH, 587), whose rule sends through SES with the failure policy
  `DROP`: a failed send is silent, so the gate checks SES itself, not only the SMTP answer. A
  relay with credentials gets `smtp.tlsSecurityLevel: secure` by default.
- Inbound on the lab: a Network Load Balancer with an Elastic IP (tag `lsn-mail-aio-mx`), the MX
  record pointing to a host with an A record; the user owns the DNS and the SES account.
- Releases: `2027.1.0-alpha.10` (Docs capability), then `2027.1.0-alpha.11` (Docs and Drive,
  `drive-backend:1.2.0-startx.4`), the user's choice of 2026-12-11.

## Done criteria

- On the SNO lab, a message sent from outside on port 25 reaches a mailbox of a `Suite`,
  and a message sent from Messages leaves through the relay, signed.
- On kind, the e2e shows inbound and outbound mail and rspamd.
- At the `v0.9` gate, a scanner outage shorter and longer than the retries leaves no file
  lost and none blocked after the scheduled re-scans.

## Upstream contribution

None directly: the Messages chart changes go through lsn-startx-context WP-0006, and the
django-lasuite requeue is an upstream proposal (ADR-0020).
