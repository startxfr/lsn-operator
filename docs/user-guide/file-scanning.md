# File scanning

How a `Suite` checks the files that people upload to Docs and Drive, what it needs, and what to do when
it does not work.

> Status, `v0.8`: released in `v0.8.0`, proven on kind and on the OpenShift lab (the `v0.8` gate). Decisions:
> [ADR-0018](../adr/ADR-0018-filescanner-in-a-suite.md).

## What it does

A `Suite` can run a **file scanner**: an API in front of the ClamAV antivirus, from the project
[`suitenumerique/file-scanner`](https://github.com/suitenumerique/file-scanner). When it does:

1. A person uploads a file to Docs or Drive. The file goes to the bucket as before.
2. The app asks the scanner to check it. It sends the **address of the file** (a presigned URL), not the file.
3. The scanner downloads the file, scans it, and sends the **verdict** back to the app.
4. The app lets the file through, or refuses it. The EICAR test file is refused.

It covers the uploads of **Docs and Drive** only: the attachments of Messages are not scanned
([What it does not do](#what-it-does-not-do)).

The scanner has **no public host** and no Route or Ingress. Docs and Drive reach it inside the cluster, by
its Service.

## Without it, nothing is checked

> **The Dummy backend reports every file as safe.** Docs and Drive use it until the scanner is running,
> and when you do not enable the scanner. A file with a virus is accepted like any other. This is a
> security gap, not a neutral default: enable the scanner on any `Suite` that takes uploads from people
> you do not fully trust.

The operator never switches an app to the scanner before it is `Available`, so that uploads do not fail while it starts
([When the apps switch](#when-the-apps-switch)).

## Turn it on

Enable the app `fileScanner` in the `Suite`, next to Docs, Drive or both, on a suite release that has the
scanner (`2027.1.0-alpha.8` or later: the scanner of `2027.1.0-alpha.6` does not start, and `2027.1.0-alpha.7` reports a file
over a clamd limit as clean, see [Size and time limits](#size-and-time-limits)).
A `Suite` with the scanner alone, or with apps that do not send files to it, serves nobody: the scanner is made (from `v0.11.1`;
`v0.11.0` waited for an identity that such a `Suite` never has), then stops with `Degraded`, reason `InvalidSpec`,
*the apps Secret lists no issuer keys: every request would be refused*, until Docs or Drive is enabled:

```yaml
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata:
  name: acme
  namespace: tenant-acme
spec:
  version: "2027.1.0-alpha.15"
  # ...
  apps:
    docs:
      enabled: true
    drive:
      enabled: true
    fileScanner:
      enabled: true
```

The scanner is **one per `Suite`**, in its namespace. It scans the uploads of the `Suite`'s own Docs and Drive. With neither
Docs nor Drive enabled, the scanner has no application to serve and the `FileScanner` reports `Degraded`
([below](#when-something-stops-working)).

What it needs on the cluster:

| Need | Detail |
|---|---|
| Memory | About 3 GiB of memory requests for one scanner (ClamAV 2 GiB, limited to **4 GiB**; the worker 512 MiB; the two API pods 256 MiB each). The STARTX single-node lab has room for two `Suite`s with a scanner. |
| Architecture | The ClamAV image is **`amd64` only**. On a cluster of another architecture, the scanner does not start. |
| Valkey | Its queue is the **durable Valkey** of the `Suite`, which the `Suite` already runs. The scanner uses database index 4 there. The bundled Redis of the chart is off. |
| Network | The ClamAV pod downloads its virus signatures with `freshclam`: **outbound HTTPS** to the ClamAV mirrors ([Signatures](#signatures)). |
| Bucket | The scanner must reach the S3 host that the apps use for presigned URLs. The `Suite` lists that host for it. |

## What the Suite creates

| Object | Name | What it is |
|---|---|---|
| `FileScanner` resource | `filescanner` | The scanner, deployed from the chart of the suite release, like the other apps ([deploying apps](deploying-apps.md#created-by-a-suite)). No hostname. Its Service is `filescanner`, port 80. |
| Secret | `<suite>-filescanner-keys` | The **private keys**, generated once ([Keys](#keys)). |
| Secret | `<suite>-filescanner-apps` | What the scanner reads: its signing key, the public keys of the apps that may call it, and the hosts it may fetch from and call back. |
| Secret | `<suite>-filescanner-durable-cache` | The URL of its queue in the durable Valkey. |
| Secret | `<suite>-docs-apps`, `<suite>-drive-apps` | What switches an app to the scanner: `fileScannerURL`, `fileScannerIssuer`, `fileScannerPrivateKey`, `fileScannerWebhookURL` ([connections](connections.md#keys)). Written only [once the scanner is `Available`](#when-the-apps-switch). |

The scanner is an app of the `Suite` like the others: it counts in `AppsReady`, and the `Suite` is `Available` only when it is.

## When the apps switch

1. The `Suite` creates the keys Secret, the scanner's Secrets and the `FileScanner`.
2. The scanner starts. Docs and Drive **keep the Dummy backend** meanwhile.
3. When the `FileScanner` is `Available` for its current spec, the `Suite` writes, at its next reconcile (within about 30 s), `<suite>-docs-apps` and
   `<suite>-drive-apps`. The charts switch the apps to the file scanner backend, and their pods roll.
4. **It never flaps back.** An app that switched keeps its Secret as long as the scanner is enabled: when the scanner
   restarts or rolls, the apps do not fall back to the Dummy backend. Uploads wait for it instead
   ([The scanner is down](#when-something-stops-working)).

**Docs and Drive roll once or twice** when you first enable the scanner: they switch when it is `Available`. When
the scanner is `Available` before an upgrade of the app ends (its pre-phase Jobs), the new version and the switch come
in one roll; otherwise the pods roll a second time when they switch. Both are expected, not a fault.

To disable the scanner, set `enabled: false` ([Turn it off](#turn-it-off)).

## How the verdict comes back

- **App to scanner.** The app signs each request with its private key (Ed25519, a token bound to the request).
  The scanner knows only the **public** keys of the apps. No secret is shared.
- **Scanner to app.** The scanner signs the verdict with its own key and posts it to the **internal Service of the app backend**
  (`http://<app>-backend.<namespace>.svc`), in the same namespace. The app checks the signature against the public
  key that the scanner publishes. The call is plain HTTP, which is why it is signed, and **only that path is exempt from the
  HTTPS redirect** of the app (`api/v1.0/webhooks/malware/`, set by the charts when the scanner is on).
- **The file.** The scanner downloads it from the bucket by the presigned URL. Its allow-lists hold the S3 host of the
  `Suite` and the backend Services of the apps, nothing else.

## Keys

The keys are generated **once**, by the operator, in `<suite>-filescanner-keys`:

| Key | What |
|---|---|
| `docs.privateKey`, `drive.privateKey` | The Ed25519 seed of each app, base64url. One per app that is enabled. |
| `signingKey`, `signingKid` | The seed with which the scanner signs its verdicts, and its key ID. |

- **They are never rotated silently.** A key that is missing is generated; one that exists is kept, also across upgrades
  of the operator and of the suite release.
- The `Suite` owns the Secret and it **stays when you disable the scanner**. Disabling and enabling the scanner again
  **reuses the old keys**: to get new ones, delete the Secret by hand.
- **To rotate every key**, delete `<suite>-filescanner-keys`: the operator generates **all of them again** at the next
  reconcile, and the pods of the scanner and of the apps **roll**. There is no way to rotate one key alone.
- Enabling Docs or Drive later adds its key; the other keys do not change.

## Size and placement

The chart has three components that take a placement: `app` (the API), `worker` and `clamav`. Set them like those of the other
apps, in `spec.apps.fileScanner.components` and `spec.apps.fileScanner.placement`
([tuning](deploying-apps.md#tuning)). Put `clamav` on an `amd64` node with room for its 2 GiB request.

From `v0.9`, the operator sets these defaults, so that a file is not lost when one scanner pod stops
([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)). The values of the scanner, in
`spec.apps.fileScanner.values`, win over each of them:

| Value | Default | Why |
|---|---|---|
| `worker.replicaCount` | `2` | a roll or a drained node leaves one worker consuming the queue |
| `clamav.replicaCount` | `1` | the size of the scanner: each ClamAV replica requests about 2 GiB of memory |
| `clamav.persistence.enabled` | `false` | the signatures go to an emptyDir, seeded from the image, so ClamAV rolls (the old clamd answers until the new one does) instead of being recreated |
| `app.podDisruptionBudget.enabled`, `worker.podDisruptionBudget.enabled` | `true`, except on a single-node OpenShift | a node drain never stops both pods of the API or of the worker at once |

On OpenShift, the operator reads the control plane topology of `Infrastructure/cluster`. When it is `SingleReplica`
(single-node OpenShift), it leaves both PodDisruptionBudgets off: on one node a drain stops every pod anyway, and a
budget would only stall it, the drains of the machine-config updates included. The `FileScanner` gets the event
`DisruptionBudgetsOff` when this happens. Plain Kubernetes gives no such signal: on a single-node Kubernetes cluster, turn
them off yourself:

```yaml
spec:
  apps:
    fileScanner:
      values:
        app:
          podDisruptionBudget:
            enabled: false
        worker:
          podDisruptionBudget:
            enabled: false
```

The same keys set to `true` turn them on in a single-node OpenShift. A budget keeps one pod up (`minAvailable: 1`): with
one replica of the API (`app.replicaCount: 1`) or of the worker (`worker.replicaCount: 1`) and its budget on, no drain
can evict that pod, so every drain of its node stalls, on a multi-node cluster too. Keep two replicas, or turn that
budget off. A second ClamAV replica needs the emptyDir or a
`ReadWriteMany` signature volume: the chart refuses a `ReadWriteOnce` one, and with any persistent volume of its own it
recreates ClamAV at each roll, which stops the scans.

## Size and time limits

clamd scans at most 2147483645 bytes per file, and stops a scan after `MaxScanTime` (270 s in chart `0.6.0-startx.4`). It
runs with `AlertExceedsMax`: a file that hits a limit (size, time, archive depth, number of files, compression ratio) is
reported **partial, never clean**. Drive marks the item suspicious and Docs removes the attachment, so a very large or deeply
nested archive may be refused although it holds no malware. That is the intended behaviour: a file that was not fully
scanned is not trusted.

To accept bigger or slower files, raise the limits and the timeouts together in the values of the scanner: `MaxScanTime`
must stay under `CLAMAV_TIMEOUT` (300 s), and the download time plus `CLAMAV_TIMEOUT` under `WORKER_SCAN_TIME_LIMIT`
(600 s). Never turn `AlertExceedsMax` off: files over a limit would be reported clean.

## After a scanner outage

The apps send a file to the scanner and wait for its verdict. When the scanner cannot be reached, they retry the
submission for about 2.5 minutes, and the scanner retries a scan it has accepted for about 1 minute. A restart of one
scanner pod (30 to 40 s) or a roll fits in these retries, and from `v0.9` two workers and the PodDisruptionBudgets keep
one pod up during a drain of a multi-node cluster ([Size and placement](#size-and-placement)). A longer outage, such
as a drain or reboot of a single-node cluster or a crash loop, leaves the files uploaded meanwhile **without a
verdict**. What the users see then:

| App | What the user sees | Until |
|---|---|---|
| Docs, suite release `2027.1.0-alpha.9` or later | the attachment stays in its document, shown as **"Analyzing the file"**; it cannot be opened or downloaded | the re-scan gives a verdict: the file opens when it is clean |
| Docs, earlier releases | the attachment **disappears** from its document, and its file is deleted | never: upload it again |
| Drive | the item is marked **suspicious**: only the user who uploaded it still sees it, and it is hidden from everyone else in the folder | the re-scan gives a verdict: the item turns ready when it is clean, and visible again to all who have access |

Nothing is lost, and a file without a verdict is not given to the other users. A file that the scanner
found infected, or could not fully scan (too large, too deep an archive), keeps its state: the re-scans never pick
it.

## Re-scan after an outage

From `v0.9`, when the suite release declares the capability `malware-rescan` for an app
([releases](../../releases/README.md)), and the app uses the file scanner, the operator runs
the re-scan command of the app every 20 minutes in the CronJob `<app>-malware-rescan`
([ADR-0020](../adr/ADR-0020-scanner-availability-and-recovery.md)). The files that the scanner
left without a verdict are analysed again, and turn ready when clean:

| App | Command | Files |
|---|---|---|
| Docs | `python manage.py rescan_unknown_attachments` | the attachments shown as "Analyzing the file" |
| Drive | `python manage.py rescan_suspicious_items` | the items left suspicious with the error 9100 (scanner unreachable) or 5000 (scan failed), from the suite release that declares the capability for Drive |

A clean file is ready again at most about 20 minutes after the scanner is back, plus the time of the scan. Without
the capability in the suite release, or with an operator older than `v0.9`, there is no schedule: run the command by
hand, or for Drive use the action *trigger file analysis* of its admin on the items.

The pod runs the backend image with its settings and Secrets, never its volumes, and one run at a time
(`concurrencyPolicy: Forbid`); a run that has not ended after 15 minutes is stopped. The last successful run
and the last three failed ones are kept for a day. To see what a run would do without submitting anything:

```sh
kubectl -n <namespace> exec deploy/<app>-backend -- python manage.py rescan_unknown_attachments --dry-run
```

The CronJob is removed when the file scanner is turned off.

## Signatures

ClamAV needs its virus database.

- **Not kept across restarts.** In `v0.8` the signature database has **no persistent volume**. Chart `0.6.0-startx.4`
  (in suite release `2027.1.0-alpha.8`) starts each pod from the database bundled in the image and fetches only the
  differences; without that, each start would download everything (seen at the `v0.8` gate: only the daily diff is fetched). A persistent volume comes in
  `v0.12` ([operator WP-0010](../wp/WP-0010-hardening-before-v1.md)).
- **Outbound HTTPS is a prerequisite.** `freshclam` reaches the ClamAV mirrors. On a cluster without that access (air-gapped,
  or behind a proxy), use an internal mirror and set it through the values of the scanner. A mirror is the
  administrator's work, not the operator's.

## Check that it works

```sh
kubectl -n <namespace> get filescanner filescanner
kubectl -n <namespace> get pods -o name | grep filescanner
```

An app is on the scanner when its apps Secret holds the URL:

```sh
kubectl -n <namespace> get secret <suite>-docs-apps -o jsonpath='{.data.fileScannerURL}' | base64 -d
# http://filescanner.<namespace>.svc
```

If the Secret does not exist, or has no `fileScannerURL`, the app is still on the Dummy backend.

**Try the EICAR file.** It is a harmless 68-character test string that every antivirus reports as a virus. Save it as a text file,
and upload it to Drive, then insert it in a Docs document: both refuse it. A normal file goes through. In the apps of the STARTX
forks, a refused file is flagged unsafe in Drive and removed from the document in Docs, and the security log of the backend
names the file. Seen at the `v0.8` gate on OpenShift: EICAR is suspicious in Drive and removed from the Docs document.

## Turn it off

Set `spec.apps.fileScanner.enabled: false` on the `Suite`.

- The `FileScanner` resource goes, with its objects.
- The `Suite` **deletes** `<suite>-filescanner-apps`, `<suite>-docs-apps` and `<suite>-drive-apps`: **Docs and Drive return to the
  Dummy backend, which reports every file as safe.**
- `<suite>-filescanner-keys` stays, and enabling the scanner again **reuses those keys**. For new keys, delete that
  Secret by hand ([Keys](#keys)). The queue Secret `<suite>-filescanner-durable-cache` stays too; it is harmless.

## A scanner on its own

A `FileScanner` can be created without a `Suite`, like the other apps, with the Secrets written by hand.
See [`config/samples/lasuite_v1alpha1_filescanner.yaml`](../../config/samples/lasuite_v1alpha1_filescanner.yaml).
It needs:

| `spec.connections` | Secret keys |
|---|---|
| `durableCache` (or `cache`) | `url`: the Valkey of its queue, with a database index of its own |
| `apps` | `signingKey`, `signingKid`, `issuerKeys` (`docs:<public key>,drive:<public key>`); optional `allowedURLHosts` (the S3 host of the files) and `ssrfAllowedHosts` (the backends that receive the verdicts; an S3 inside the cluster) |

Without either connection, or with no `issuerKeys`, the resource reports `Degraded`. The apps then need their own
`fileScanner*` keys ([connections](connections.md#keys)).

## What it does not do

- **It does not scan Messages.** Only Docs and Drive send their uploads to the scanner.
- **One engine.** ClamAV. The `exav` engine, the ICAP and JCOP backends are out of scope in `v0.8`.
- **One scanner per `Suite`**, not one shared by a platform: each `Suite` pays its memory.

## When something stops working

| Symptom | Look at |
|---|---|
| `FileScanner` is `Degraded`, reason `InvalidSpec`: "the apps Secret lists no issuer keys" | Neither Docs nor Drive is enabled on the `Suite`: the scanner has nobody to serve. Enable one, or disable the scanner. |
| `Degraded`, reason `ConnectionMissing` | A `FileScanner` made by hand lacks `durableCache` or `apps`, or one of the Secret keys. On a `Suite`, the `Suite` writes them: look at its conditions and at its durable Valkey ([infrastructure](infrastructure.md)). |
| The scanner pods do not start, `Pending` | Not enough memory or no `amd64` node for `clamav`. `kubectl -n <namespace> describe pod`. |
| The `clamav` pod crashes, or cannot write | On OpenShift, clamd runs under the random user of `restricted-v2`: the chart of the STARTX fork drops the fixed user IDs; proven at the `v0.8` gate. |
| Drive items stay suspicious, or Docs attachments stay "Analyzing the file", after the scanner was down | The outage was longer than the retries ([After a scanner outage](#after-a-scanner-outage)). With the CronJob `<app>-malware-rescan`, wait up to 20 minutes after the scanner is back, then check its last Job: `kubectl -n <namespace> get jobs -l app.kubernetes.io/component=malware-rescan` and its logs. Without it, re-scan by hand ([Re-scan after an outage](#re-scan-after-an-outage)). With a Docs release before `2027.1.0-alpha.9`, the attachments were deleted: upload them again. |
| An upload stays pending | The scanner is down or cannot download the file. Look at the `worker` pod log, and at the S3 host in `ALLOWED_URL_HOSTS` of the scanner. The analysis CronJobs of Drive resubmit the pending analyses. |
| Every upload is refused or stays unknown | The scanner and the app may not agree on a key (a key changed by hand, or a Secret copied from another `Suite`). The pods log the refused signature; to start again from new keys, delete the keys Secret ([Keys](#keys)). |
| The verdict never reaches the app | The webhook of the app must be reachable from the scanner on `<app>-backend`; check that no NetworkPolicy of yours blocks the namespace ([network policies](network-policies.md)). The scanner has no public port and sits in the namespace of the `Suite`. |
| Signatures are old, or `freshclam` fails | Outbound HTTPS to the ClamAV mirrors is blocked: see [Signatures](#signatures). |
| Docs and Drive roll once or twice when the scanner is first enabled | Expected: they switch from the Dummy backend once the scanner is `Available` ([When the apps switch](#when-the-apps-switch)). |
| Files are not scanned and nothing is wrong | The apps are on the Dummy backend: check the apps Secret ([Check that it works](#check-that-it-works)). |
