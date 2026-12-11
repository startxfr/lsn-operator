# ADR-0020: Scanner availability and recovery

- Status: accepted (2026-12-11, lsn-main; the Docs part is the user's decision, recorded in
  lsn-startx-context ADR-0025)
- Date: 2026-12-11
- Deciders: STARTX La Suite numérique team; lsn-main for the operator part, the user for the
  change of the Docs fork, both relayed by lsn-main
- Related: [ADR-0018](ADR-0018-filescanner-in-a-suite.md),
  [ADR-0010](ADR-0010-environments-and-workload-placement.md),
  [WP-0011](../wp/WP-0011-v0-9-messages-mail-and-scanner-resilience.md) (`v0.9`),
  [WP-0010](../wp/WP-0010-hardening-before-v1.md) (the ClamAV volume),
  lsn-startx-context ADR-0022 (django-lasuite fork as a last resort) and ADR-0025 (Docs
  keeps a file without a verdict)

## Context and problem

The `v0.8` gate showed that a scanner outage is not waited out. The line numbers are those
of the STARTX forks on 2026-12-11.

- The apps submit a file to the scanner with a Celery task that retries network errors and
  the answers 5xx, 408 and 429 every 30 s, five times. It then fails the analysis with the
  code 9100 (lsn-django-lasuite `tasks/filescanner.py:10`, `:15-16`, `:26-33`;
  `backends/filescanner.py:35`, `:232`): about 2.5 minutes in all.
- A failed analysis is set to `FAILED` and reported as `UNKNOWN` (`backends/base.py:147`,
  `:157`). Nothing resubmits it: the 5-minute `check_analysis_pending` only launches the
  `PENDING` records (`commands/check_analysis_pending.py:18`, `backends/base.py:90`,
  `:103`), and `reschedule_processing_analysis` only the `PROCESSING` ones
  (`commands/reschedule_processing_analysis.py:22-23`).
- Once it has accepted a file, the scanner retries the scan twice, 30 s apart
  (lsn-file-scanner `src/tasks.py:33`, `:308`), then sends an error verdict that the app
  reads as `UNKNOWN` with the code 5000.
- Drive turns any `UNKNOWN` other than 413 into `SUSPICIOUS` (lsn-drive
  `core/malware_detection.py:52-66`, `:88`). A later clean verdict makes the item ready
  again (`:46-50`), and its Django admin can re-analyse items (`core/admin.py:709-716`).
- Docs removes from its document every attachment that is not clean, `UNKNOWN` included,
  and deletes the file from the storage (lsn-docs `core/malware_detection.py:57-63`): no
  re-scan can bring it back.
- In the chart (`0.6.0-startx.4`), ClamAV runs one replica. With persistence off, as in
  `v0.8`, its Deployment rolls (the old clamd serves until the new one answers
  `clamdscan --ping`); with persistence on, it is recreated, so every roll is an outage
  (`templates/clamav.yaml:66-72`, `:123-125`). The PodDisruptionBudgets of the API and the
  worker exist and are off (`values.yaml:142-144`, `:210-212`); the worker runs one replica.

A fresh clamd answers in 30 to 40 s on the lab, inside the retries. A node drain or reboot
(every outage on a single node), a crash loop or a long signature outage is not: the files
uploaded meanwhile end suspicious in Drive and deleted in Docs. The outcome is fail-closed,
which is safe, but nothing recovers the files.

## Considered options

1. Make the scanner more available from the operator, and nothing else.
2. Add an administrator re-scan of the affected Drive items.
3. Change the apps: Docs keeps a file without a verdict (lsn-docs fork), or django-lasuite
   puts a failed submission back in the queue (lsn-django-lasuite fork).
4. A combination: 1 and 2 in the operator, the Docs change in its fork, and the
   django-lasuite change proposed upstream only.

## Decision

Chosen option 4. No operator option can save a Docs file, which is deleted at the first
`UNKNOWN`, so the Docs fork must change. The django-lasuite requeue would fix both apps at
the root, but it means rebuilding every app image (lsn-startx-context ADR-0022): the
availability of option 1 and the re-scan of option 2 make it unnecessary for us.

For `v0.9`:

- **Availability (operator).** The `Suite` renders the file scanner with the
  PodDisruptionBudgets of the API and the worker on, and two worker replicas by default.
  The ClamAV replicas become a size setting of the `FileScanner`, 1 by default (each one
  requests about 2 GiB). The ClamAV Deployment always rolls, never recreates: a persistent
  signature volume is used only if it is `ReadWriteMany`; otherwise the emptyDir seeded
  from the image stays.
  *Implementation (lsn-main, 2026-12-11):* these are operator defaults, under the values of
  the release and of the user, which win in both directions: `worker.replicaCount` 2,
  `clamav.replicaCount` 1 (the size setting is this documented value; a typed sizing API
  belongs to [WP-0010](../wp/WP-0010-hardening-before-v1.md)), `clamav.persistence.enabled`
  false, and the two budgets on. On OpenShift, when `Infrastructure/cluster` reports the
  control plane topology `SingleReplica`, the budgets are off: on one node they would stall
  every drain, the machine-config ones included, and a drain there is a full outage anyway.
  A failed read of the topology means multi-node, and the first answer is kept. Chart
  `0.6.0-startx.4` recreates ClamAV with any persistent volume, `ReadWriteMany` included:
  the volume item of WP-0010 needs a chart change for it to roll.
- **Re-scan (Drive).** A documented procedure, as a Job if it stays simple, re-analyses the
  Drive items that are `SUSPICIOUS` with the error 9100 or 5000, through the analysis entry
  point of the admin action. A clean verdict makes them ready.
- **Docs (fork).** On `UNKNOWN`, Docs keeps the file hidden or pending instead of deleting
  it, and logs an error, not malware. It ships in the STARTX docs-backend image of `v0.9`,
  and is proposed upstream later (the user's decision, lsn-startx-context ADR-0025; patch by
  lsn-assist).
- **Re-scan (Docs).** A kept Docs file stays pending, and nothing analyses it again. The
  Docs patch (lsn-docs patch 0003, docs-backend `6.1.1-startx.3`, approved 2026-12-11)
  keeps the file with its *processing* status (the media answers 403, and Docs shows
  "Analyzing the file") and adds the management command `rescan_unknown_attachments
  [--dry-run]`, which re-analyses the failed records whose file is still there and not
  ready, except the 413 ones. That command runs on a schedule, every 15 to 30 minutes.
  *Decided (user and lsn-main, 2026-12-11):* a CronJob rendered by the operator, with the
  Drive re-scan next to it as a second one, not a CronJob of the Docs chart: one place for
  both apps, and no change of the Docs chart in the lsn-docs fork. The CronJobs are not
  rendered when the scanner is off; they run with `concurrencyPolicy: Forbid`, a bounded
  history, and a command that can run twice without harm. A suite release declares the
  capability `malware-rescan` on an app whose image has the command, and the operator
  knows the command of each app (lsn-main, 2026-12-11): no change of the release schema,
  and an older operator ignores the capability.
- **Upstream fix.** The requeue of a failed submission in django-lasuite is the fix to
  propose upstream. It is not shipped from our fork.

## Consequences

- Good: on a multi-node cluster, a scanner pod restart, a roll or a drained worker no longer
  costs any file. On a single node, a node drain or reboot is still a full outage, longer
  than the retries. A longer outage costs a re-scan, not a lost file in Docs.
- Good: no change to django-lasuite, so no rebuild of every app image.
- Bad: one more worker replica per `Suite` (about 512 MiB); a second ClamAV replica, when
  chosen, costs about 2 GiB more.
- Bad: a budget keeps one pod up. A user who brings the API or the worker down to one
  replica and keeps its budget on stalls every drain of that node, on a multi-node cluster
  too: they must keep two replicas or turn that budget off (the user guide says so).
- Bad: until `v0.9`, an outage longer than about 2 minutes still deletes the Docs
  attachments uploaded meanwhile. The user guide and the compatibility notes of `v0.8.1`
  say so, with the Drive re-scan from the admin.
- Follow-up: the `v0.9` items in [WP-0011](../wp/WP-0011-v0-9-messages-mail-and-scanner-resilience.md); the ClamAV volume
  item of [WP-0010](../wp/WP-0010-hardening-before-v1.md) requires `ReadWriteMany` or keeps
  the emptyDir.
