# ADR-0024: Per-`Suite` isolation of external data components

- Status: accepted (the user, 2026-12-12)
- Date: 2026-12-12
- Deciders: the user (decisions of 2026-12-12, on the security audit of lsn-security), lsn-main
- Related: [ADR-0005](ADR-0005-infrastructure-components.md),
  [ADR-0014](ADR-0014-keycloak-database-modes-and-external-levels.md),
  [ADR-0015](ADR-0015-infrastructure-implementation-v0-4.md),
  [ADR-0022](ADR-0022-threat-model-and-delegation.md),
  [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md)

## Context and problem

A `SuitePlatform` can name an external PostgreSQL, Valkey, S3 or OpenSearch as the default of its
`Suite`s. Today each `Suite` that does not override it receives a copy of the platform's credentials
in its own namespace. It also gets the same database names (`docs`, `drive`, `messages`), the same
buckets and the same Valkey database numbers. Two `Suite`s of one platform therefore share their data,
and the admin of either namespace can read the other's.

## Considered options

1. Isolation per `Suite`: the operator creates a role, a database, a bucket or prefix, a Valkey user
   and an index prefix for each `Suite`. The admin credentials stay in the platform namespace.
2. Sharing refused by default, and allowed when the platform says `shared: true`.
3. One `Suite` per platform that has external components, documented and enforced.

## Decision

Chosen option 1 (the user, 2026-12-12). It is the partitioning that SecNumCloud expects between
tenants.

**The platform's admin credentials** stay in the platform namespace, read by the operator only. They
are never copied into a `Suite` namespace.

**What the operator creates for each `Suite` and component:**

| Component | Created per `Suite` | Rights |
|---|---|---|
| PostgreSQL | a role and a database per app, named `<suite>-<app>` (with the namespace if needed) | the role owns its database and nothing else |
| S3 | a bucket, or a prefix, per app | a policy limited to that bucket or prefix. Where the provider has no per-bucket identities, the platform must say so, and the `Suite` gets a Warning condition. |
| Valkey | an ACL user per `Suite` | limited to its key prefix, or to its database number |
| OpenSearch | an index prefix and a user per `Suite` | limited to that prefix |

**Credentials:** only the credentials of these per-`Suite` identities are written in the `Suite`
namespace. They are generated with `crypto/rand`.

**Refusal:** when the operator cannot create such an identity (no admin credentials, or a provider
that cannot do it), it refuses the default for a second `Suite` and says why, rather than share.

**Existing `Suite`s:** they keep running. A one-time migration, run per `Suite`, creates the new
identity, grants it the existing data, and then removes the shared credentials from the namespace.
The upgrade guide gives the steps.

## Consequences

- Good: one `Suite` can no longer read another's data, or its credentials.
- Good: deleting a `Suite` removes its identities; nothing shared is left behind.
- Bad: the platform needs admin credentials for each external component, and providers differ (S3
  per-bucket identities above all). The compatibility guide lists what each provider supports.
- Bad: a migration for the existing `Suite`s that use a platform default.
- Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) (task D5). The idea of an S3
  Secret per app ([WP-0012](../wp/WP-0012-security-review-follow-ups.md)) is part of this decision.

## Amendment (2026-12-13): one bucket per `Suite` for the backups of the databases

The lab showed that the Barman Cloud plugin checks its bucket with `HeadBucket`, which needs
`s3:ListBucket` on the whole bucket, and that an IAM policy cannot narrow that right to a prefix. With a prefix for
each `Suite` in a bucket that the `Suite`s share, the key of every `Suite` can therefore list the names of the objects
of every other `Suite`: their contents stay out of reach, since the object rights are limited to the prefix, but
their names, sizes and dates are not.

**Decision:** for the CloudNativePG backups, each `Suite` gets a bucket of its own, with a key limited to it. In the
table above, "a bucket, or a prefix" reads "a bucket" for the backups of the databases; a prefix is no longer
offered for them, whatever the provider. The platform must therefore let the operator create buckets (admin
credentials, or a provider with a bucket per tenant), and a platform that cannot gets the refusal described above rather
than a shared bucket. A `Suite` that backs up to a shared bucket today keeps running; its migration (D5) moves its
backups to a bucket of its own.

Consequences: more buckets for the provider to hold (a quota to check in the compatibility guide), and a cost for
the `Suite`s that use a prefix today. Follow-up: [WP-0013](../wp/WP-0013-security-audit-hardening-plan.md) D5, whose
text lsn-security keeps.
