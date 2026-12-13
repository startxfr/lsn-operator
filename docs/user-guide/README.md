# User guide

For the person who installs and runs the operator. The pages describe operator `v0.10` (the `v0.9` features ship in it: there is no `v0.9.0`);
each one says what comes in a later release.

| Page | Read it to |
|---|---|
| [Getting started](getting-started.md) | Go from an empty cluster to a running Docs, step by step. Start here. |
| [Deploying an app](deploying-apps.md) | Understand the app resource (`Docs`): fields, exposure, upgrades, tuning, status, and how to install Drive and Messages until the operator does. |
| [Infrastructure components](infrastructure.md) | Choose managed or external PostgreSQL, Valkey and S3, size them, and know what the operator checks. |
| [Connection Secrets](connections.md) | Write the Secrets of an app yourself, or know what a `Suite` writes for it. |
| [Onboard a team and delegate an app](onboarding.md) | Enrol a namespace for the operator, limit what a platform accepts, bind the roles of a team, and enrol before upgrading from `v0.10` (`v0.11`). |
| [Upgrading a Suite](upgrading.md) | Move a `Suite` to another suite release, and know why the operator refuses an older one, a missing path, or a release that needs a later operator (`v0.10`). |
| [Identity](identity.md) | Choose one of the five ways to provide Keycloak or another OIDC provider. |
| [Network policies](network-policies.md) | Know what the operator lets into a `Suite` namespace, set the router and monitoring labels on Kubernetes, and turn the policies off (`v0.8`). |
| [File scanning](file-scanning.md) | Check the files uploaded to Docs and Drive with a scanner, know when the apps switch to it, and what happens without it (`v0.8`). |
| [Troubleshooting](troubleshooting.md) | Find the cause from a condition and its reason, with the command to run. |

Each page links the others where they depend on each other. The reference for every field
is in the [API reference](../reference/api.md), generated from the Go types, and in the CRDs: `kubectl explain suite.spec`, `kubectl explain docs.spec`.

See also the [compatibility matrix](../compatibility.md) for the tested versions, and the
[architecture overview](../architecture.md) for how the resources fit together.
