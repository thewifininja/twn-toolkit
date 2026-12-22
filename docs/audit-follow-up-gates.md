# Audit follow-up release gates

Use this alongside the contributing guide and the checklist for the **next** release. This is not a release record or approval to touch a running system.

| Gate | Evidence required before promotion |
| --- | --- |
| Cross-platform CI | Review each focused change. Require Ubuntu, Arch, and macOS jobs, repository checks, and dependency-lock checks. Repeat on merged main. |
| Service/code separation | Build from the reviewed and tagged candidate into a separate service checkout. Inventory the actual service owner, unit/launcher, bind configuration, instance data and required private file access. Confirm the supported instance layout for the launcher before changing any path. Do not reuse a development tree as the release. |
| Rehearsed recovery | Take and verify a matched code, configuration, and data recovery point that accounts for SQLite sidecars. Restore it into an isolated instance and compare representative records, not just file integrity. Exercise candidate startup, authentication, scheduled jobs, and rollback before any approved switch. |
| Live rollout | Obtain a maintenance window and explicit release approval. Start with a documented baseline, hold after smoke tests, and roll back to the matched recovery point if startup, data, job state, or connectivity regresses. Keep the existing instance permissions until tested with the service account; new-instance defaults are not an in-place permission repair. |
| Agent lifecycle | Keep online renewal separate from offline recovery. Use a disposable agent to verify disconnected status, expiry, manual reset, approval, new identity binding, jobs, and MSO catch-up. A local worker-progress warning is not proof that a remote agent is down or that in-flight work can safely be interrupted. |
| Pilot viewer | Do not include the separate pilot branch in a main release. In an authorized synthetic lab, verify browser startup and isolation with controlled test endpoints, supported TLS, focus return, end/expiry, recovery, and operational logs. Verify negative cases without changing sandbox policy or logging input. |
| Remaining security hardening | Keep CSP enforcement unchanged until a separate browser pass inventories inline scripts and handlers, replaces or explicitly accommodates them, and verifies all relevant workflows and delegated shells. Stage report-only before enforcing; do not store credential-bearing URLs or allow broad exceptions just to clear reports. |

A browser smoke pass does not verify live agents, appliance writes, hardware captures, serial, or native service installation. Mark each unperformed check as pending, not passed. Never republish a different bundle under an existing version.
