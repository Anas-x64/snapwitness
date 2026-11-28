# Threat model

This document is a work in progress. It will grow as the collectors are
implemented and each threat below gets a reproduction and a measured result.

## Scope and assumptions

- snapwitness runs on a host that **may already be compromised**.
- The operator starts it with Administrator or root rights when possible.
- The output folder is later copied off the host for analysis.

## Known limitations

| Limitation | Consequence | Mitigation or accepted risk |
|---|---|---|
| The collector trusts the OS (commands, APIs). A rootkit can hide processes, files or connections. | Missing evidence, with no error raised. | Accepted for live response. Documented. Cross-checks between sources (e.g. `/proc` vs `ps`) are a possible future improvement. |
| Running the collector changes the host (new processes, disk writes, log entries). | Small amount of evidence alteration. | Minimised: read-only collection, output written to a single folder. Every action is logged in `collection.log`. |
| Without admin or root rights, some sources are unreadable. | Partial collection. | `mode: degraded` in the manifest, and each failed artifact is reported with its error. |
| The manifest cannot contain its own hash. | Tampering with the manifest after collection is not detected by the manifest itself. | A separate `manifest.sha256` file; the operator should record that hash out of band (e.g. in the incident ticket). |

## Threats to evaluate

To be filled in with a scenario, the observed result and a test for each.
