# Gnyida threat model

Gnyida protects a standalone Windows endpoint from malicious activity visible to user-mode monitors. Its strongest evidence comes from observed behavior tied to a specific process lifetime. The [capability matrix](CAPABILITY_MATRIX.md) lists individual controls and gaps.

## Trust boundaries

- **Windows service.** Privileged actions belong to the installed service. The interactive Agent runs under the signed-in user. Local IPC credentials, access controls and operation allowlists separate requests from privileged work. A running service does not establish IPC readiness.
- **Dashboard.** Loopback requests require the session credential. State-changing document requests also require a CSRF token. The Agent accepts fixed operations and existing version IDs. A browser request cannot select a source or output path. Never share a launch URL or session token.
- **Telemetry.** File names, process names, parent IDs, command lines, signatures without a verified chain, network names and application logs can be misleading. A monitored task can be running while collection is stale. Review provider failures, drops and coverage before treating missing events as evidence.
- **Host compromise.** An administrator, SYSTEM process or kernel attacker can interfere with sensors, credentials, settings and local evidence. User-mode controls cannot guarantee protection before file access, prevent all tampering or recover an already compromised host.

## Decisions and evidence

Tier2 remains log-only. Accumulating observations, repeated activity, a high score or a known hash does not independently authorize containment. An authorized Tier1 behavior acts immediately under the relevant response policy. Process actions need current identity checks. Stale or ambiguous targets can cause refusal. A request, a log entry and a verified effect are distinct outcomes.

Incident review groups records for investigation only. Conflicting creation times separate lifetimes, but missing fields, recycled PIDs and unverified parent links can still mislead. The dashboard reads bounded log tails. Rotation, gaps and local edits can change the view. Exported JSON and inventory CSV may include sensitive paths, accounts, arguments and spreadsheet formulas. Treat exports as private, untrusted data.

Automatic learning can include activity already present on a compromised host. A familiar path or relationship does not establish trust. The optional portable inventory compares against a user-selected snapshot and has no service response authority.

## Network and configuration

Online hash lookups disclose the SHA-256 digest to CIRCL. The service does not send the file or path for this lookup. A known-file match supplies context. Unknown results and timeouts remain inconclusive. External feeds, optional patching and Windows Update have separate connectivity requirements.

VPN names and client logs do not establish identity. Tunnel routes and gateways provide context only. Gnyida does not manage a VPN. Administrator-approved DNS policy can reconcile supported adapters after drift. A verified repair establishes local configuration, not the integrity of future DNS answers. Domain policy and missing providers can limit effective enforcement.

## Document recovery

Daily copies are off by default. The Agent reads supported documents as the signed-in user and encrypts each record with that user's Windows DPAPI keys. Record order and an authenticated count are checked before writing restored plaintext to a new review directory. Tampered copies can fail verification. Deleting a version, replacing an entire valid version or changing a file timestamp can still mislead the user.

A process running under the same account can use profile keys, alter the schedule marker, remove copies or read restored plaintext. Losing the profile keys may prevent recovery. The vault survives normal uninstall. Remove retained data separately only after verifying independent backups. Path checks cannot eliminate races with hostile writers. A full vault stops new copies.

The portable ZIP tool produces unencrypted archives. Keep its SHA-256 receipt separately. A matching receipt cannot prove the original documents were clean. Keep independent offline versions and follow the [recovery guide](INVESTIGATION.md).

## Validation scope

Synthetic replay tests exercise correlation. Native tests, installer lifecycle checks and Defender scans cover their specific inputs and Windows environments. They cannot establish malware detection rates, absence of false positives, post-reboot behavior or compatibility with every host. See the [earlier design and security analyses](https://github.com/Gorstaks/Gnyida/tree/97eb4c6347c306d23023031eb410a308d2a92bfe/docs) for historical context.
