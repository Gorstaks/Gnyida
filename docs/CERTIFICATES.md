# Certificate trust and removal (4.1.5)

## Automatic removal

RootStoreGuard checks Root and CA stores at startup and every 90 seconds in the SYSTEM service. A certificate newly observed during service uptime is recorded without attributing its installation to a particular actor.

For Root entries, the guard checks the live Windows AuthRoot and Microsoft root-program properties. If both are confirmed absent, it copies the certificate to the machine's GnyidaRootRecovery store, verifies the encoded certificate, and removes the Root entry. A property-read failure cannot authorize removal. This heuristic can remove legitimate private, development, or filtering roots and disrupt applications. A root with either marker present will not match this heuristic. These checks do not establish maliciousness or reproduce Zemana's proprietary rules.

The guard also removes duplicate Root/CA entries that exactly match a certificate already in the machine Disallowed store, after a live recheck. Neither of these paths adds to Disallowed or quarantines files. Explicit thumbprint distrust retains its separate blocking and file-action policy.

## Recovery

Stop the Gnyida service before restoring a root. Export the certificate from the machine GnyidaRootRecovery store with an elevated certificate-management tool, verify its identity, and restore it to its original Root store. Review the policy before restarting the service or the root may be removed again. Removal events and logs record the thumbprint and store context.

## Interpretation

CurrentUser in the SYSTEM service refers to the service account. It does not cover every interactive user's store. A marker does not establish that a certificate cannot be abused. A missing marker does not establish possession of a private key or malicious use. Certificate purpose, key access and installer identity require separate investigation.

See [requirements](requirements.md), [threat model](THREAT_MODEL.md) and [Windows validation](OFFLINE_VALIDATION.md).
