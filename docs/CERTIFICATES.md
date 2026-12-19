# Certificate trust and removal (4.1.5)

## Automatic removal

RootStoreGuard checks Root and CA stores at startup and every 90 seconds in the SYSTEM service. Newly observed certificates are recorded without attributing installation to a particular actor.

Missing AuthRoot or Microsoft root-program properties are review evidence only. They cannot establish that a certificate is outside the Windows inbox or that it was used for interception. The guard does not remove a root on this basis.

The guard can remove a duplicate Root or CA entry when the exact encoded certificate is already in the machine Disallowed store. It rechecks the live store before removal. This path does not change Disallowed or quarantine files. Explicit thumbprint distrust retains its separate blocking and file-action policy.

## Interpretation

CurrentUser in the SYSTEM service refers to the service account. It does not cover every interactive user's store. A Windows trust marker does not establish that a certificate cannot be abused. A missing marker does not establish possession of a private key or malicious use. Certificate purpose, key access and installer identity require separate investigation.

See [requirements](requirements.md), [threat model](THREAT_MODEL.md) and [Windows validation](OFFLINE_VALIDATION.md).
