# Hash context

Gnyida's only online hash service is [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), a public known-file database that does not require an API key. It is not a malware detection feed. An exact match supplies known-file context; it does not prove a file is safe, and a miss does not prove a file is malicious.

Gnyida no longer queries MalwareBazaar, ThreatFox, or URLhaus. Their current APIs or bulk exports require an Auth-Key, and Gnyida must not depend on a user-supplied key for core protection. MalwareBazaar credentials and setup helpers are not part of the service runtime. The keyless Feodo Tracker IP list is used separately for Tier2 network C2 context, not file verdicts.

Hashlookup is called only from process-start reputation or an explicit user-started analysis path. File creation/download events remain metadata-only; Gnyida does not read or hash files as they arrive. Automatic file-arrival scanning and unattended volume scanning are disabled, including when an older configuration enables `EnableProactiveFileInspection`, because a background reader can race an installer and cause Windows sharing error 32. The request sends only SHA-256, never file contents, local path, or filename. File handles used for explicit analysis allow read/write/delete sharing.

The service uses a fixed HTTPS endpoint with redirects disabled, certificate revocation checks, bounded response size and timeout, two concurrent requests, and a 60-request/minute budget. It validates that the returned SHA-256 exactly matches the request. Missing, malformed, rate-limited, or unavailable responses remain Unknown. An exact match is neutral known-file context: it does not lower the risk score, authorize process termination, or exempt a running process from behavior rules.

The local static/ML analysis and behavioral pipeline continue when hashlookup is unavailable. This is not a comprehensive malware corpus, a pre-execution block, or a substitute for the independent Gnyida behavior protections. See [NanoAV integration](NANOAV.md) and [standalone capability boundaries](CAPABILITY_MATRIX.md).
