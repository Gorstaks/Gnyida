# Checking a Gnyida download

**Gnyida installers are unsigned unless the release notes for that version say otherwise.** The release workflow signs only when signing credentials are configured, and adds "Unsigned build" to the notes when they are not. Windows cannot confirm its publisher from an Authenticode signature. A Defender scan passed during release. That result cannot identify the publisher or promise future scans will agree.

## Compare the file with the release

Download the installer and SHA256SUMS.txt from the same GitHub release. In PowerShell, open the download folder and run

```powershell
$version = '4.6.1'   # the version you downloaded
$file = "GnyidaSetup-$version.exe"
$hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
if ((Get-Content .\SHA256SUMS.txt) -cnotcontains "$hash  $file") {
    throw 'File does not match the release manifest. Do not run it.'
}
Get-AuthenticodeSignature -FilePath $file | Select-Object Status, SignerCertificate
```

A matching hash confirms that the downloaded bytes agree with the manifest. Someone able to replace both files could change both values. If you require a verified publisher, do not install this unsigned release.

## What maintainers must verify

The [release workflow](.github/workflows/release.yml) can sign when signing credentials are configured. Check the actual release and signature each time. Do not claim that a signer approved the project based on the presence of a workflow.

The separate [SignPath workflow](.github/workflows/signpath.yml) and [artifact configuration](.github/signpath/artifact.xml) still target 4.2.0. They do not establish approval or signing for any later version. Before using them, verify eligibility, ownership, third-party terms, privacy disclosures, exact artifact identity, the version in both configurations and the reviewer policy. Require trusted build provenance and manual approval. Keep credentials in the protected signing environment. Verify signatures and timestamps after signing. Publish changed binaries under a new version.

Review [privileges and data flows](docs/CAPABILITY_MATRIX.md) before deployment. Remove Gnyida through Windows Installed apps. Review security policy and account settings afterward. The document vault survives normal removal.
