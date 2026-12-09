# Chocolatey: phase 2

Chocolatey is not published in v0.3.0. Windows is covered by the release zip and the `rodelacheck.exe` binary, which is tested in CI. Phase 2 adds the `rodelacheck` package to community.chocolatey.org.

## Why it is deferred

1. Chocolatey requires an account and an API key that are not configured.
2. Community moderation can take days.
3. The release zip already allows installing and verifying the binary.
4. The package must point to a stable release with published checksums, not a snapshot.

## What will be needed

1. A Chocolatey account with an API key.
2. The `rodelacheck` package with `rodelacheck.nuspec`.
3. A `tools/chocolateyinstall.ps1` script that downloads the release zip and verifies its SHA256.
4. A `tools/chocolateyuninstall.ps1` script that removes the shim.
5. A Windows 11 test with `choco install rodelacheck`.
6. README and `docs/install.md` updates.

## Proposed structure

```text
packaging/chocolatey/
  rodelacheck.nuspec
  tools/
    chocolateyinstall.ps1
    chocolateyuninstall.ps1
  README.md
```

## Nuspec

```xml
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>rodelacheck</id>
    <version>0.3.0</version>
    <title>Rodela Check</title>
    <authors>RODELA.AI</authors>
    <projectUrl>https://github.com/rodela-ai/rodelacheck</projectUrl>
    <license type="expression">MIT</license>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <description>Algorithm-centric post-quantum readiness scanner for source, configuration and Git repositories.</description>
    <tags>pqc post-quantum security scanner git linux</tags>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
  </files>
</package>
```

## Install script

```powershell
$ErrorActionPreference = 'Stop'
$version = '0.3.0'
$url = "https://github.com/rodela-ai/rodelacheck/releases/download/v$version/rodelacheck_${version}_windows_amd64.zip"
$checksum = 'REPLACE_WITH_SHA256'
Install-ChocolateyZipPackage -PackageName 'rodelacheck' -Url $url -UnzipLocation $toolsDir -Checksum $checksum -ChecksumType 'sha256'
```

The checksum comes from `rodelacheck_<version>_checksums.txt`. Do not use `SKIP`.

## Publication

```powershell
choco pack packaging/chocolatey/rodelacheck.nuspec
choco push rodelacheck.0.3.0.nupkg --source https://push.chocolatey.org/ --api-key $env:CHOCO_API_KEY
```

## Verification

```powershell
choco install rodelacheck -y
rodelacheck version
rodelacheck scan . --format json --fail-on classical
choco uninstall rodelacheck -y
```

## Phase 2 exit criteria

1. The package is approved on community.chocolatey.org.
2. `choco install rodelacheck` works on a clean Windows 11 system.
3. `rodelacheck version` responds.
4. The zip checksum matches the release.
5. README and `docs/install.md` mention Chocolatey without claiming it is PQC.

## What does not change

The binary, command and package are named `rodelacheck`. No artefact named `rodela` is published. Chocolatey does not change the scanner scope: it remains a repository analysis, not a live host scan.
