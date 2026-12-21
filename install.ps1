# Install an Aegix release on Windows (x86_64).
#
# Usage (PowerShell):
#   irm https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.ps1 | iex
#
# Environment:
#   AEGIX_VERSION       Release version without the leading "v" (default: latest)
#   AEGIX_INSTALL_DIR   Installation directory (default: %LOCALAPPDATA%\Programs\aegix\bin)
#   AEGIX_NO_VERIFY     Set to 1 to skip Cosign verification when Cosign is present
#   AEGIX_LOCAL_ARCHIVE Install from a local archive instead of downloading
#   AEGIX_LOCAL_SUMS    Path to SHA256SUMS.txt for AEGIX_LOCAL_ARCHIVE

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    # Older runtimes may already default to a supported TLS version.
}

$Repo = 'yusufjohn-shaik/AEGIX'
$Version = if ($env:AEGIX_VERSION) { $env:AEGIX_VERSION } else { 'latest' }
$InstallDir = if ($env:AEGIX_INSTALL_DIR) {
    $env:AEGIX_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Programs\aegix\bin'
}
$Target = 'x86_64-pc-windows-msvc'

$Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($Arch -notin @('AMD64', 'x86_64')) {
    throw "unsupported Windows architecture: $Arch (only x86_64 is published)"
}
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) {
    throw 'tar is required to extract the release archive'
}

if ($Version -eq 'latest') {
    $ReleaseUrl = "https://api.github.com/repos/$Repo/releases/latest"
} else {
    $ReleaseUrl = "https://api.github.com/repos/$Repo/releases/tags/v$Version"
}

$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("aegix-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $LocalArchive = $env:AEGIX_LOCAL_ARCHIVE
    $LocalSums = $env:AEGIX_LOCAL_SUMS
    $BundleAsset = $null

    if ($LocalArchive) {
        if (-not (Test-Path -LiteralPath $LocalArchive -PathType Leaf)) {
            throw "local archive not found: $LocalArchive"
        }
        if (-not $LocalSums) {
            throw 'AEGIX_LOCAL_SUMS is required with AEGIX_LOCAL_ARCHIVE'
        }
        if (-not (Test-Path -LiteralPath $LocalSums -PathType Leaf)) {
            throw "local checksum file not found: $LocalSums"
        }
        $ArchivePath = (Resolve-Path -LiteralPath $LocalArchive).Path
        $Archive = Split-Path -Leaf $ArchivePath
        $SumsPath = (Resolve-Path -LiteralPath $LocalSums).Path
        Write-Host "Installing from local archive $Archive..."
    } else {
        Write-Host 'Fetching Aegix release metadata...'
        $Headers = @{ 'User-Agent' = 'aegix-install' }
        $ReleaseJson = Join-Path $TmpDir 'release.json'
        Invoke-WebRequest -UseBasicParsing -Headers $Headers -Uri $ReleaseUrl -OutFile $ReleaseJson

        $Release = Get-Content -Raw -LiteralPath $ReleaseJson | ConvertFrom-Json
        $Archive = "aegix-$Target.tar.gz"
        $ArchiveAsset = $Release.assets | Where-Object { $_.name -eq $Archive } | Select-Object -First 1
        $SumsAsset = $Release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1
        $BundleAsset = $Release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt.sigstore.json' } | Select-Object -First 1

        if (-not $ArchiveAsset) { throw "release does not contain $Archive" }
        if (-not $SumsAsset) { throw 'release does not contain SHA256SUMS.txt' }

        Write-Host "Downloading $Archive..."
        $ArchivePath = Join-Path $TmpDir $Archive
        $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
        Invoke-WebRequest -UseBasicParsing -Uri $ArchiveAsset.browser_download_url -OutFile $ArchivePath
        Invoke-WebRequest -UseBasicParsing -Uri $SumsAsset.browser_download_url -OutFile $SumsPath
    }

    $SumsLine = Get-Content -LiteralPath $SumsPath |
        Where-Object { $_ -match "\s$([regex]::Escape($Archive))$" } |
        Select-Object -First 1
    if (-not $SumsLine) { throw "checksum for $Archive is missing from SHA256SUMS.txt" }
    $Expected = ($SumsLine.Trim() -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) { throw 'checksum verification failed' }

    if ($env:AEGIX_NO_VERIFY -ne '1') {
        $Cosign = Get-Command cosign -ErrorAction SilentlyContinue
        if ($Cosign -and $BundleAsset) {
            Write-Host 'Verifying the release signature with Cosign...'
            $BundlePath = Join-Path $TmpDir 'SHA256SUMS.txt.sigstore.json'
            Invoke-WebRequest -UseBasicParsing -Uri $BundleAsset.browser_download_url -OutFile $BundlePath
            $CosignOutput = & $Cosign.Source verify-blob `
                --bundle $BundlePath `
                --certificate-identity-regexp "https://github.com/$Repo/.github/workflows/release.yml@refs/tags/v.*" `
                --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' `
                $SumsPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "Cosign signature verification failed: $CosignOutput"
            }
        } elseif (-not $Cosign) {
            Write-Host 'Cosign is not installed; checksum verification passed but the signature was not checked.'
        } elseif ($LocalArchive) {
            Write-Host 'Local archive mode; checksum verification passed but the signature was not checked.'
        }
    }

    & tar -xzf $ArchivePath -C $TmpDir
    if ($LASTEXITCODE -ne 0) { throw "failed to extract $Archive" }

    $Extracted = Join-Path $TmpDir 'aegix.exe'
    if (-not (Test-Path -LiteralPath $Extracted -PathType Leaf)) {
        throw "archive did not contain aegix.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Destination = Join-Path $InstallDir 'aegix.exe'
    Copy-Item -LiteralPath $Extracted -Destination $Destination -Force

    Write-Host "Installed Aegix to $Destination"
    & $Destination --version
    if ($LASTEXITCODE -ne 0) {
        throw "installed aegix.exe failed --version with exit code $LASTEXITCODE"
    }
} finally {
    Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$PathEntries = @()
if ($UserPath) { $PathEntries = $UserPath -split ';' }
if ($PathEntries -notcontains $InstallDir) {
    Write-Host "Add $InstallDir to PATH to run 'aegix' from any directory."
}
