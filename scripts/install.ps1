# Install VoidPass (vp) from GitHub Releases on Windows (PowerShell 5.1 and 7+).
# Usage:
#   irm https://github.com/jacoblockett/voidpass/releases/latest/download/install.ps1 | iex
# Optional environment variables:
#   $env:VP_VERSION     = "v1.0.0"
#   $env:VP_INSTALL_DIR = "C:\path\to\dir"

function Install-VoidPass {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"

    $repo = "jacoblockett/voidpass"
    $binName = "vp.exe"

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    $rawArch = $null
    try {
        $rawArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {}
    if (-not $rawArch) {
        $rawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }

    switch ($rawArch.ToUpperInvariant()) {
        "X64"   { $arch = "amd64" }
        "AMD64" { $arch = "amd64" }
        "ARM64" { $arch = "arm64" }
        default { throw "Unsupported Windows architecture: $rawArch" }
    }

    if ($env:VP_VERSION -and $env:VP_VERSION.Trim() -ne "") {
        $v = $env:VP_VERSION.Trim()
        $tag = if ($v.StartsWith("v")) { $v } else { "v$v" }
    } else {
        $latestUrl = "https://github.com/$repo/releases/latest"
        $resp = Invoke-WebRequest -Uri $latestUrl -UseBasicParsing -Method Head
        $finalUri = $null
        if ($resp.BaseResponse -and $resp.BaseResponse.ResponseUri) {
            $finalUri = $resp.BaseResponse.ResponseUri.AbsoluteUri
        } elseif ($resp.BaseResponse -and $resp.BaseResponse.RequestMessage -and $resp.BaseResponse.RequestMessage.RequestUri) {
            $finalUri = $resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
        }
        if (-not $finalUri -or $finalUri -notmatch '/releases/tag/(v[^/?#]+)$') {
            throw "Could not determine latest VoidPass release tag from $latestUrl"
        }
        $tag = $Matches[1]
    }

    $ver = $tag.TrimStart("v")
    $archive = "vp_${ver}_windows_${arch}.zip"
    $baseUrl = "https://github.com/$repo/releases/download/$tag"

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vp-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    try {
        $archivePath = Join-Path $tmpDir $archive
        $checksumsPath = Join-Path $tmpDir "checksums.txt"

        Write-Host "Downloading VoidPass $tag (windows/$arch)..."
        Invoke-WebRequest -Uri "$baseUrl/$archive" -UseBasicParsing -OutFile $archivePath
        Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -UseBasicParsing -OutFile $checksumsPath

        $expected = $null
        foreach ($line in (Get-Content -Path $checksumsPath)) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
                if ($Matches[2] -eq $archive) {
                    $expected = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $expected) {
            throw "Checksum entry not found for $archive in checksums.txt"
        }

        $actual = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for $archive (expected $expected, got $actual)"
        }

        $extractDir = Join-Path $tmpDir "extract"
        Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force
        $extractedBin = Join-Path $extractDir $binName
        if (-not (Test-Path -LiteralPath $extractedBin)) {
            throw "Archive $archive did not contain $binName"
        }

        $installDir = if ($env:VP_INSTALL_DIR -and $env:VP_INSTALL_DIR.Trim() -ne "") {
            $env:VP_INSTALL_DIR.Trim()
        } else {
            Join-Path $env:LOCALAPPDATA "Programs\vp"
        }
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null

        $targetBin = Join-Path $installDir $binName
        $oldBin = Join-Path $installDir "$binName.old"

        if (Test-Path -LiteralPath $oldBin) {
            Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $targetBin) {
            Move-Item -LiteralPath $targetBin -Destination $oldBin -Force
        }
        Move-Item -LiteralPath $extractedBin -Destination $targetBin -Force
        if (Test-Path -LiteralPath $oldBin) {
            Remove-Item -LiteralPath $oldBin -Force -ErrorAction SilentlyContinue
        }

        $normInstall = $installDir.TrimEnd('\')
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) {
            $entries = $userPath -split ';' | Where-Object { $_ -ne "" }
        }
        $inUserPath = $false
        foreach ($entry in $entries) {
            if ($entry.TrimEnd('\') -ieq $normInstall) {
                $inUserPath = $true
                break
            }
        }
        if (-not $inUserPath) {
            $newUserPath = if ($userPath -and $userPath.TrimEnd(';') -ne "") {
                $userPath.TrimEnd(';') + ";" + $installDir
            } else {
                $installDir
            }
            [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        }

        $sessionEntries = @()
        if ($env:Path) {
            $sessionEntries = $env:Path -split ';' | Where-Object { $_ -ne "" }
        }
        $inSessionPath = $false
        foreach ($entry in $sessionEntries) {
            if ($entry.TrimEnd('\') -ieq $normInstall) {
                $inSessionPath = $true
                break
            }
        }
        if (-not $inSessionPath) {
            $env:Path = "$installDir;$env:Path"
        }

        Write-Host "Installed VoidPass $tag to $targetBin"
        if (-not $inUserPath) {
            Write-Host "Added $installDir to your User PATH (ready to use in this terminal)."
        }
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-VoidPass
