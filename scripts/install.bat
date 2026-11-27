@echo off
setlocal

set "VP_SRC=%~dp0vp.exe"
if not exist "%VP_SRC%" (
    echo Error: vp.exe not found next to install.bat.
    echo Extract the zip archive first, then run install.bat from the extracted folder.
    echo.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference = 'Stop';" ^
  "$src = $env:VP_SRC;" ^
  "$dir = if ($env:VP_INSTALL_DIR -and $env:VP_INSTALL_DIR.Trim() -ne '') { $env:VP_INSTALL_DIR.Trim() } else { Join-Path $env:LOCALAPPDATA 'Programs\vp' };" ^
  "New-Item -ItemType Directory -Path $dir -Force | Out-Null;" ^
  "$dst = Join-Path $dir 'vp.exe';" ^
  "$old = Join-Path $dir 'vp.exe.old';" ^
  "if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue };" ^
  "if (Test-Path -LiteralPath $dst) { Move-Item -LiteralPath $dst -Destination $old -Force };" ^
  "Copy-Item -LiteralPath $src -Destination $dst -Force;" ^
  "try { Unblock-File -LiteralPath $dst -ErrorAction SilentlyContinue } catch {};" ^
  "if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue };" ^
  "$norm = $dir.TrimEnd('\');" ^
  "$userPath = [Environment]::GetEnvironmentVariable('Path', 'User');" ^
  "$entries = if ($userPath) { $userPath -split ';' | Where-Object { $_ -ne '' } } else { @() };" ^
  "$exists = $false;" ^
  "foreach ($e in $entries) { if ($e.TrimEnd('\') -ieq $norm) { $exists = $true; break } };" ^
  "if (-not $exists) {" ^
  "  $next = if ($userPath -and $userPath.TrimEnd(';') -ne '') { $userPath.TrimEnd(';') + ';' + $dir } else { $dir };" ^
  "  [Environment]::SetEnvironmentVariable('Path', $next, 'User');" ^
  "};" ^
  "Write-Host ('Installed VoidPass to ' + $dst);" ^
  "Write-Host 'Open a new terminal and run: vp'"

if errorlevel 1 (
    echo.
    echo Installation failed.
    echo.
    pause
    exit /b 1
)

echo.
pause
