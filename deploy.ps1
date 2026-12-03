param(
    [string]$PiUser  = "snow_42_crash",
    [string]$PiHost  = "SnowCrash",
    [string]$Version = "1.0.0"
)
$ErrorActionPreference = "Stop"
$SrcDir = Join-Path $PSScriptRoot "src\wave_hunter"
$ShPath = Join-Path $PSScriptRoot "packaging\build_remote.sh"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Write-Host "Uploading Wave Hunter v$Version to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
& ssh "${PiUser}@${PiHost}" "rm -rf ~/wave-hunter-build/pkg && mkdir -p ~/wave-hunter-build/pkg/DEBIAN ~/wave-hunter-build/pkg/usr/lib/wave-hunter ~/wave-hunter-build/pkg/usr/local/bin"
if ($LASTEXITCODE -ne 0) { throw "SSH directory setup failed." }

& scp "$SrcDir\*.py" "${PiUser}@${PiHost}:~/wave-hunter-build/pkg/usr/lib/wave-hunter/"
if ($LASTEXITCODE -ne 0) { throw "SCP source upload failed." }

$TmpSh = Join-Path $env:TEMP "wh_build_remote.sh"
$BuildScript = (Get-Content -Raw -Path $ShPath).Replace("__VERSION__", $Version) -replace "`r`n", "`n"
[System.IO.File]::WriteAllText($TmpSh, $BuildScript, $Utf8NoBom)
& scp $TmpSh "${PiUser}@${PiHost}:~/wave-hunter-build/build_remote.sh"
Remove-Item $TmpSh -Force -ErrorAction SilentlyContinue
if ($LASTEXITCODE -ne 0) { throw "SCP build script upload failed." }

Write-Host "Building & installing .deb on ${PiHost} (enter sudo password if prompted)..." -ForegroundColor Cyan
& ssh -t "${PiUser}@${PiHost}" "chmod +x ~/wave-hunter-build/build_remote.sh && ~/wave-hunter-build/build_remote.sh"
if ($LASTEXITCODE -ne 0) { throw "Remote build/install failed." }