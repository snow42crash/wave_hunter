param(
    [string]$PiUser  = "snow_42_crash",
    [string]$PiHost  = "SnowCrash",
    [string]$Version = "1.0.0"
)
$ErrorActionPreference = "Stop"
$SrcDir = Join-Path $PSScriptRoot "src\wave_hunter"
$ShPath = Join-Path $PSScriptRoot "packaging\build_remote.sh"

Write-Host "Uploading Wave Hunter v$Version to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
& ssh "${PiUser}@${PiHost}" "rm -rf ~/wave-hunter-build/pkg && mkdir -p ~/wave-hunter-build/pkg/DEBIAN ~/wave-hunter-build/pkg/usr/lib/wave-hunter ~/wave-hunter-build/pkg/usr/local/bin"
if ($LASTEXITCODE -ne 0) { throw "SSH directory setup failed." }

& scp "$SrcDir\*.py" "${PiUser}@${PiHost}:~/wave-hunter-build/pkg/usr/lib/wave-hunter/"
if ($LASTEXITCODE -ne 0) { throw "SCP upload failed." }

$BuildScript = (Get-Content -Raw -Path $ShPath).Replace("__VERSION__", $Version) -replace "`r`n", "`n"
$BuildScript | & ssh "${PiUser}@${PiHost}" "bash -s"
if ($LASTEXITCODE -ne 0) { throw "Remote build/install failed." }
