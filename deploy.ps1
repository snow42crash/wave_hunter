param(
    [string]$PiUser = "snow_42_crash",
    [string]$PiHost = "SnowCrash",
    [string]$Version = "1.0.0"
)
$ErrorActionPreference = "Stop"
$SrcDir = Join-Path $PSScriptRoot "src\wave_hunter"

Write-Host "Uploading Wave Hunter sources to ${PiUser}@${PiHost}..." -ForegroundColor Cyan
& ssh "${PiUser}@${PiHost}" "mkdir -p ~/wave-hunter-build/pkg/usr/lib/wave-hunter"
if ($LASTEXITCODE -ne 0) { throw "SSH mkdir failed." }

& scp "$SrcDir\*.py" "${PiUser}@${PiHost}:~/wave-hunter-build/pkg/usr/lib/wave-hunter/"
if ($LASTEXITCODE -ne 0) { throw "SCP upload failed." }

Write-Host "Compiling & verifying syntax on ${PiHost}..." -ForegroundColor Cyan
& ssh "${PiUser}@${PiHost}" "python3 -m py_compile ~/wave-hunter-build/pkg/usr/lib/wave-hunter/*.py && echo 'REMOTE SYNTAX OK'"
if ($LASTEXITCODE -ne 0) { throw "Remote syntax check failed." }
