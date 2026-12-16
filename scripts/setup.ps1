# One-command setup for Windows (PowerShell).
#   .\scripts\setup.ps1               # every module
#   .\scripts\setup.ps1 --code-scan   # only the modules you name
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Error "Node.js 20 or newer is required: https://nodejs.org"
}
$major = [int](node -p "process.versions.node.split('.')[0]")
if ($major -lt 20) { Write-Error "Node.js 20 or newer is required (found $(node -v))." }

npm ci --ignore-scripts --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node packages/core/dist/src/bin.js init --dir sentinel @args
Write-Host ""
Write-Host "Start Sentinel with:  npm start"
